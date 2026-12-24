# Управление жизненным циклом VPN-подключения.
# Сетевое взаимодействие выполняется в отдельном потоке, чтобы не блокировать графический интерфейс.

from dataclasses import dataclass
from ipaddress import IPv4Address
from socket import AF_INET, SOCK_STREAM, SOL_SOCKET, socket
import socket as socket_options
from threading import Event, Thread
from time import monotonic

# Текущее состояние VPN-подключения.
@dataclass(frozen=True)
class Snapshot:
    state: str = "idle"
    address: str = ""
    since: float = 0.0
    detail: str = ""

# Формирование команды передачи парольной фразы закрытого ключа через интерфейс управления OpenVPN.
def password_line(secret):
    if (
        not secret
        or len(secret.encode("utf-8")) > 128
        or any(ord(char) < 32 or ord(char) == 127 for char in secret)
    ):
        raise ValueError(
            "Введите пароль ключа длиной до 128 байт "
            "без управляющих символов."
        )
    # Экранирование специальных символов команды.
    quoted = secret.replace("\\", "\\\\").replace('"', '\\"')
    return f'password "Private Key" "{quoted}"\n'.encode("utf-8")

# Обработка сообщений о состоянии OpenVPN.
def parse_state(line):
    if not line.startswith(">STATE:"):
        return None
    fields = line.removeprefix(">STATE:").split(",")
    if len(fields) < 4 or not fields[0].isdigit():
        raise ValueError(
            "Некорректная запись состояния OpenVPN."
        )
    # Подтверждение фактического установления соединения.
    if fields[1] == "CONNECTED":
        address = str(IPv4Address(fields[3]))
        # Проверка назначения согласованного VPN-адреса.
        if address != "10.64.110.10":
            raise ValueError(
                "OpenVPN назначил адрес вне согласованного "
                "учебного допуска."
            )
        return Snapshot("up", address, monotonic())
    # Обработка завершения работы OpenVPN.
    if fields[1] == "EXITING":
        return Snapshot("stopping")
    return Snapshot(
        "starting",
        detail=f"OpenVPN · {fields[1]}"
    )

# Контроллер реального VPN-подключения в Windows.
class WindowsVpn:
    def __init__(self):
        self.snapshot = Snapshot()
        self.thread = None
        self.stop_requested = Event()
    # Проверка наличия выполняемой операции.
    def busy(self):
        return (
            self.thread is not None
            and self.thread.is_alive()
        )
    # Инициирование VPN-подключения.
    def connect(self, directory, secret):
        if self.busy():
            raise ValueError(
                "Дождитесь завершения текущей операции VPN."
            )
        # Подготовка изменяемого буфера команды с паролем.
        response = bytearray(password_line(secret))
        self.stop_requested.clear()
        self.snapshot = Snapshot("starting")
        # Запуск фонового потока управления VPN.
        self.thread = Thread(
            target=self._run,
            args=(directory, response),
            daemon=True
        )
        self.thread.start()
    # Запрос завершения VPN-подключения.
    def disconnect(self, wait=False):
        self.stop_requested.set()
        if wait and self.thread is not None:
            self.thread.join(timeout=13)
            return not self.thread.is_alive()
        return True

    # Основной рабочий поток контроллера.
    def _run(self, directory, response):
        from uzsv import win_openvpn
        process = None
        outcome = Snapshot("idle")
        try:
            # Создание локального управляющего сокета.
            with socket(AF_INET, SOCK_STREAM) as listener:
                listener.setsockopt(
                    SOL_SOCKET,
                    socket_options.SO_EXCLUSIVEADDRUSE,
                    1
                )
                # Прослушивание только локального интерфейса.
                # Свободный порт назначается операционной системой.
                listener.bind(("127.0.0.1", 0))
                listener.listen(4)
                listener.settimeout(0.25)
                # Запуск OpenVPN через интерактивную службу.
                process = win_openvpn.launch(
                    directory,
                    listener.getsockname()[1]
                )
                # Получение подтвержденного управляющего соединения.
                peer = self._accept(
                    listener,
                    process,
                    win_openvpn.controller_peer
                )
                listener.close()
                if peer is not None:
                    with peer:
                        outcome = self._manage(
                            peer,
                            response,
                            process
                        )
        except (
            OSError,
            RuntimeError,
            UnicodeError,
            ValueError,
            AttributeError
        ) as exc:
            outcome = Snapshot(
                "error",
                detail=str(exc)
            )
        finally:
            # Контроль завершения именно того процесса, который был запущен через интерактивную службу.
            if process is not None:
                try:
                    if not process.wait(3500):
                        process.terminate()
                        if not process.wait(1000):
                            outcome = Snapshot(
                                "unknown",
                                detail="Выход OpenVPN не подтвержден."
                            )
                except OSError:
                    outcome = Snapshot(
                        "unknown",
                        detail="Проверьте завершение OpenVPN в Windows."
                    )
                finally:
                    process.close()
            # Очистка изменяемого буфера с парольной фразой.
            response[:] = b"\0" * len(response)
            self.snapshot = outcome

    # Прием и проверка управляющего соединения.
    def _accept(self, listener, process, check):
        until = monotonic() + 6
        while (
            monotonic() < until
            and not self.stop_requested.is_set()
        ):
            if process.wait(0):
                break

            try:
                peer, remote = listener.accept()
            except TimeoutError:
                continue
            try:
                # Проверка принадлежности соединения запущенному процессу OpenVPN.
                if check(
                    remote,
                    peer.getsockname(),
                    process.pid
                ):
                    peer.settimeout(0.25)
                    return peer

            except OSError:
                peer.close()
                raise
            peer.close()
        if self.stop_requested.is_set():
            return None
        raise RuntimeError(
            "От OpenVPN нет подтвержденного "
            "локального канала управления."
        )

    # Управление процессом посредством Management Interface.
    def _manage(self, peer, response, process):
        # Подписка на сообщения о состоянии и разрешение начала подключения.
        peer.sendall(b"state on\nhold release\n")
        buffer = b""
        idle_until = monotonic() + 35
        stop_until = None
        previous = "starting"
        while True:
            # Штатное завершение VPN-подключения.
            if (
                self.stop_requested.is_set()
                and stop_until is None
            ):
                self.snapshot = Snapshot("stopping")
                stop_until = monotonic() + 3
                peer.sendall(b"signal SIGTERM\n")
            # Ограничение ожидания завершения.
            if (
                stop_until is not None
                and monotonic() >= stop_until
            ):
                return Snapshot()
            # Ограничение ожидания подключения.
            if (
                idle_until is not None
                and monotonic() >= idle_until
            ):
                return Snapshot(
                    "error",
                    detail=(
                        "Истекло ожидание VPN. "
                        "Проверьте шлюз и сертификаты."
                    )
                )
            try:
                chunk = peer.recv(4096)
            except TimeoutError:
                if process.wait(0):
                    break
                continue
            if not chunk:
                break
            buffer += chunk
            # Ограничение размера входного сообщения.
            if len(buffer) > 32768:
                raise RuntimeError(
                    "Слишком длинное сообщение OpenVPN."
                )
            # Последовательная обработка полученных сообщений.
            while b"\n" in buffer:
                raw, buffer = buffer.split(b"\n", 1)
                line = raw.rstrip(b"\r").decode(
                    "utf-8",
                    "replace"
                )
                if stop_until is not None:
                    continue
                # Обработка ошибки проверки закрытого ключа.
                if line.startswith(
                    ">PASSWORD:Verification Failed"
                ):
                    return Snapshot(
                        "error",
                        detail="Закрытый ключ OpenVPN не принят."
                    )
                # Передача парольной фразы закрытого ключа только после проверки управляющего соединения.
                if line == ">PASSWORD:Need 'Private Key' password":
                    if response is None:
                        return Snapshot(
                            "error",
                            detail=(
                                "OpenVPN повторно запросил пароль. "
                                "Подключитесь заново."
                            )
                        )
                    peer.sendall(response)
                    # Очистка буфера после передачи.
                    response[:] = b"\0" * len(response)
                    response = None
                    continue
                # Обработка критической ошибки OpenVPN.
                if line.startswith(">FATAL:"):
                    return Snapshot(
                        "error",
                        detail=(
                            "OpenVPN завершил работу. "
                            "Проверьте драйвер, TLS и профиль."
                        )
                    )
                # Обновление состояния подключения.
                state = parse_state(line)
                if state is None:
                    continue
                self.snapshot = state
                if state.state == "up":
                    idle_until = None
                    # После установки соединения пароль больше не требуется.
                    if response is not None:
                        response[:] = b"\0" * len(response)
                    response = None
                elif previous == "up":
                    idle_until = monotonic() + 35
                previous = state.state
        if self.stop_requested.is_set():
            return Snapshot()
        return Snapshot(
            "error",
            detail=(
                "OpenVPN завершил работу "
                "или потерял канал управления."
            )
        )

# Контроллер демонстрационного VPN-подключения.
# Демонстрационный режим не запускает службу Windows.
class SimulatedVpn:
    def __init__(self, client):
        self.client = client
        self.snapshot = Snapshot()
        self.request_id = None

    def busy(self):
        return self.snapshot.state == "up"

    # Имитация подключения через учебный API.
    def connect(self, rid):
        self.client.call(
            "POST",
            f"/v1/requests/{rid}/vpn-imitation",
            {"action": "connect"}
        )
        self.request_id = rid
        self.snapshot = Snapshot(
            "up",
            "10.64.110.10",
            monotonic(),
            "Имитация VPN-сеанса."
        )

    # Синхронизация состояния демонстрационного соединения.
    def synchronize(self, connected):
        if not connected:
            self.snapshot = Snapshot()

    # Имитация отключения VPN.
    def disconnect(self, wait=False):
        from uzsv.client import ClientError
        try:
            if self.busy():
                self.client.call(
                    "POST",
                    f"/v1/requests/{self.request_id}/vpn-imitation",
                    {"action": "disconnect"}
                )

        except ClientError as exc:
            self.snapshot = Snapshot(
                "error",
                detail=str(exc)
            )
        else:
            self.snapshot = Snapshot()
        return True