# Привилегированные операции управления сетевым допуском Client-to-Site на шлюзе АС УЗСВ.
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile

from cryptography import x509
from uzsv.pki import certificate_result, checked_crl, verify_crl
from lab.policy_apply import apply_policy, restore_policy

# Каталог конфигурации и ключевых материалов C2S.
BASE = Path("/etc/openvpn/uzsv-c2s")

# Файл блокировки для последовательного выполнения привилегированных операций.
LOCK = Path("/run/uzsv-act.lock")

# Фиксированный VPN-адрес учебного клиента.
ADDRESS = "10.64.110.10"

# Абсолютный путь к программе управления nftables.
NST = "/usr/sbin/nft"

# Запуск внешней программы с ограничением времени выполнения.
# Аргументы передаются непосредственно программе, без интерпретации командной оболочкой.
def run(*args, input=None):
    return subprocess.run(
        args,
        input=input,
        text=True,
        timeout=5,
        capture_output=True,
        check=True
    ).stdout

# Атомарная запись конфигурационного файла.
def atom(path, text, mode=0o600):
    # Создание временного файла в том же каталоге, где будет находиться итоговый файл.
    fd, name = tempfile.mkstemp(
        dir=path.parent,
        prefix=".uzsv-"
    )
    try:
        with os.fdopen(
            fd,
            "w",
            encoding="utf-8",
            newline="\n"
        ) as out:
            # Запись нового содержимого и установка ограниченных прав доступа.
            out.write(text)
            os.fchmod(out.fileno(), mode)
            # Сохранение буферизованных данных на диск.
            out.flush()
            os.fsync(out.fileno())
        # Атомарная замена итогового файла.
        os.replace(name, path)
    finally:
        # Удаление временного файла при возникновении ошибки.
        if os.path.exists(name):
            os.unlink(name)

# Получение минимально допустимого номера CRL.
def floor():
    file = BASE / "crl.number"
    return (
        int(file.read_text())
        if file.exists()
        else 1
    )

# Закрытие сетевого допуска посредством очистки набора разрешенных адресов nftables.
def close_access():
    run(
        NST,
        "flush",
        "set",
        "inet",
        "uzsv",
        "staff_allow"
    )

# Получение сведений о текущем локальном допуске.
def current():
    p = BASE / "binding.json"

    return (
        json.loads(p.read_text())
        if p.exists()
        else None
    )

# Проверка сертификата и установка сетевого допуска.
def bind(body):
    # Проверка имени субъекта сертификата.
    cn = body["cn"]
    if not re.fullmatch(r"staff-[1-9][0-9]{0,8}", cn):
        raise ValueError("Неизвестный шаблон имени")
    # Проверка занятости единственного учебного слота.
    # Повторное применение допуска для того же сертификата разрешается.
    old = current()
    if old and old["serial"] != body["serial"]:
        raise ValueError("Слот занят")
    # Проверка подписи, срока действия и версии CRL.
    crl, number = checked_crl(
        BASE / "crl.pem",
        BASE / "ca.crt",
        floor()
    )
    # Загрузка доверенного сертификата C2S УЦ.
    ca = x509.load_pem_x509_certificate(
        (BASE / "ca.crt").read_bytes()
    )
    # Загрузка сертификата сотрудника.
    cert = x509.load_pem_x509_certificate(
        body["pem"].encode("ascii")
    )
    # Проверка издателя и подписи сертификата.
    cert.verify_directly_issued_by(ca)
    # Получение подтвержденных метаданных сертификата.
    info = certificate_result(cert)
    # Проверка имени, серийного номера и отсутствия сертификата в списке отзыва.
    if (
        info["cn"] != cn
        or info["serial"] != body["serial"]
        or crl.get_revoked_certificate_by_serial_number(
            cert.serial_number
        )
    ):
        raise ValueError(
            "Сертификат не соответствует допуску"
        )
    # Срок предоставления доступа не может превышать срок действия клиентского сертификата.
    expires = min(
        datetime.fromisoformat(body["expires_at"]),
        cert.not_valid_after_utc
    )
    # Определение оставшегося времени доступа в секундах.
    lifetime = int(
        (
            expires - datetime.now(timezone.utc)
        ).total_seconds()
    )
    # Запрет истекших допусков и ограничение максимального срока доступа 30 сутками.
    if not 0 < lifetime <= 30 * 86400:
        raise ValueError("Недопустимый срок")
    # Закрытие сетевого доступа перед обновлением параметров локального допуска.
    close_access()
    # Сохранение номера принятой версии CRL.
    atom(
        BASE / "crl.number",
        str(number)
    )
    # Создание индивидуальной конфигурации OpenVPN, назначающей сотруднику фиксированный VPN-адрес.
    atom(
        BASE / "ccd" / cn,
        "ifconfig-push 10.64.110.10 255.255.255.0\n"
    )
    # Сохранение подтвержденных реквизитов допуска.
    saved = {
        "cn": cn,
        "serial": info["serial"],
        "expires_at": expires.isoformat()
    }
    atom(
        BASE / "binding.json",
        json.dumps(saved)
    )
    # Формирование правила ограниченного по времени разрешения доступа в наборе nftables.
    line = (
        f"add element inet uzsv staff_allow "
        f"{{ {ADDRESS} timeout {lifetime}s }}\n"
    )
    # Предварительная проверка синтаксиса правила.
    run(
        NST,
        "-c",
        "-f",
        "-",
        input=line
    )
    # Применение правила межсетевого экранирования.
    run(
        NST,
        "-f",
        "-",
        input=line
    )
    # Проверка фактического наличия разрешенного адреса.
    run(
        NST,
        "get",
        "element",
        "inet",
        "uzsv",
        "staff_allow",
        "{",
        ADDRESS,
        "}"
    )
    # Возврат результата выполнения операции.
    return {
        "serial": info["serial"],
        "bound": True
    }

# Обмен командами с локальным интерфейсом управления OpenVPN.
def management(command, stop):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(2)
        sock.connect("/run/uzsv-c2s.sock")
        with sock.makefile("rwb") as io:
            io.write((command + "\n").encode("ascii"))
            io.flush()
            lines = []
            for _ in range(500):
                line = io.readline().decode(
                    "ascii", "replace"
                ).strip()
                if not line:
                    break
                lines.append(line)
                if stop(line):
                    return lines
    raise RuntimeError(
        "Команда управления не получила завершающий ответ"
    )

# Принудительное завершение VPN-сеанса по имени субъекта сертификата.
def kill_peer(cn):
    # Проверка допустимого формата имени субъекта.
    if not re.fullmatch(r"staff-[1-9][0-9]{0,8}", cn):
        raise ValueError("Недопустимый идентификатор сеанса")
    # При отсутствии сокета служба C2S останавливается целиком.
    if not Path("/run/uzsv-c2s.sock").exists():
        run(
            "/usr/bin/systemctl",
            "stop",
            "openvpn-server@c2s"
        )
        return
    # После команды kill отсутствие сеанса проверяется по свежему статусу.
    management(
        "kill " + cn,
        lambda line: line.startswith(("SUCCESS:", "ERROR:"))
    )
    after = management(
        "status 3",
        lambda line: line == "END"
    )
    # Наличие сотрудника среди действующих подключений означает, что завершение его VPN-сеанса не подтверждено.
    if any(
        line.startswith("CLIENT_LIST\t" + cn + "\t")
        for line in after
    ):
        raise RuntimeError("Остался действующий сеанс")

# Установка проверенной версии CRL на VPN-шлюзе.
def install_crl(body):
    # Проверка издателя, подписи, срока действия и номера версии CRL.
    crl, number = verify_crl(
        body["crl"],
        BASE / "ca.crt",
        floor()
    )
    # Номер подписанного списка должен соответствовать номеру задания.
    if number != body["number"]:
        raise ValueError("Неверная версия CRL")
    old = BASE / "crl.pem"
    # Нельзя повторно использовать номер версии с другим содержимым.
    if (
        number == floor()
        and old.exists()
        and old.read_text() != body["crl"]
    ):
        raise ValueError("Повтор номера с другим содержимым")
    # CRL и номер версии записываются через существующую функцию atom.
    atom(old, body["crl"], 0o644)
    atom(BASE / "crl.number", str(number))
    return crl

# Отзыв сертификата, закрытие допуска и завершение VPN-сеанса.
def apply_revoke(body):
    cn = body["cn"]
    serial = body["serial"]
    # Проверка допустимого идентификатора сотрудника.
    if not re.fullmatch(r"staff-[1-9][0-9]{0,8}", cn):
        raise ValueError("Недопустимый идентификатор сеанса")
    # Получение текущего локального допуска.
    member = current()
    # Проверка полученного списка отозванных сертификатов.
    crl, number = verify_crl(
        body["crl"],
        BASE / "ca.crt"
    )
    if number != body["number"]:
        raise ValueError("Неверная версия CRL")
    # Подтверждение наличия отзываемого сертификата в CRL.
    if crl.get_revoked_certificate_by_serial_number(
        int(serial)
    ) is None:
        raise ValueError(
            "В CRL отсутствует серийный номер сертификата"
        )
    # Закрывается только допуск, соответствующий отзываемому сертификату.
    matched = (
        member is not None
        and member["serial"] == serial
    )
    if matched:
        if member["cn"] != cn:
            raise ValueError(
                "Имя субъекта не соответствует допуску"
            )
        close_access()
        (BASE / "ccd" / cn).unlink(missing_ok=True)
    # Устаревший список не может заменить более новую версию CRL.
    if number >= floor():
        install_crl(body)

    else:
        actual, _ = checked_crl(
            BASE / "crl.pem",
            BASE / "ca.crt",
            floor()
        )

        if actual.get_revoked_certificate_by_serial_number(
            int(serial)
        ) is None:
            raise ValueError(
                "Новый список обязан сохранять отзыв"
            )
    # Принудительное завершение VPN-сеанса.
    kill_peer(cn)
    # Реквизиты локального допуска удаляются после подтверждения разрыва.
    if matched:
        (BASE / "binding.json").unlink(missing_ok=True)
    # Подтверждение успешного выполнения задания на отзыв.
    return {
        "serial": serial,
        "closed": True,
        "number": floor()
    }

# Периодический контроль CRL и срока действия локального допуска.
def watch():
    # Проверка актуальности доверенного списка отзыва.
    try:
        crl, _ = checked_crl(
            BASE / "crl.pem",
            BASE / "ca.crt",
            floor()
        )
    except (OSError, ValueError, x509.ExtensionNotFound):
        # При недействительном CRL закрывается контур Client-to-Site.
        close_access()
        run(
            "/usr/bin/systemctl",
            "stop",
            "openvpn-server@c2s"
        )
        return {"isolated": True}
    # Получение текущего локального допуска.
    member = current()
    if member and (
        datetime.fromisoformat(member["expires_at"])
        <= datetime.now(timezone.utc)
        or crl.get_revoked_certificate_by_serial_number(
            int(member["serial"])
        ) is not None
    ):
        # Закрытие сетевого допуска при истечении срока или отзыве сертификата.
        close_access()
        (BASE / "ccd" / member["cn"]).unlink(
            missing_ok=True
        )
        kill_peer(member["cn"])
        (BASE / "binding.json").unlink(
            missing_ok=True
        )
    return {"isolated": False}

# Выбор разрешенной привилегированной операции.
def execute(task):
    # Определение принадлежности исполнительного узла к головной площадке или филиалу.
    hostname = socket.gethostname().split(".")[0].lower()
    expected = {
        "hq-gw": "hq",
        "bra-gw": "bra"
    }.get(hostname)
    if expected is None:
        raise ValueError(
            "Неизвестный исполнительный узел"
        )
    # Применение согласованной версии сетевой политики.
    # Операция доступна обоим VPN-шлюзам.
    if task["kind"] == "policy":
        return apply_policy(
            task["body"],
            run,
            atom,
            expected
        )
    # Восстановление последней сохраненной версии межплощадочной сетевой политики.
    if task["kind"] == "restore-policy":
        return restore_policy(run)
    # Операции персонального Client-to-Site VPN-доступа разрешены только на шлюзе головной площадки.
    if expected != "hq":
        raise ValueError(
            "Операция доступна только на HQ"
        )
    # Предоставление или повторная сверка существующего персонального VPN-допуска.
    # В обоих случаях проверяются сертификат, действующая CRL и срок предоставления доступа.
    if task["kind"] in ("bind", "rebind"):
        return bind(task["body"])
    # Отзыв сертификата и прекращение действующего VPN-сеанса.
    if task["kind"] == "revoke-gw":
        return apply_revoke(task["body"])
    # Обновление списка отозванных сертификатов.
    if task["kind"] == "refresh-crl":
        body = task["body"]
        if body["number"] >= floor():
            install_crl(body)
        else:
            # Перед подтверждением проверяется актуальная локальная версия.
            checked_crl(
                BASE / "crl.pem",
                BASE / "ca.crt",
                floor()
            )
        return {"number": floor()}
    # Периодическая проверка действительности допуска.
    if task["kind"] == "watch":
        return watch()
    # Произвольные и неизвестные операции запрещены.
    raise ValueError("Операция не разрешена")

# Точка входа привилегированного исполнителя.
if __name__ == "__main__":
    import sys
    # Чтение задания из стандартного потока ввода.
    # Максимальный допустимый объем — 65537 байт.
    raw = sys.stdin.buffer.read(65537)

    if len(raw) > 65536:
        sys.exit(2)

    # Блокировка предотвращает одновременное изменение
    # локального допуска несколькими процессами.
    with LOCK.open("a") as lock:

        fcntl.flock(
            lock,
            fcntl.LOCK_EX
        )

        print(
            json.dumps(
                execute(json.loads(raw))
            )
        )