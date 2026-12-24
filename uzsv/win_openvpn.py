# Взаимодействие АС УЗСВ с интерактивной службой OpenVPN.
# Запуск и контроль VPN-процесса в операционной системе Windows.

import ctypes as C
from ctypes import wintypes as W
from pathlib import Path
from subprocess import list2cmdline
from time import monotonic, sleep
import socket
import os

# Имя интерактивной службы OpenVPN.
SERVICE = "OpenVPNServiceInteractive"

# Именованный канал взаимодействия со службой.
PIPE = r"\\.\pipe\openvpn\service"

# Определение путей установки OpenVPN.
INSTALL = Path(
    os.environ.get("ProgramFiles", r"C:\Program Files")
) / "OpenVPN"

CONFIG = INSTALL / "config" / "AS-UZSV-managed.ovpn"
EXECUTABLE = INSTALL / "bin" / "openvpn.exe"

# Подключение системных библиотек Windows.
if os.name == "nt":
    kernel = C.WinDLL("kernel32", use_last_error=True)
    scm = C.WinDLL("advapi32", use_last_error=True)
    ipapi = C.WinDLL("iphlpapi", use_last_error=True)


# Настройка типов аргументов и возвращаемого значения функции Windows API.
def bind(dll, name, result, *arguments):
    function = getattr(dll, name)
    function.restype = result
    function.argtypes = arguments
    return function


# Преобразование ошибки Windows API в исключение Python.
def require(result):
    if not result:
        raise C.WinError(C.get_last_error())
    return result


# Получение идентификатора процесса интерактивной службы OpenVPN.
def service_pid():
    open_scm = bind(
        scm,
        "OpenSCManagerW",
        W.HANDLE,
        W.LPCWSTR,
        W.LPCWSTR,
        W.DWORD
    )
    open_svc = bind(
        scm,
        "OpenServiceW",
        W.HANDLE,
        W.HANDLE,
        W.LPCWSTR,
        W.DWORD
    )
    close = bind(
        scm,
        "CloseServiceHandle",
        W.BOOL,
        W.HANDLE
    )
    query = bind(
        scm,
        "QueryServiceStatusEx",
        W.BOOL,
        W.HANDLE,
        W.DWORD,
        W.LPVOID,
        W.DWORD,
        C.POINTER(W.DWORD)
    )
    # Подключение к диспетчеру служб Windows.
    manager = require(open_scm(None, None, 1))
    try:
        # Получение дескриптора службы OpenVPN.
        service = require(
            open_svc(manager, SERVICE, 4)
        )
        try:
            # Структура SERVICE_STATUS_PROCESS.
            status = (W.DWORD * 9)()
            size = W.DWORD()
            require(
                query(
                    service,
                    0,
                    C.byref(status),
                    C.sizeof(status),
                    C.byref(size)
                )
            )
            # Проверка состояния службы.
            if status[1] != 4 or status[7] == 0:
                raise RuntimeError(
                    "Интерактивная служба OpenVPN не запущена."
                )
            return status[7]
        finally:
            close(service)
    finally:
        close(manager)


# Запуск OpenVPN через штатную интерактивную службу.
# Используется только заранее установленный управляемый профиль.
def launch(directory, port):
    if os.name != "nt":
        raise RuntimeError(
            "Для реального VPN необходима Windows."
        )
    # Проверка наличия OpenVPN и управляемой конфигурации.
    if not CONFIG.is_file() or not EXECUTABLE.is_file():
        raise RuntimeError(
            "Установите OpenVPN и управляемую конфигурацию по 6.4.А."
        )
    # Получение доверенного PID интерактивной службы.
    expected = service_pid()
    wait = bind(
        kernel,
        "WaitNamedPipeW",
        W.BOOL,
        W.LPCWSTR,
        W.DWORD
    )
    create = bind(
        kernel,
        "CreateFileW",
        W.HANDLE,
        W.LPCWSTR,
        W.DWORD,
        W.DWORD,
        W.LPVOID,
        W.DWORD,
        W.DWORD,
        W.HANDLE
    )
    pipe_owner = bind(
        kernel,
        "GetNamedPipeServerProcessId",
        W.BOOL,
        W.HANDLE,
        C.POINTER(W.ULONG)
    )
    set_mode = bind(
        kernel,
        "SetNamedPipeHandleState",
        W.BOOL,
        W.HANDLE,
        C.POINTER(W.DWORD),
        W.LPVOID,
        W.LPVOID
    )
    write = bind(
        kernel,
        "WriteFile",
        W.BOOL,
        W.HANDLE,
        W.LPCVOID,
        W.DWORD,
        C.POINTER(W.DWORD),
        W.LPVOID
    )
    peek = bind(
        kernel,
        "PeekNamedPipe",
        W.BOOL,
        W.HANDLE,
        W.LPVOID,
        W.DWORD,
        W.LPVOID,
        C.POINTER(W.DWORD),
        W.LPVOID
    )
    read = bind(
        kernel,
        "ReadFile",
        W.BOOL,
        W.HANDLE,
        W.LPVOID,
        W.DWORD,
        C.POINTER(W.DWORD),
        W.LPVOID
    )
    close = bind(
        kernel,
        "CloseHandle",
        W.BOOL,
        W.HANDLE
    )
    # Ожидание доступности именованного канала.
    require(wait(PIPE, 1200))
    # Открытие канала для чтения и записи.
    pipe = create(
        PIPE,
        0xC0000000,
        0,
        None,
        3,
        0,
        None
    )
    if pipe is None or pipe == C.c_void_p(-1).value:
        raise C.WinError(C.get_last_error())
    try:
        # Проверка принадлежности канала интерактивной службе OpenVPN.
        owner = W.ULONG()
        require(
            pipe_owner(pipe, C.byref(owner))
        )
        if owner.value != expected:
            raise RuntimeError(
                "Владелец канала OpenVPN не совпадает с SCM."
            )
        # Переключение канала в режим чтения сообщений.
        require(
            set_mode(
                pipe,
                C.byref(W.DWORD(2)),
                None,
                None
            )
        )
        # Формирование ограниченного набора параметров запуска.
        options = list2cmdline([
            "--config",
            str(CONFIG),
            "--management",
            "127.0.0.1",
            str(port)
        ])
        # Формирование запроса к интерактивной службе.
        request = (
                str(directory)
                + "\0"
                + options
                + "\0\0"
        ).encode("utf-16-le")
        sent = W.DWORD()
        # Передача запроса.
        require(
            write(
                pipe,
                request,
                len(request),
                C.byref(sent),
                None
            )
        )
        if sent.value != len(request):
            raise RuntimeError(
                "Служба не приняла запрос запуска полностью."
            )
        # Ожидание подтверждения запуска OpenVPN.
        available = W.DWORD()
        until = monotonic() + 6
        while monotonic() < until:
            require(
                peek(
                    pipe,
                    None,
                    0,
                    None,
                    C.byref(available),
                    None
                )
            )
            if available.value:
                break
            sleep(0.05)
        # Ограничение размера ответа и времени ожидания.
        if not 0 < available.value <= 4096:
            raise RuntimeError(
                "Истекло ожидание подтверждения службы."
            )
        buffer = C.create_string_buffer(4096)
        count = W.DWORD()
        require(
            read(
                pipe,
                buffer,
                len(buffer),
                C.byref(count),
                None
            )
        )
        # Разбор ответа интерактивной службы.
        result = (
            buffer.raw[:count.value]
            .decode("utf-16-le")
            .rstrip("\0")
            .splitlines()
        )
        # Проверка успешного запуска и наличия PID.
        if (
                len(result) != 3
                or result[0] != "0x00000000"
                or result[2] != "Process ID"
        ):
            code = (
                result[0]
                if result and result[0].startswith("0x")
                else "неизвестен"
            )

            raise RuntimeError(
                f"Служба отклонила запуск. Код {code[:10]}."
            )
        # Создание объекта управления запущенным процессом.
        return Process(int(result[1], 16))
    finally:
        close(pipe)


# Управление конкретным экземпляром процесса OpenVPN.
class Process:
    def __init__(self, pid):
        self.pid = pid
        open_process = bind(
            kernel,
            "OpenProcess",
            W.HANDLE,
            W.DWORD,
            W.BOOL,
            W.DWORD
        )
        # Получение дескриптора запущенного процесса.
        self.can_terminate = True
        try:
            self.handle = require(
                open_process(0x100401, False, pid)
            )
        except PermissionError:
            # При отказе Windows используются права проверки состояния процесса и ожидания его завершения.
            self.can_terminate = False
            self.handle = require(
                open_process(0x100400, False, pid)
            )
        try:
            query = bind(
                kernel,
                "QueryFullProcessImageNameW",
                W.BOOL,
                W.HANDLE,
                W.DWORD,
                W.LPWSTR,
                C.POINTER(W.DWORD)
            )
            path = C.create_unicode_buffer(32768)
            size = W.DWORD(len(path))
            # Получение фактического пути исполняемого файла.
            require(
                query(
                    self.handle,
                    0,
                    path,
                    C.byref(size)
                )
            )
            # Проверка принадлежности процесса OpenVPN.
            if (
                    os.path.normcase(path.value)
                    != os.path.normcase(str(EXECUTABLE))
            ):
                raise RuntimeError(
                    "Служба запустила неожиданный исполняемый файл."
                )
        except BaseException:
            self.close()
            raise

    # Ожидание завершения процесса.
    def wait(self, milliseconds):
        wait = bind(
            kernel,
            "WaitForSingleObject",
            W.DWORD,
            W.HANDLE,
            W.DWORD
        )
        code = wait(self.handle, milliseconds)
        if code == 0:
            return True
        # WAIT_TIMEOUT.
        if code == 258:
            return False
        raise C.WinError(C.get_last_error())

    # Принудительное завершение процесса, если штатное завершение невозможно.
    def terminate(self):
        if self.wait(0):
            return
        # Запрет принудительного завершения без соответствующего права.
        if not self.can_terminate:
            raise PermissionError(
                "Принудительное завершение процесса OpenVPN недоступно"
            )
        stop = bind(
            kernel,
            "TerminateProcess",
            W.BOOL,
            W.HANDLE,
            W.UINT
        )
        if not stop(self.handle, 1):
            error = C.get_last_error()
            if not self.wait(0):
                raise C.WinError(error)

    # Освобождение дескриптора процесса.
    def close(self):
        bind(
            kernel,
            "CloseHandle",
            W.BOOL,
            W.HANDLE
        )(self.handle)


# Проверка принадлежности управляющего TCP-соединения конкретному запущенному процессу OpenVPN.
def controller_peer(peer, destination, pid):
    query = bind(
        ipapi,
        "GetExtendedTcpTable",
        W.DWORD,
        W.LPVOID,
        C.POINTER(W.ULONG),
        W.BOOL,
        W.ULONG,
        W.DWORD,
        W.ULONG
    )
    size = W.ULONG(0)
    # TCP_TABLE_OWNER_PID_ALL.
    args = (False, socket.AF_INET, 5, 0)
    # Получение системной таблицы TCP-соединений.
    for _ in range(4):
        if size.value > 2_000_000:
            break
        table = (
            C.create_string_buffer(size.value)
            if size.value
            else None
        )
        status = query(
            table,
            C.byref(size),
            *args
        )
        # Увеличение буфера при необходимости.
        if status == 122:
            continue
        if status != 0 or table is None:
            raise OSError(
                "Не удалось проверить владельца TCP-соединения."
            )
        data = table.raw[:size.value]
        break
    else:
        raise OSError(
            "Таблица TCP меняется слишком быстро."
        )
    # Ограничение максимального размера таблицы.
    if size.value > 2_000_000:
        raise OSError(
            "Таблица TCP превышает предел."
        )
    if len(data) < 4:
        return False
    count = min(
        int.from_bytes(data[:4], "little"),
        (len(data) - 4) // 24
    )
    # Поиск установленного TCP-соединения с совпадающими адресами, портами и PID.
    for start in range(4, 4 + 24 * count, 24):
        row = data[start:start + 24]
        if (
                row[0:4] == b"\x05\0\0\0"
                and row[4:8] == socket.inet_aton(peer[0])
                and int.from_bytes(row[8:10], "big") == peer[1]
                and row[12:16] == socket.inet_aton(destination[0])
                and int.from_bytes(row[16:18], "big") == destination[1]
                and int.from_bytes(row[20:24], "little") == pid
        ):
            return True
    return False