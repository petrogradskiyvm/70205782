# Привилегированные операции управления сетевым допуском Client-to-Site на шлюзе АС УЗСВ.
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

from cryptography import x509
from uzsv.pki import certificate_result, checked_crl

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

# Выбор разрешенной привилегированной операции.
def execute(task):

    # На текущем этапе поддерживается только установка сетевого допуска.
    if task["kind"] == "bind":
        return bind(task["body"])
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