# Исполнитель удостоверяющего центра АС УЗСВ.
from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
import sqlite3
import sys

from uzsv.pki import certificate_result, make_crl, sign_csr
from lab.machine_api import MachineAPI

# Каталог хранения ключевых материалов C2S УЦ.
PKI = Path("/var/lib/uzsv-ca")

# Локальная база данных выполненных операций УЦ.
DB = PKI / "ca.sqlite"

# Подключение к локальной базе данных SQLite.
def open_db():
    conn = sqlite3.connect(DB)
    # Таблица хранит идентификаторы выполненных заданий и результаты соответствующих операций.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS completed(
            id TEXT PRIMARY KEY,
            result TEXT NOT NULL
        )
    """)
    # Локальный перечень отозванных сертификатов.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS revoked(
            serial TEXT PRIMARY KEY,
            moment TEXT NOT NULL
        )
    """)
    # История сформированных списков отзыва.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS crls(
            number INTEGER PRIMARY KEY,
            pem TEXT NOT NULL,
            at TEXT NOT NULL
        )
    """)
    return conn

# Выпуск персонального VPN-сертификата сотрудника.
def issue(body):
    # Получение имени субъекта будущего сертификата.
    cn = body["cn"]
    # Имя должно соответствовать установленному шаблону staff-ID.
    if not cn.startswith("staff-") or not cn[6:].isdigit():
        raise ValueError("Некорректное имя субъекта")
    # Подписание предварительно согласованного CSR с ограничением срока действия сертификата.
    cert = sign_csr(
        PKI,
        body["csr"],
        cn,
        "client",
        datetime.fromisoformat(body["expires_at"])
    )
    # Формирование результата выпуска сертификата.
    return certificate_result(cert)

# Формирование новой подписанной версии CRL.
def new_crl(conn):
    # Учет последней локальной версии и начального номера CRL.
    current = conn.execute(
        "SELECT coalesce(max(number), 1) FROM crls"
    ).fetchone()[0]
    bootstrap = PKI / "bootstrap-crl.number"
    floor = (
        int(bootstrap.read_text())
        if bootstrap.is_file()
        else 1
    )
    number = max(current, floor) + 1
    now = datetime.now(timezone.utc)
    # В новый список включаются все ранее отозванные сертификаты.
    revoked = [
        (serial, datetime.fromisoformat(moment))
        for serial, moment in conn.execute(
            "SELECT serial, moment FROM revoked"
        )
    ]
    pem = make_crl(PKI, revoked, number)
    # Сохранение сформированной версии в локальной базе УЦ.
    conn.execute(
        "INSERT INTO crls VALUES (?, ?, ?)",
        (number, pem, now.isoformat())
    )
    return pem

# Периодическое обновление и повторная публикация CRL.
def routine_crl(api):
    with open_db() as conn:
        conn.execute("BEGIN IMMEDIATE")

        latest = conn.execute(
            "SELECT pem, at FROM crls ORDER BY number DESC LIMIT 1"
        ).fetchone()

        # Формирование новой версии при отсутствии CRL
        # или по истечении 12 часов с момента его создания.
        if (
            not latest
            or datetime.now(timezone.utc)
            - datetime.fromisoformat(latest[1])
            >= timedelta(hours=12)
        ):
            pem = new_crl(conn)
        else:
            pem = latest[0]

    # Передача сохраненной версии на APP через машинный API.
    api.call("/crl", {"crl": pem})

# Выполнение операции в зависимости от типа задания.
def execute(conn, job):
    # Выпуск персонального VPN-сертификата.
    if job["kind"] == "issue":
        return issue(job["body"])
    # Регистрация отзыва и формирование нового подписанного CRL.
    if job["kind"] == "revoke-ca":
        serial = job["body"]["serial"]
        conn.execute(
            "INSERT OR IGNORE INTO revoked VALUES (?, ?)",
            (serial, datetime.now(timezone.utc).isoformat())
        )
        return {"crl": new_crl(conn)}
    # Неизвестные операции не выполняются.
    raise ValueError("Операция УЦ отсутствует")

# Опрос серверной части и обработка задания.
def poll(api):
    # Получение задания через защищенный машинный API.
    job = api.next()
    # При отсутствии заданий публикуется актуальный список отзыва.
    if not job:
        routine_crl(api)
        return
    with open_db() as conn:
        # Получение блокировки записи в SQLite для предотвращения конкурентной обработки.
        conn.execute("BEGIN IMMEDIATE")
        # Проверка факта предыдущего выполнения операции с таким же идентификатором.
        previous = conn.execute(
            "SELECT result FROM completed WHERE id=?",
            (job["id"],)
        ).fetchone()
        # При повторной выдаче задания используется ранее сохраненный результат.
        if previous:
            result = json.loads(previous[0])
        else:
            # Выполнение новой операции УЦ.
            result = execute(conn, job)
            # Сохранение результата до отправки в серверную часть АС УЗСВ.
            conn.execute(
                "INSERT INTO completed VALUES (?,?)",
                (
                    job["id"],
                    json.dumps(result)
                )
            )
    # Передача результата серверу приложений.
    api.complete(job, True, result)

# Точка входа исполнителя.
if __name__ == "__main__":
    # Специальный режим выпуска сертификата VPN-сервера Client-to-Site.
    if len(sys.argv) == 3 and sys.argv[1] == "server":
        # Чтение CSR VPN-сервера из указанного файла.
        source = Path(sys.argv[2]).read_text(
            encoding="ascii"
        )
        # Выпуск серверного сертификата головной площадки.
        cert = sign_csr(
            PKI,
            source,
            "gw-hq-c2s",
            "server",
            datetime.now(timezone.utc)
            + timedelta(days=180)
        )
        # Вывод открытого сертификата в формате PEM.
        print(certificate_result(cert)["pem"], end="")
    else:
        # Штатный режим получения и выполнения задания.
        poll(MachineAPI())