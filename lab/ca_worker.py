# Исполнитель удостоверяющего центра АС УЗСВ.
from datetime import datetime
from pathlib import Path
import json
import sqlite3
import sys

from uzsv.pki import certificate_result, sign_csr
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

# Выполнение операции в зависимости от типа задания.
def execute(conn, job):

    # На текущем этапе поддерживается выпуск персональных VPN-сертификатов.
    if job["kind"] == "issue":
        return issue(job["body"])
    # Неизвестные операции не выполняются.
    raise ValueError("Операция УЦ отсутствует")

# Опрос серверной части и обработка задания.
def poll(api):
    # Получение задания через защищенный машинный API.
    job = api.next()
    # Завершение работы при отсутствии заданий.
    if not job:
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
        from datetime import timedelta, timezone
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