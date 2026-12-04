# Автономный демонстрационный клиент для предоставления прототипа программного обеспечения.
# Запросы обрабатываются в SQLite и памяти процесса.
from copy import deepcopy
import sqlite3
import secrets
from datetime import datetime, timezone
from uzsv.client import ClientError

# Учетные записи для демонстрационного режима.
DEMO_ACCOUNTS = {
    "sec_demo": (
        "sec",
        "Петров Алексей Сергеевич",
        "12345678"
    ),
    "net_demo": (
        "net",
        "Сидоров Дмитрий Андреевич",
        "12345678"
    ),
    "staff_demo": (
        "staff",
        "Иванов Иван Иванович",
        "12345678"
    ),
    "staff_two_demo": (
        "staff",
        "Смирнова Анна Александровна",
        "12345678"
    ),
}

# Демо-клиент хранит учебные данные и поддерживает интерфейс сетевого клиента.
class DemoClient:
    def __init__(self):
        self.url = "demo://local"
        self.token = None
        self.account = None
        # Каждый запуск получает собственную иллюстрационную базу в памяти.
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        with self.db:
            self.db.execute(
                "CREATE TABLE sites("
                "id INTEGER PRIMARY KEY, "
                "code TEXT UNIQUE, "
                "name TEXT NOT NULL)"
            )
            self.db.executemany(
                "INSERT INTO sites VALUES (?, ?, ?)",
                [
                    (1, "HQ", "Демо Центр"),
                    (2, "BRA", "Демо Филиал")
                ]
            )
        self.tables = {
            "gateways": [
                {
                    "id": 1,
                    "code": "hq",
                    "transport": "192.0.2.10",
                    "management": "10.64.30.11"
                }
            ],
            "segments": [
                {
                    "id": 1,
                    "site": "Демо Центр",
                    "label": "Сервис",
                    "network": "10.64.10.0/24"
                }
            ],
            "monitor": [
                {
                    "id": "hq",
                    "gateway": "hq",
                    "tunnel": "s2s",
                    "peers": 1,
                    "state": "Имитация",
                    "received_at": datetime.now(timezone.utc).isoformat()
                }
            ],
        }

    def close(self):
        self.token = None
        self.account = None
        self.db.close()

    def call(self, method, path, data=None):
        # Демонстрационный запрос обслуживается локальными учебными данными.
        if path == "/health/live" and method == "GET":
            return {"status": "live", "mode": "demo"}
        if path == "/health/ready" and method == "GET":
            # SQLite проверяется отдельно от PostgreSQL стенда.
            try:
                self.db.execute(
                    "SELECT id FROM sites LIMIT 1"
                ).fetchone()
            except sqlite3.Error as exc:
                raise ClientError(
                    "Учебная база SQLite недоступна."
                ) from exc
            return {
                "status": "ready",
                "mode": "demo",
                "database": "sqlite"
            }
        if path == "/v1/login" and method == "POST":
            return self.login(data or {})
        if not self.account or not self.token:
            raise ClientError("Войдите в систему.")
        if path == "/v1/me" and method == "GET":
            return self.account.copy()
        if path == "/v1/logout" and method == "POST":
            self.account = None
            self.token = None
            return {"status": "closed"}
        if path == "/v1/sites" and method == "GET":
            if self.account["role"] not in {"net", "sec"}:
                raise ClientError(
                    "Действие недоступно для этой роли."
                )
            return [
                dict(r)
                for r in self.db.execute(
                    "SELECT id,code,name FROM sites ORDER BY id"
                )
            ]
        if path.startswith("/v1/sites/") and method == "PUT":
            if self.account["role"] != "net":
                raise ClientError(
                    "Переименовать площадку может сетевой администратор."
                )
            item = path.rsplit("/", 1)[-1]
            label = (data or {}).get("label")
            if (
                not item.isdigit()
                or not isinstance(label, str)
                or not 2 <= len(label) <= 80
                or label != label.strip()
            ):
                raise ClientError(
                    "Проверьте номер и наименование площадки."
                )
            with self.db:
                cur = self.db.execute(
                    "UPDATE sites SET name=? WHERE id=?",
                    (label, int(item))
                )
                if cur.rowcount != 1:
                    raise ClientError("Площадка не найдена.")
            return {"id": int(item), "name": label}
        return self.resource(method, path, data)

    # Вход в демонстрации использует встроенные учетные записи.
    def login(self, data):
        login = data.get("username")
        password = data.get("password")
        if not isinstance(login, str) or not isinstance(password, str):
            raise ClientError(
                "Проверьте корректность введенных данных."
            )
        account = DEMO_ACCOUNTS.get(login)
        if not account or account[2] != password:
            raise ClientError("Вход отклонен. Проверьте правильность заполненных данных.")
        self.account = {
            "id": list(DEMO_ACCOUNTS).index(login) + 1,
            "username": login,
            "role": account[0],
            "display_name": account[1]
        }
        self.token = secrets.token_urlsafe(24)
        return {
            "token": self.token,
            "role": account[0],
            "username": login
        }
    # Административные реестры демонстрации используют ту же проверку роли.
    def resource(self, method, path, data):
        name = path.removeprefix("/v1/")
        if name in self.tables and method == "GET":
            if self.account["role"] == "staff":
                raise ClientError(
                    "Реестр доступен административным ролям."
                )
            return deepcopy(self.tables[name])
        raise ClientError(
            "Операция отсутствует в текущей демонстрации."
        )