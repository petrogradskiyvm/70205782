# Управление учетными записями и аудит административных операций.

from typing import Annotated, Literal
from fastapi import APIRouter, HTTPException, Request
from psycopg.errors import UniqueViolation
from psycopg.types.json import Jsonb
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
)
from uzsv.auth import hasher, identity, zone
from uzsv.db import audit, connect, one, rows
from uzsv.revoke import revoke_user

router = APIRouter(prefix="/v1")

# Роли, которым разрешен просмотр реестра пользователей.
ADMINS = {"net", "sec"}
Role = Literal["sec", "net", "staff"]
FullName = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        min_length=2,
        max_length=100,
    ),
]

class AccountName(BaseModel):
    # Запрещает передачу полей, не предусмотренных моделью данных.
    model_config = ConfigDict(extra="forbid")
    display_name: FullName
    @field_validator("display_name")
    @classmethod
    def printable(cls, value):
        # Исключает управляющие символы и переносы строк в ФИО.
        if not value.isprintable():
            raise ValueError("ФИО должно быть одной строкой")
        return value

class AccountCreate(AccountName):
    # Параметры создания учетной записи.
    username: str = Field(pattern=r"^[a-z][a-z0-9_-]{2,39}$")
    role: Role
    password: str = Field(
        min_length=8,
        max_length=128,
        repr=False,
    )

class AccountChange(AccountName):
    # Параметры изменения учетной записи.
    active: bool = Field(strict=True)
    # Исходные значения для обнаружения конкурентных изменений.
    expected_active: bool | None = Field(default=None, strict=True)
    expected_display_name: FullName | None = None

def account_event(db, actor, action, target, request, details):
    # Регистрация административных действий без сохранения паролей и токенов пользовательских сеансов.
    db.execute(
        """
        INSERT INTO audit
            (actor, action, target, outcome, zone, details)
        VALUES (%s, %s, %s, 'ok', %s, %s)
        """,
        (
            actor["username"],
            action,
            str(target),
            zone(request),
            Jsonb(details),
        ),
    )

def account_admin(db, request):
    # Транзакционная блокировка сериализует административные операции и предотвращает конфликтующие
    # изменения записей.
    db.execute("SELECT pg_advisory_xact_lock(64031)")
    # Изменение учетных записей разрешено администратору ИБ.
    return identity(db, request, {"sec"})

@router.get("/users")
def list_users(request: Request):
    # Получение реестра пользователей без хэшей паролей.
    with connect() as db:
        identity(db, request, ADMINS)
        return rows(
            db,
            """
            SELECT id, username, display_name, role, active
            FROM users
            ORDER BY id
            """,
        )

@router.post("/users", status_code=201)
def add_user(body: AccountCreate, request: Request):
    # Создание учетной записи с назначением прикладной роли.
    with connect() as db:
        actor = account_admin(db, request)
        try:
            # Пароль сохраняется в виде хэша Argon2id.
            row = one(
                db,
                """
                INSERT INTO users
                    (username, role, display_name, password_hash)
                VALUES (%s, %s, %s, %s)
                RETURNING id, username, role, display_name, active
                """,
                (
                    body.username,
                    body.role,
                    body.display_name,
                    hasher.hash(body.password),
                ),
            )
        except UniqueViolation as exc:
            raise HTTPException(409, "Логин занят") from exc
        account_event(
            db,
            actor,
            "user.create",
            row["id"],
            request,
            {"assigned_role": row["role"]},
        )
        return row

@router.put("/users/{uid}")
def edit_user(uid: int, body: AccountChange, request: Request):
    # Изменение ФИО и состояния учетной записи.
    with connect() as db:
        actor = account_admin(db, request)
        # Блокировка строки на время проверки и обновления данных.
        current = one(
            db,
            """
            SELECT id, role, display_name, active
            FROM users
            WHERE id = %s
            FOR NO KEY UPDATE
            """,
            (uid,),
        )
        if current is None:
            raise HTTPException(
                404,
                "Учетная запись не найдена",
            )
        # Предотвращение перезаписи данных, измененных другим администратором после открытия формы.
        if (
            body.expected_active is not None
            and body.expected_active != current["active"]
            or body.expected_display_name is not None
            and body.expected_display_name != current["display_name"]
        ):
            raise HTTPException(
                409,
                "Запись изменилась. Откройте ее заново",
            )
        if not body.active:
            # Сохранение одной действующей записи с полномочиями администратора ИБ.
            if current["role"] == "sec" and current["active"]:
                count = one(
                    db,
                    """
                    SELECT count(*) AS n
                    FROM users
                    WHERE role = 'sec' AND active
                    """,
                )
                if count["n"] <= 1:
                    raise HTTPException(
                        409,
                        "Требуется действующий администратор ИБ",
                    )
            # Предотвращение блокировки собственной учетной записи.
            if uid == actor["id"]:
                raise HTTPException(
                    409,
                    "Собственную запись нельзя заблокировать",
                )
        row = one(
            db,
            """
            UPDATE users
            SET display_name = %s, active = %s
            WHERE id = %s
            RETURNING id, username, role, display_name, active
            """,
            (body.display_name, body.active, uid),
        )
        # При блокировке пользователя прекращаются его сеансы приложения и инициируется отзыв VPN-допусков.
        if not body.active:
            db.execute(
                "DELETE FROM sessions WHERE user_id=%s",
                (uid,)
            )
            revoke_user(
                db,
                uid,
                actor["username"]
            )
        # Регистрация изменения персональных данных.
        if current["display_name"] != body.display_name:
            account_event(
                db,
                actor,
                "user.rename",
                uid,
                request,
                {"role": row["role"]},
            )
        # Регистрация блокировки/разблокировки записи.
        if current["active"] != body.active:
            action = "user.enable" if body.active else "user.disable"
            account_event(
                db,
                actor,
                action,
                uid,
                request,
                {
                    "role": row["role"],
                    "active": body.active,
                },
            )
        return row

# Модели данных для создания и переименования групп доступа.
class GroupBody(BaseModel):
    code: str = Field(pattern=r"^[a-z][a-z0-9_-]{2,29}$")
    name: str = Field(min_length=2, max_length=100)
class GroupRename(BaseModel):
    name: str = Field(min_length=2, max_length=100)

# Получение реестра групп с количеством участников.
@router.get("/groups")
def list_groups(request: Request):
    with connect() as db:
        identity(db, request, ADMINS)
        return rows(db, """
            SELECT g.id, g.code, g.name,
                   count(m.user_id) AS members
            FROM groups g
            LEFT JOIN group_members m ON m.group_id = g.id
            GROUP BY g.id
            ORDER BY g.id
        """)

# Создание группы с уникальным постоянным кодом.
@router.post("/groups", status_code=201)
def create_group(body: GroupBody, request: Request):
    with connect() as db:
        user = identity(db, request, {"sec"})
        try:
            row = one(db, """
                INSERT INTO groups (code, name)
                VALUES (%s, %s)
                RETURNING id
            """, (body.code, body.name.strip()))
        except UniqueViolation as exc:
            raise HTTPException(
                409, "Код группы занят"
            ) from exc
        audit(
            db, user["username"],
            "group.create", row["id"]
        )
        return row

# Изменение названия группы без изменения ее кода.
@router.put("/groups/{gid}")
def rename_group(gid: int, body: GroupRename, request: Request):
    with connect() as db:
        user = identity(db, request, {"sec"})
        row = one(db, """
            UPDATE groups
            SET name = %s
            WHERE id = %s
            RETURNING id
        """, (body.name.strip(), gid))
        if not row:
            raise HTTPException(404, "Группа не найдена")
        audit(db, user["username"], "group.rename", gid)
        return row

# Модель изменения членства пользователя в группе.
class Membership(BaseModel):
    user_id: int = Field(gt=0)
    enabled: bool

# Добавление и исключение сотрудников из групп доступа.
@router.put("/groups/{gid}/members")
def membership(gid: int, body: Membership, request: Request):
    with connect() as db:
        user = identity(db, request, {"sec"})
        group = one(db, """
            SELECT code
            FROM groups
            WHERE id = %s
            FOR SHARE
        """, (gid,))
        staff = one(db, """
            SELECT id
            FROM users
            WHERE id = %s AND role = 'staff'
            FOR NO KEY UPDATE
        """, (body.user_id,))
        if not group or not staff:
            raise HTTPException(
                404, "Группа или сотрудник не найдены"
            )
        if body.enabled:
            db.execute("""
                INSERT INTO group_members
                VALUES (%s, %s)
                ON CONFLICT DO NOTHING
            """, (gid, body.user_id))
        else:
            # Исключение пользователя из группы доступа.
            db.execute(
                """
                DELETE FROM group_members
                WHERE group_id=%s AND user_id=%s
                """,
                (gid, body.user_id)
            )
            # Исключение из группы преподавателей инициирует отзыв ранее предоставленных VPN-допусков.
            if group["code"] == "teachers":
                revoke_user(
                    db,
                    body.user_id,
                    user["username"]
                )
        audit(
            db, user["username"],
            "group.membership",
            f"{gid}/{body.user_id}"
        )
        return {"enabled": body.enabled}