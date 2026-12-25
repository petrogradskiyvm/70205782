# Модуль управления версиями межплощадочной сетевой политики.
# Обеспечивает создание, просмотр и согласование версий, разграничение полномочий администраторов и регистрацию
# соответствующих событий аудита.

from fastapi import APIRouter, HTTPException, Request
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field, StrictInt, StrictBool

from uzsv.auth import identity
from uzsv.db import audit, connect, one, rows
from uzsv.rules import checked_rule, digest_policy

router = APIRouter(prefix="/v1")

# Модель параметров создаваемой сетевой политики.
# Строгая проверка типов исключает неявное преобразование входных параметров сетевого правила.
class PolicyBody(BaseModel):
    source: str
    destination: str
    port: StrictInt
    permitted: StrictBool

# Модель подтверждения согласуемой версии политики.
# Контрольная сумма должна содержать 64 шестнадцатеричных символа в нижнем регистре.
class Approval(BaseModel):
    digest: str = Field(pattern=r"^[0-9a-f]{64}$")

# Получение версии сетевой политики с блокировкой записи.
# Изменение допускается только при нахождении версии в ожидаемом состоянии.
def find_policy(db, pid, state):
    item = one(
        db,
        "SELECT * FROM policy_versions WHERE id=%s FOR UPDATE",
        (pid,)
    )
    if not item:
        raise HTTPException(
            404,
            "Версия отсутствует"
        )
    if item["state"] != state:
        raise HTTPException(
            409,
            "Состояние версии изменилось"
        )
    return item

# Получение реестра версий межплощадочной сетевой политики.
# Просмотр доступен сетевому администратору и администратору информационной безопасности.
@router.get("/policies")
def policies(request: Request):
    with connect() as db:
        identity(db, request, {"net", "sec"})
        return rows(db, """
            SELECT p.id,
                   p.spec->>'source' AS source,
                   p.spec->>'destination' AS destination,
                   p.spec->>'permitted' AS permitted,
                   p.digest,
                   p.state,
                   (
                       SELECT count(*)
                       FROM policy_receipts r
                       WHERE r.version = p.id
                         AND r.seen_at IS NOT NULL
                   ) AS confirmed
            FROM policy_versions p
            ORDER BY p.id DESC
        """)

# Формирование черновика новой версии сетевой политики.
# Вместе с параметрами правила сохраняются базовые версии политики обоих исполнительных VPN-шлюзов.
def draft(db, actor, rule):
    bases = {
        record["target"]: record["version"]
        for record in rows(
            db,
            "SELECT target, version FROM policy_targets"
        )
    }
    spec = dict(rule, bases=bases)
    digest = digest_policy(spec)
    item = one(db, """
        INSERT INTO policy_versions (
            creator,
            spec,
            digest,
            state
        )
        VALUES (%s, %s, %s, 'draft')
        RETURNING id, digest, state
    """, (actor["id"], Jsonb(spec), digest))
    # Регистрация создания версии в журнале аудита.
    audit(
        db,
        actor["username"],
        "policy.draft",
        item["id"]
    )
    return item

# Создание новой версии межплощадочной сетевой политики.
# Операция доступна только сетевому администратору.
@router.post("/policies", status_code=201)
def draft_policy(body: PolicyBody, request: Request):
    with connect() as db:
        actor = identity(db, request, {"net"})
        try:
            rule = checked_rule(**body.model_dump())
        except ValueError as exc:
            raise HTTPException(
                422,
                str(exc)
            ) from exc
        return draft(db, actor, rule)

# Согласование версии сетевой политики.
# Операция доступна только администратору ИБ.
# Проверяется контрольная сумма согласуемой версии и соблюдение принципа разделения полномочий.
@router.post("/policies/{pid}/approve")
def approve_policy(
    pid: int,
    body: Approval,
    request: Request
):
    with connect() as db:
        actor = identity(db, request, {"sec"})

        policy = find_policy(db, pid, "draft")
        if (
            policy["creator"] == actor["id"]
            or body.digest != policy["digest"]
        ):
            raise HTTPException(
                409,
                "Не совпали исполнитель или хеш"
            )
        db.execute("""
            UPDATE policy_versions
            SET approver = %s,
                state = 'approved'
            WHERE id = %s
        """, (actor["id"], pid))
        # Регистрация согласования версии в журнале аудита.
        audit(
            db,
            actor["username"],
            "policy.approve",
            pid
        )
        return {
            "state": "approved",
            "id": pid
        }