# Модуль управления версиями межплощадочной сетевой политики.
# Обеспечивает создание, просмотр и согласование версий, разграничение полномочий администраторов и регистрацию
# соответствующих событий аудита.

from uuid import UUID
from fastapi import APIRouter, HTTPException, Request
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field, StrictInt, StrictBool

from uzsv.auth import identity
from uzsv.db import audit, connect, one, rows
from uzsv.rules import CENTRAL, BRANCH, checked_rule, digest_policy
from uzsv.jobs import enqueue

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

# Применение согласованной версии межплощадочной сетевой политики.
# Операция доступна только сетевому администратору.
# Для каждого VPN-шлюза формируется отдельное задание, выполнение которого должно быть подтверждено исполнителем.
@router.post("/policies/{pid}/apply", status_code=202)
def apply(pid: int, request: Request):
    with connect() as db:
        actor = identity(db, request, {"net"})
        # Транзакционная блокировка предотвращает одновременное применение нескольких версий политики.
        db.execute(
            "SELECT pg_advisory_xact_lock(64032)"
        )
        # Повторный запрос не приводит к созданию дублирующих заданий на применение политики.
        old = one(
            db,
            "SELECT state FROM policy_versions WHERE id=%s",
            (pid,)
        )
        if old and old["state"] in ("applying", "applied"):
            return old
        # Запрет применения новой версии при наличии незавершенного изменения сетевой политики.
        if one(db, """
            SELECT id
            FROM policy_versions
            WHERE state='applying'
            LIMIT 1
        """):
            raise HTTPException(
                409,
                "Есть незавершенное изменение"
            )
        # Получение согласованной версии политики.
        item = find_policy(db, pid, "approved")
        # Получение действующих версий обоих VPN-шлюзов.
        targets = rows(db, """
            SELECT target, version
            FROM policy_targets
            ORDER BY target
        """)
        bases = item["spec"]["bases"]
        # Проверка разделения полномочий, состава шлюзов и соответствия их действующих версий базовым.
        if (
            item["approver"] == actor["id"]
            or set(bases) != {"hq", "bra"}
            or {target["target"] for target in targets}
            != {"hq", "bra"}
            or any(
                bases[target["target"]] != target["version"]
                for target in targets
            )
        ):
            raise HTTPException(
                409,
                "Базовые версии или состав шлюзов изменились"
            )
        # Создание отдельного задания для каждого шлюза.
        for target in targets:
            name = target["target"]
            jid = enqueue(
                db,
                name,
                "policy",
                {
                    "version": pid,
                    "digest": item["digest"],
                    "spec": item["spec"],
                    "target": name
                }
            )
            # Регистрация ожидаемого подтверждения применения версии конкретным исполнителем.
            db.execute("""
                INSERT INTO policy_receipts (
                    version,
                    target,
                    job_id
                )
                VALUES (%s, %s, %s)
            """, (pid, name, jid))
        # Перевод политики в состояние исполнения.
        db.execute("""
            UPDATE policy_versions
            SET state='applying'
            WHERE id=%s
        """, (pid,))
        # Регистрация инициирования применения политики в журнале аудита.
        audit(
            db,
            actor["username"],
            "policy.apply",
            pid
        )
        return {"state": "applying"}

# Получение реестра заданий исполнительным узлам.
# Просмотр доступен сетевому администратору
# и администратору информационной безопасности.
# В реестр не передаются криптографические материалы
# и внутреннее содержимое заданий.

@router.get("/jobs")
def job_list(request: Request):
    with connect() as db:
        identity(db, request, {"net", "sec"})

        return rows(db, """
            SELECT id,
                   request_id,
                   target,
                   kind,
                   state,
                   attempts,
                   created_at,
                   lease_until
            FROM jobs
            ORDER BY created_at DESC
            LIMIT 200
        """)


# Формирование новой версии сетевой политики
# на основании ранее примененной версии.
# Откат не изменяет историю уже исполненных политик.

@router.post(
    "/policies/rollback/{pid}",
    status_code=201
)
def rollback(pid: int, request: Request):
    with connect() as db:
        actor = identity(db, request, {"net"})

        # Согласование операции с механизмом применения
        # версий межплощадочной сетевой политики.
        db.execute(
            "SELECT pg_advisory_xact_lock(64032)"
        )

        # Запрет создания отката при наличии
        # незавершенного применения другой версии.
        if one(db, """
            SELECT id
            FROM policy_versions
            WHERE state='applying'
            LIMIT 1
        """):
            raise HTTPException(
                409,
                "Сначала завершите сверку "
                "незаконченной версии"
            )

        # Нулевая версия соответствует исходной
        # разрешающей политике учебного стенда.
        if pid == 0:
            rule = checked_rule(
                CENTRAL,
                BRANCH,
                443,
                True
            )

        else:
            # Получение параметров ранее примененной версии.
            prior = find_policy(
                db,
                pid,
                "applied"
            )

            rule = checked_rule(**{
                key: prior["spec"][key]
                for key in (
                    "source",
                    "destination",
                    "port",
                    "permitted"
                )
            })

        # Формирование нового черновика с актуальными
        # базовыми версиями обоих VPN-шлюзов.
        restored = draft(
            db,
            actor,
            rule
        )

        # Регистрация исходной и новой версий политики.
        audit(
            db,
            actor["username"],
            "policy.rollback.request",
            f"{pid}/{restored['id']}"
        )

        return restored


# Повторное исполнение задания сетевой политики, завершившегося подтвержденной ошибкой.
# Используется существующий идентификатор задания.
@router.post(
    "/jobs/{jid}/retry",
    status_code=202
)
def retry(jid: UUID, request: Request):
    with connect() as db:
        actor = identity(db, request, {"net"})
        # Повтор допускается только для ошибочного задания незавершенной политики, подтверждение которой еще не получено.
        job = one(db, """
            UPDATE jobs AS j
            SET state='queued',
                lease_until=NULL,
                result=NULL
            FROM policy_receipts AS r
            JOIN policy_versions AS p
                ON p.id=r.version
            WHERE j.id=%s
              AND j.state='error'
              AND j.kind='policy'
              AND r.job_id=j.id
              AND r.target=j.target
              AND r.seen_at IS NULL
              AND p.state='applying'
            RETURNING j.id, j.state
        """, (jid,))
        if not job:
            raise HTTPException(
                409,
                "Повтор недоступен для текущего "
                "состояния задания"
            )
        # Регистрация повторной постановки задания.
        audit(
            db,
            actor["username"],
            "job.retry",
            jid
        )
        return job