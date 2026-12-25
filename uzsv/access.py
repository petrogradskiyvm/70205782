# Серверный модуль управления устройствами, заявками на VPN-доступ и постановкой заданий на выпуск сертификатов.
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from psycopg.errors import UniqueViolation
from psycopg.types.json import Jsonb
from uzsv.auth import identity
from uzsv.db import audit, connect, one, rows
from uzsv.pki import parse_csr
from uzsv.jobs import enqueue
from uzsv.revoke import revoke_request
from uzsv.admission import (
    lock_admission,
    validate_admission,
    queue_binding
)

router = APIRouter(prefix="/v1")

# Модель входных данных для регистрации устройства.
class DeviceBody(BaseModel):
    owner_id: int = Field(gt=0)
    tag: str = Field(pattern=r"^[a-z][a-z0-9_-]{2,39}$")

# Модель входных данных для создания заявки на VPN-доступ.
class AccessBody(BaseModel):
    device_id: int = Field(gt=0)
    purpose: str = Field(min_length=8, max_length=180)
    hours: int = Field(ge=1, le=720)

# Проверка членства сотрудника в группе доступа по постоянному идентификатору teachers.
def teacher_member(db, uid):
    return one(db, """
        SELECT 1
        FROM group_members m
        JOIN groups g ON g.id=m.group_id
        WHERE g.code='teachers' AND m.user_id=%s
    """, (uid,)) is not None

# Получение заявки по идентификатору владельца.
# Блокировка строки сохраняется до завершения транзакции.
def owned(db, uid, rid):
    row = one(db, """
        SELECT *
        FROM access_requests
        WHERE id=%s AND owner_id=%s
        FOR UPDATE
    """, (rid, uid))
    if not row:
        raise HTTPException(404, "Заявка не найдена")
    return row

# Регистрация устройства администратором информационной безопасности.
# Устройство привязывается к действующему сотруднику.
@router.post("/devices", status_code=201)
def device(body: DeviceBody, request: Request):
    with connect() as db:
        actor = identity(db, request, {"sec"})
        # Проверка существования активной учетной записи сотрудника.
        if not one(db, """
            SELECT id FROM users
            WHERE id=%s AND role='staff' AND active
        """, (body.owner_id,)):
            raise HTTPException(404, "Активный сотрудник не найден")
        # Создание записи устройства с контролем уникальности.
        try:
            item = one(db, """
                INSERT INTO devices(owner_id, tag)
                VALUES (%s, %s)
                RETURNING id, tag
            """, (body.owner_id, body.tag))
        except UniqueViolation as exc:
            raise HTTPException(
                409, "Устройство уже зарегистрировано"
            ) from exc
        # Регистрация административного действия в журнале аудита.
        audit(db, actor["username"], "device.register", item["id"])
        return item

# Получение реестра устройств с учетом полномочий пользователя.
# Администраторы видят все устройства, сотрудник — только собственные.
# Соединение с таблицей users позволяет получить ФИО владельца.
@router.get("/devices")
def devices(request: Request):
    with connect() as db:
        user = identity(db, request)
        return rows(db, """
            SELECT d.id,
                   d.owner_id,
                   u.display_name AS owner_name,
                   d.tag,
                   d.managed
            FROM devices d
            JOIN users u ON u.id=d.owner_id
            WHERE d.owner_id=%s OR %s IN ('sec','net')
            ORDER BY d.id
        """, (user["id"], user["role"]))

# Создание заявки сотрудником на получение VPN-доступа.
# Требуется членство в группе и наличие собственного зарегистрированного управляемого устройства.
@router.post("/requests", status_code=201)
def new_request(body: AccessBody, request: Request):
    with connect() as db:
        user = identity(db, request, {"staff"})
        # Проверка членства в группе доступа.
        if not teacher_member(db, user["id"]):
            raise HTTPException(403, "Учебная группа недоступна")
        # Проверка принадлежности устройства текущему сотруднику.
        if not one(db, """
            SELECT id
            FROM devices
            WHERE id=%s AND owner_id=%s AND managed
        """, (body.device_id, user["id"])):
            raise HTTPException(404, "Учебное устройство не найдено")
        # Создание заявки со статусом черновика и заданным сроком.
        try:
            row = one(db, """
                INSERT INTO access_requests(
                    owner_id, device_id, purpose, expires_at, status
                )
                VALUES (%s, %s, %s, now()+%s*interval '1 hour', 'draft')
                RETURNING id, status, expires_at
            """, (
                user["id"],
                body.device_id,
                body.purpose.strip(),
                body.hours
            ))
        # Ограничение количества одновременно открытых заявок.
        except UniqueViolation as exc:
            raise HTTPException(
                409, "У вас уже есть незакрытая заявка"
            ) from exc
        # Регистрация создания заявки в журнале аудита.
        audit(db, user["username"], "request.create", row["id"])
        return row

# Получение перечня заявок с учетом роли пользователя.
# Соединение связанных таблиц позволяет дополнительно получить
# ФИО владельца заявки и наименование зарегистрированного устройства.
# Технические идентификаторы сохраняются для обработки данных.
@router.get("/requests")
def requests(request: Request):
    with connect() as db:
        user = identity(db, request)
        return rows(db, """
            SELECT r.id,
                   r.owner_id,
                   u.display_name AS owner_name,
                   r.device_id,
                   d.tag AS device_tag,
                   r.purpose,
                   r.status,
                   r.expires_at,
                   r.owner_ref,
                   r.csr IS NOT NULL AS has_csr
            FROM access_requests r
            JOIN users u ON u.id=r.owner_id
            JOIN devices d ON d.id=r.device_id
            WHERE r.owner_id=%s OR %s IN ('sec','net')
            ORDER BY r.id DESC
        """, (user["id"], user["role"]))

# Ограничение допустимого размера входящего запроса на выпуск сертификата.
class CSRBody(BaseModel):
    csr: str = Field(min_length=100, max_length=8192)

# Загрузка CSR владельцем заявки до ее согласования.
@router.put("/requests/{rid}/csr")
def submit_csr(rid: int, body: CSRBody, request: Request):
    with connect() as db:
        # Проверка роли пользователя и принадлежности заявки.
        user = identity(db, request, {"staff"})
        row = owned(db, user["id"], rid)
        # Запрет изменения CSR после согласования заявки.
        if row["status"] != "draft":
            raise HTTPException(409, "CSR меняется до согласования")
        # Проверка формата CSR, криптографической подписи, типа и минимальной длины открытого ключа.
        try:
            parse_csr(body.csr)
        except (ValueError, TypeError) as exc:
            raise HTTPException(422, "Некорректный CSR") from exc
        # Сохранение проверенного запроса на выпуск сертификата.
        db.execute("""
            UPDATE access_requests
            SET csr=%s
            WHERE id=%s
        """, (body.csr, rid))
        # Регистрация события загрузки CSR.
        audit(db, user["username"], "request.csr", rid)
        return {"saved": True}

# Проверка существования заявки, ее текущего состояния и срока действия перед выполнением административной операции.
# Блокировка строки исключает ее одновременное изменение другими транзакциями до завершения текущей операции.
def require_status(db, rid, status):
    row = one(db, """
        SELECT *, expires_at>now() AS within_term
        FROM access_requests
        WHERE id=%s
        FOR UPDATE
    """, (rid,))
    if not row:
        raise HTTPException(404, "Заявка отсутствует")
    if row["status"] != status or not row["within_term"]:
        raise HTTPException(409, "Недопустимое состояние либо срок")
    return row

# Согласование заявки администратором информационной безопасности.
@router.post("/requests/{rid}/approve")
def approve_request(rid: int, request: Request):
    with connect() as db:
        # Проверка административных полномочий.
        actor = identity(
            db,
            request,
            {"sec"}
        )
        # Проверка текущего состояния и срока заявки.
        row = require_status(
            db,
            rid,
            "draft"
        )
        # Проверка наличия принятого CSR и действующего членства в группе доступа.
        if (
            not row["csr"]
            or not teacher_member(
                db,
                row["owner_id"]
            )
        ):
            raise HTTPException(
                409,
                "Нужны CSR и действующее членство"
            )
        # Фиксация согласующего администратора ИБ и переход заявки в согласованное состояние.
        db.execute(
            """
            UPDATE access_requests
            SET approved_by=%s,
                status='approved'
            WHERE id=%s
            """,
            (
                actor["id"],
                rid
            )
        )
        # Регистрация административного действия в журнале аудита.
        audit(
            db,
            actor["username"],
            "request.approve",
            rid
        )
        return {
            "status": "approved"
        }

# Запуск полной последовательности предоставления VPN-доступа по решению сетевого администратора.
@router.post(
    "/requests/{rid}/issue",
    status_code=202,
    include_in_schema=False
)
@router.post(
    "/requests/{rid}/apply",
    status_code=202
)
def activate(rid: int, request: Request):
    with connect() as db:
        # Проверка полномочий сетевого администратора.
        actor = identity(
            db,
            request,
            {"net"}
        )
        # Получение заявки с резервированием доступа к единственному VPN-адресу.
        row, owner = lock_admission(
            db,
            rid
        )
        status = row["status"]
        # Повторное нажатие не создает новые задания для уже выполняемой или завершенной операции.
        if status in (
            "issuing",
            "applying",
            "active"
        ):
            kind = (
                "issue"
                if status == "issuing"
                else "bind"
            )
            existing = one(
                db,
                """
                SELECT id, state
                FROM jobs
                WHERE request_id=%s
                  AND kind=%s
                """,
                (rid, kind)
            )
            if (
                existing
                and existing["state"] not in (
                    "error",
                    "cancelled"
                )
            ):
                return existing
            raise HTTPException(
                409,
                "Требуется проверка состояния задания"
            )
        # Предоставление доступа возможно только для согласованной заявки либо заявки с ранее выпущенным сертификатом.
        if status not in (
            "approved",
            "issued"
        ):
            raise HTTPException(
                409,
                "Недопустимое состояние заявки"
            )
        # Проверка всех условий предоставления доступа.
        validate_admission(
            db,
            row,
            owner,
            actor
        )
        # Если сертификат был выпущен ранее, повторный выпуск не требуется.
        if status == "issued":
            return queue_binding(
                db,
                row,
                owner,
                actor
            )
        # Проверка наличия запроса на выпуск сертификата.
        if not row["csr"]:
            raise HTTPException(
                409,
                "CSR отсутствует"
            )
        # Формирование задания CA.
        # Идентификатор инициатора сохраняется для последующего автоматического применения.
        body = {
            "csr": row["csr"],
            "cn": f"staff-{rid}",
            "expires_at": row["expires_at"].isoformat(),
            "apply_by": actor["id"]
        }
        # Постановка задания удостоверяющему центру.
        job = enqueue(
            db,
            "ca",
            "issue",
            body,
            rid
        )
        # Резервирование VPN-адреса на этапе выпуска.
        db.execute(
            """
            UPDATE access_requests
            SET status='issuing'
            WHERE id=%s
            """,
            (rid,)
        )
        # Регистрация начала административной операции.
        audit(
            db,
            actor["username"],
            "request.issue",
            rid
        )
        return {
            "id": job,
            "state": "queued"
        }

# Инициирование отзыва ранее предоставленного допуска.
# Сотрудник может отозвать собственный допуск, администратор ИБ — допуск любого пользователя.
@router.post(
    "/requests/{rid}/revoke",
    status_code=202
)
def revoke(rid: int, request: Request):
    with connect() as db:
        # Проверка полномочий инициатора отзыва.
        actor = identity(
            db,
            request,
            {"staff", "sec"}
        )
        # Ограничение доступа сотрудника собственными заявками.
        if actor["role"] == "staff":
            owned(
                db,
                actor["id"],
                rid
            )
        return revoke_request(
            db,
            rid,
            actor["username"]
        )

# Повторная сверка существующего активного VPN-допуска.
# Операция доступна только сетевому администратору.
# Новый сертификат при выполнении сверки не создается.
@router.post(
    "/requests/{rid}/reconcile",
    status_code=202
)
def reconcile_access(rid: int, request: Request):
    with connect() as db:
        actor = identity(db, request, {"net"})
        # Получение заявки и учетной записи сотрудника с использованием существующего механизма блокировок.
        row, owner = lock_admission(
            db,
            rid
        )
        # Сверка допуска возможна только для активной заявки.
        if row["status"] != "active":
            raise HTTPException(
                409,
                "Допуск не активен"
            )
        # Повторная проверка срока, учетной записи, членства в группе, устройства и полномочий.
        validate_admission(
            db,
            row,
            owner,
            actor
        )
        # Получение действительного и неотозванного сертификата.
        cert = one(db, """
            SELECT cn, serial, pem
            FROM certificates
            WHERE request_id=%s
              AND revoked_at IS NULL
              AND not_after>now()
        """, (rid,))
        if not cert:
            raise HTTPException(
                409,
                "Действительный сертификат отсутствует"
            )
        # Проверка ранее сформированного задания сверки.
        existing = one(db, """
            SELECT id, state
            FROM jobs
            WHERE request_id=%s
              AND kind='rebind'
            FOR UPDATE
        """, (rid,))
        # Повторное обращение во время выполнения задания не приводит к созданию дублирующей записи.
        if (
            existing
            and existing["state"] in ("queued", "leased")
        ):
            return existing
        # Формирование параметров задания на основании существующего сертификата и срока доступа.
        body = dict(
            cert,
            expires_at=row["expires_at"].isoformat()
        )
        if existing:
            # Возврат существующего задания в очередь.
            # Идентификатор и количество попыток сохраняются.
            db.execute("""
                UPDATE jobs
                SET body=%s,
                    state='queued',
                    lease_until=NULL,
                    result=NULL
                WHERE id=%s
            """, (
                Jsonb(body),
                existing["id"]
            ))

            jid = existing["id"]

        else:
            # Формирование первого задания сверки для соответствующей заявки.
            jid = enqueue(
                db,
                "hq",
                "rebind",
                body,
                rid
            )
        # Регистрация операции в журнале аудита.
        audit(
            db,
            actor["username"],
            "request.reconcile",
            rid
        )
        return {
            "id": jid,
            "state": "queued"
        }