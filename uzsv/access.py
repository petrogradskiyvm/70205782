# Серверный модуль управления устройствами, заявками на VPN-доступ и постановкой заданий на выпуск сертификатов.
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from psycopg.errors import UniqueViolation
from uzsv.auth import identity
from uzsv.db import audit, connect, one, rows
from uzsv.pki import parse_csr
from uzsv.jobs import enqueue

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

# Модель реквизитов подтверждения доступа владельцем ресурса.
class ApprovalBody(BaseModel):
    owner_ref: str = Field(min_length=5, max_length=120)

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
def approve_request(rid: int, body: ApprovalBody, request: Request):
    with connect() as db:
        # Проверка административных полномочий и состояния заявки.
        actor = identity(db, request, {"sec"})
        row = require_status(db, rid, "draft")
        # Для согласования необходимы корректный CSR
        # и действующее членство сотрудника в группе доступа.
        if not row["csr"] or not teacher_member(db, row["owner_id"]):
            raise HTTPException(
                409, "Нужны CSR и действующее членство"
            )
        # Фиксация согласующего администратора,
        # реквизитов подтверждения владельца ресурса
        # и переход заявки в согласованное состояние.
        db.execute("""
            UPDATE access_requests
            SET approved_by=%s,
                owner_ref=%s,
                status='approved'
            WHERE id=%s
        """, (
            actor["id"],
            body.owner_ref.strip(),
            rid
        ))
        # Регистрация события согласования заявки.
        audit(db, actor["username"], "request.approve", rid)
        return {"status": "approved"}

# Передача согласованной заявки в очередь удостоверяющего центра.
# Операция доступна только сетевому администратору.
@router.post("/requests/{rid}/issue", status_code=202)
def issue(rid: int, request: Request):
    with connect() as db:
        actor = identity(db, request, {"net"})
        # Повторный запрос возвращает сведения
        # о ранее созданном задании на выпуск сертификата.
        known = one(db, """
            SELECT id, state
            FROM jobs
            WHERE request_id=%s AND kind='issue'
        """, (rid,))
        if known:
            return known
        # Проверка состояния и срока действия согласованной заявки.
        row = require_status(db, rid, "approved")
        # Разделение полномочий согласующего и исполняющего субъектов.
        # Дополнительная проверка членства сотрудника в группе доступа.
        if (
            row["approved_by"] == actor["id"]
            or not teacher_member(db, row["owner_id"])
        ):
            raise HTTPException(
                409, "Согласование и исполнение требуют разных субъектов"
            )
        # Подготовка параметров задания на выпуск сертификата.
        # Имя субъекта определяется системой и связывается с заявкой.
        body = {
            "csr": row["csr"],
            "cn": f"staff-{rid}",
            "expires_at": row["expires_at"].isoformat()
        }
        # Постановка задания в очередь удостоверяющего центра.
        job = enqueue(db, "ca", "issue", body, rid)
        # Изменение состояния заявки после постановки задания.
        db.execute("""
            UPDATE access_requests
            SET status='issuing'
            WHERE id=%s
        """, (rid,))
        # Регистрация операции в журнале аудита.
        audit(db, actor["username"], "request.issue", rid)
        return {"id": job, "state": "queued"}

# Постановка задания на предоставление сетевого допуска после успешного выпуска сертификата сотрудника.
@router.post("/requests/{rid}/apply", status_code=202)
def activate(rid: int, request: Request):
    with connect() as db:
        # Предоставление сетевого допуска разрешено исключительно сетевому администратору.
        actor = identity(db, request, {"net"})

        # Транзакционная блокировка предотвращает конкурентное назначение фиксированного VPN-адреса.
        db.execute(
            "SELECT pg_advisory_xact_lock(11010)"
        )
        # Проверка наличия ранее созданного задания.
        # Повторный запрос возвращает его идентификатор вместо создания дублирующей записи.
        existing = one(db, """
            SELECT id,state
            FROM jobs
            WHERE request_id=%s AND kind='bind'
        """, (rid,))
        if existing:
            return existing
        # Проверка состояния заявки и срока доступа.
        row = require_status(db, rid, "issued")
        # Проверка действующего членства сотрудника в группе доступа и разделения полномочий.
        if (
            not teacher_member(db, row["owner_id"])
            or row["approved_by"] == actor["id"]
        ):
            raise HTTPException(
                409,
                "Основание допуска недействительно"
            )
        # Проверка доступности единственного фиксированного VPN-адреса учебного прототипа.
        if one(db, """
            SELECT id
            FROM access_requests
            WHERE status IN (
                'applying',
                'active',
                'revoking'
            )
        """):
            raise HTTPException(
                409,
                "Фиксированный адрес занят"
            )
        # Получение действительного и неотозванного сертификата сотрудника.
        cert = one(db, """
            SELECT cn,serial,pem
            FROM certificates
            WHERE request_id=%s
                AND revoked_at IS NULL
                AND not_after>now()
        """, (rid,))
        if not cert:
            raise HTTPException(
                409,
                "Удостоверение недействительно"
            )
        # Создание задания на применение сетевого допуска для исполнительного узла головной площадки.
        job = enqueue(
            db,
            "hq",
            "bind",
            dict(
                cert,
                expires_at=row["expires_at"].isoformat()
            ),
            rid
        )
        # Перевод заявки в состояние применения допуска.
        db.execute("""
            UPDATE access_requests
            SET status='applying'
            WHERE id=%s
        """, (rid,))
        # Регистрация административной операции в журнале аудита.
        audit(
            db,
            actor["username"],
            "request.apply",
            rid
        )
        return {
            "id": job,
            "state": "queued"
        }