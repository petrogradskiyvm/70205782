# Заявки и привязка объектов к владельцу.
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from psycopg.errors import UniqueViolation
from uzsv.auth import identity
from uzsv.db import audit, connect, one, rows
from uzsv.pki import parse_csr
from uzsv.jobs import enqueue

router=APIRouter(prefix="/v1")

class DeviceBody(BaseModel):
    owner_id: int = Field(gt=0)
    tag: str = Field(pattern=r"^[a-z][a-z0-9_-]{2,39}$")

class AccessBody(BaseModel):
    device_id: int = Field(gt=0)
    purpose: str = Field(min_length=8,max_length=180)
    hours: int = Field(ge=1,le=720)

# Членство в учебной группе проверяется по постоянному коду teachers.
def teacher_member(db, uid):
    return one(db,"""
        SELECT 1 FROM group_members m JOIN groups g ON g.id=m.group_id
        WHERE g.code='teachers' AND m.user_id=%s
    """,(uid,)) is not None

# Заявка выбирается по владельцу и блокируется до завершения изменения.
def owned(db, uid, rid):
    row=one(db,"SELECT * FROM access_requests WHERE id=%s AND owner_id=%s FOR UPDATE",
            (rid,uid))
    if not row:
        raise HTTPException(404,"Заявка не найдена")
    return row

# Регистрация привязывает устройство к действующему сотруднику.
@router.post("/devices",status_code=201)
def device(body:DeviceBody,request:Request):
    with connect() as db:
        actor=identity(db,request,{"sec"})
        if not one(db,"SELECT id FROM users WHERE id=%s AND role='staff' AND active",
                   (body.owner_id,)):
            raise HTTPException(404,"Активный сотрудник не найден")
        try:
            item=one(db,"INSERT INTO devices(owner_id,tag) VALUES (%s,%s) RETURNING id,tag",
                     (body.owner_id,body.tag))
        except UniqueViolation as exc:
            raise HTTPException(409,"Устройство уже зарегистрировано") from exc
        audit(db,actor["username"],"device.register",item["id"])
        return item

# Роли sec и net видят реестр, сотрудник получает только свои устройства.
@router.get("/devices")
def devices(request:Request):
    with connect() as db:
        user=identity(db,request)
        return rows(db,"""
            SELECT id,owner_id,tag,managed FROM devices
            WHERE owner_id=%s OR %s IN ('sec','net') ORDER BY id
        """,(user["id"],user["role"]))

# Создание заявки требует членства и собственного управляемого устройства.
@router.post("/requests",status_code=201)
def new_request(body:AccessBody,request:Request):
    with connect() as db:
        user=identity(db,request,{"staff"})
        if not teacher_member(db,user["id"]):
            raise HTTPException(403,"Учебная группа недоступна")
        if not one(db,"SELECT id FROM devices WHERE id=%s AND owner_id=%s AND managed",
                   (body.device_id,user["id"])):
            raise HTTPException(404,"Учебное устройство не найдено")
        try:
            row=one(db,"""
               INSERT INTO access_requests(owner_id,device_id,purpose,expires_at,status)
               VALUES (%s,%s,%s,now()+%s*interval '1 hour','draft')
               RETURNING id,status,expires_at
            """,(user["id"],body.device_id,body.purpose.strip(),body.hours))
        except UniqueViolation as exc:
            raise HTTPException(409,"У вас уже есть незакрытая заявка") from exc
        audit(db,user["username"],"request.create",row["id"])
        return row

# Перечень заявок учитывает роль и сообщает, загружен ли CSR.
@router.get("/requests")
def requests(request:Request):
    with connect() as db:
        user=identity(db,request)
        return rows(db,"""
            SELECT r.id,r.owner_id,r.device_id,r.purpose,r.status,r.expires_at,r.owner_ref,
                   r.csr IS NOT NULL AS has_csr
            FROM access_requests r WHERE r.owner_id=%s OR %s IN ('sec','net') ORDER BY id DESC
        """,(user["id"],user["role"]))

# Ограничение допустимого размера входящего запроса на сертификат.
class CSRBody(BaseModel):
    csr: str = Field(min_length=100,max_length=8192)

# CSR принимается только от владельца заявки до её согласования.
@router.put("/requests/{rid}/csr")
def submit_csr(rid:int, body:CSRBody, request:Request):
    with connect() as db:
        # Проверка роли пользователя и принадлежности заявки.
        user=identity(db,request,{"staff"})
        row=owned(db,user["id"],rid)
        # Запрет изменения CSR после согласования заявки.
        if row["status"]!="draft":
            raise HTTPException(409,"CSR меняется до согласования")
        # Проверка формата и криптографических характеристик CSR.
        try:
            parse_csr(body.csr)
        except (ValueError,TypeError) as exc:
            raise HTTPException(422,"Некорректный CSR") from exc
        # Сохранение проверенного CSR и регистрация события аудита.
        db.execute("UPDATE access_requests SET csr=%s WHERE id=%s",(body.csr,rid))
        audit(db,user["username"],"request.csr",rid)
        return {"saved":True}

# Реквизиты подтверждения доступа владельцем ресурса.
class ApprovalBody(BaseModel):
    owner_ref: str = Field(min_length=5,max_length=120)

# Проверка существования заявки, её состояния и срока действия.
# Блокировка строки предотвращает конкурентное изменение заявки в процессе выполнения административной операции.
def require_status(db,rid,status):
    row=one(db,"SELECT *,expires_at>now() AS within_term FROM access_requests WHERE id=%s FOR UPDATE",
            (rid,))
    if not row:
        raise HTTPException(404,"Заявка отсутствует")
    if row["status"]!=status or not row["within_term"]:
        raise HTTPException(409,"Недопустимое состояние либо срок")
    return row

# Согласование заявки администратором информационной безопасности.
@router.post("/requests/{rid}/approve")
def approve_request(rid:int,body:ApprovalBody,request:Request):
    with connect() as db:
        # Проверка административных полномочий.
        actor=identity(db,request,{"sec"})
        row=require_status(db,rid,"draft")
        # Для согласования необходимы CSR и действующее членство сотрудника в группе доступа.
        if not row["csr"] or not teacher_member(db,row["owner_id"]):
            raise HTTPException(409,"Нужны CSR и действующее членство")
        # Фиксация согласующего администратора, основания доступа и переход заявки в согласованное состояние.
        db.execute("""
            UPDATE access_requests SET approved_by=%s,owner_ref=%s,status='approved'
            WHERE id=%s
        """,(actor["id"],body.owner_ref.strip(),rid))
        audit(db,actor["username"],"request.approve",rid)
        return {"status":"approved"}


# Передача согласованной заявки в очередь удостоверяющего центра.
# Операция доступна только сетевому администратору.
@router.post("/requests/{rid}/issue",status_code=202)
def issue(rid:int,request:Request):
    with connect() as db:
        actor=identity(db,request,{"net"})
        # Повторный запрос возвращает сведения о существующем задании.
        known=one(db,"SELECT id,state FROM jobs WHERE request_id=%s AND kind='issue'",(rid,))
        if known:
            return known
        row=require_status(db,rid,"approved")
        # Разделение полномочий согласующего и исполняющего субъектов.
        # Дополнительная проверка действующего членства сотрудника.
        if row["approved_by"]==actor["id"] or not teacher_member(db,row["owner_id"]):
            raise HTTPException(409,"Согласование и исполнение требуют разных субъектов")
        # Подготовка параметров задания на выпуск сертификата.
        body={"csr":row["csr"],"cn":f"staff-{rid}","expires_at":row["expires_at"].isoformat()}
        # Постановка задания в очередь удостоверяющего центра.
        job=enqueue(db,"ca","issue",body,rid)
        # Изменение состояния заявки и регистрация события аудита.
        db.execute("UPDATE access_requests SET status='issuing' WHERE id=%s",(rid,))
        audit(db,actor["username"],"request.issue",rid)
        return {"id":job,"state":"queued"}