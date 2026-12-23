# Компонент идентификации исполнительных машин и предоставления доступа к машинному API АС УЗСВ.
from fastapi import APIRouter, HTTPException, Request
from uuid import UUID
from pathlib import Path
import os

from cryptography import x509
from pydantic import BaseModel, Field
from psycopg.types.json import Jsonb
from uzsv.db import audit, connect, one
from uzsv.pki import certificate_result, parse_csr
from uzsv.monitor import Sample, save_sample

# Отдельный маршрутизатор для взаимодействия серверной части системы с исполнительными узлами.
router = APIRouter(prefix="/machine")

# Проверка машинной идентичности и полномочий исполнительного узла при обращении к API.
def node(request, allowed):

    # Получение идентификатора машинного узла, установленного доверенным TLS-прокси Nginx.
    result = request.headers.get("x-uzsv-node", "")

    # Проверка принадлежности запроса к машинной зоне и наличия идентификатора узла в перечне
    # разрешенных для текущей операции.
    if (
        request.headers.get("x-uzsv-zone") != "machine"
        or result not in allowed
    ):
        raise HTTPException(
            403,
            "Источник не имеет допуска"
        )
    # Возврат подтвержденного идентификатора узла.
    return result

# Диагностический маршрут для проверки машинной аутентификации и определения идентичности подключившегося
# исполнительного узла.
@router.get("/who")
def who(request: Request):
    # Обращение к диагностическому маршруту разрешено шлюзам обеих площадок, удостоверяющему центру
    # и серверу приложений.
    return {
        "node": node(
            request,
            {"hq", "bra", "ca", "app"}
        )
    }

# Модель результата выполнения задания, поступающего от исполнительного узла.
class JobResult(BaseModel):
    attempt: int = Field(ge=1)
    ok: bool
    result: dict = Field(default_factory=dict)

# Перечень машинных идентичностей, имеющих право получать и исполнять задания.
WORKERS = {"hq", "bra", "ca"}

# Получение очередного задания исполнительным узлом.
@router.post("/jobs/next")
def lease_job(request: Request):
    # Проверка машинной идентичности исполнителя.
    target = node(request, WORKERS)
    with connect() as db:
        # Транзакционная блокировка сериализует операции выдачи заданий для одного узла.
        db.execute(
            "SELECT pg_advisory_xact_lock(hashtext(%s)::bigint)",
            ("worker-" + target,)
        )
        # Выбор доступного задания, предназначенного конкретному исполнительному узлу.
        # Задания отзыва имеют приоритет.
        row = one(db, """
            SELECT id,kind,body
            FROM jobs
            WHERE target=%s AND (
                state='queued'
                OR state='leased' AND lease_until<=now()
            )
            ORDER BY
                CASE WHEN kind LIKE 'revoke%%' THEN 0 ELSE 1 END,
                created_at
            LIMIT 1
            FOR UPDATE SKIP LOCKED
        """, (target,))
        # Выдача задания с ограниченным сроком аренды.
        # После истечения аренды задание может быть выдано повторно.
        if row:
            row["attempt"] = db.execute("""
                UPDATE jobs
                SET state='leased',
                    lease_until=now()+interval '25 seconds',
                    attempts=attempts+1
                WHERE id=%s
                RETURNING attempts
            """, (row["id"],)).fetchone()["attempts"]
        return {"job": row}

# Проверка результата выпуска сертификата перед его сохранением в базе данных.
def accept_issue(db, job, result):
    # Загрузка доверенного сертификата C2S УЦ.
    ca = x509.load_pem_x509_certificate(
        (
            Path(os.getenv("UZSV_PKI_DIR", "/etc/uzsv"))
            / "c2s-ca.crt"
        ).read_bytes()
    )
    # Загрузка сертификата, полученного от исполнителя.
    cert = x509.load_pem_x509_certificate(
        result["pem"].encode("ascii")
    )
    # Проверка подлинности подписи сертификата относительно доверенного удостоверяющего центра.
    cert.verify_directly_issued_by(ca)
    # Извлечение метаданных полученного сертификата.
    info = certificate_result(cert)
    # Загрузка исходного запроса на сертификат.
    original = parse_csr(job["body"]["csr"])
    # Проверка соответствия имени субъекта и открытого ключа исходному заданию.
    if (
        info["cn"] != job["body"]["cn"]
        or original.public_key().public_numbers()
        != cert.public_key().public_numbers()
    ):
        raise ValueError(
            "Удостоверение не соответствует заданию"
        )
    # Получение заявки с блокировкой строки на время выполнения транзакции.
    row = one(db, """
        SELECT status,expires_at
        FROM access_requests
        WHERE id=%s
        FOR UPDATE
    """, (job["request_id"],))
    # Запрет превышения согласованного срока доступа.
    if cert.not_valid_after_utc > row["expires_at"]:
        raise ValueError("Превышен срок назначения")
    # Сохранение допускается только для заявки,
    # находящейся в состоянии выпуска.
    if row["status"] != "issuing":
        return
    # Регистрация выпущенного сертификата в базе данных АС УЗСВ.
    db.execute("""
        INSERT INTO certificates(
            request_id,cn,serial,not_after,pem
        )
        VALUES (%s,%s,%s,%s,%s)
    """, (
        job["request_id"],
        info["cn"],
        info["serial"],
        info["not_after"],
        info["pem"]
    ))
    # Перевод заявки в состояние успешного выпуска.
    db.execute("""
        UPDATE access_requests
        SET status='issued'
        WHERE id=%s
    """, (job["request_id"],))

# Выбор обработчика результата в зависимости от типа выполненного задания.
# Обработка подтвержденного результата выполнения задания.
def accept_result(db, job, result):
    # Обработка результата выпуска сертификата.
    if job["kind"] == "issue":
        accept_issue(db, job, result)
    # Обработка результата применения сетевого допуска.
    if job["kind"] == "bind":
        # Проверка подтверждения установки допуска и соответствия серийного номера сертификата.
        if (
            not result.get("bound")
            or result.get("serial") != job["body"]["serial"]
        ):
            raise ValueError(
                "Привязка не подтверждена"
            )
        # Перевод заявки в активное состояние допускается только после подтверждения исполнительным узлом
        # и при действующем сроке доступа.
        db.execute("""
            UPDATE access_requests
            SET status='active'
            WHERE id=%s
                AND status='applying'
                AND expires_at>now()
        """, (job["request_id"],))

# Прием результата выполнения задания от аутентифицированного исполнительного узла.
@router.post("/jobs/{jid}/result")
def finish_job(jid: UUID, body: JobResult, request: Request):
    # Проверка машинной идентичности исполнителя.
    target = node(request, WORKERS)
    with connect() as db:
        # Исполнитель может передать результат только для задания, назначенного ему сервером.
        job = one(db, """
            SELECT *,
                lease_until>now() AS valid_lease
            FROM jobs
            WHERE id=%s AND target=%s
            FOR UPDATE
        """, (jid, target))
        if not job:
            raise HTTPException(404, "Задание не найдено")
        # Повторный прием завершенного задания не приводит к повторной регистрации результата.
        if job["state"] in ("done", "cancelled"):
            return {"state": job["state"]}
        # Проверка состояния, срока аренды и номера попытки выполнения задания.
        if (
            job["state"] != "leased"
            or not job["valid_lease"]
            or body.attempt != job["attempts"]
        ):
            raise HTTPException(
                409,
                "Срок или номер выдачи задания изменился"
            )
        # Проверка результата успешной операции.
        if body.ok:
            try:
                accept_result(db, job, body.result)
            except (ValueError, KeyError, TypeError) as exc:
                raise HTTPException(
                    422,
                    "Некорректный результат агента"
                ) from exc
        # Фиксация итогового состояния задания.
        state = "done" if body.ok else "error"
        db.execute("""
            UPDATE jobs
            SET state=%s,result=%s
            WHERE id=%s
        """, (
            state,
            Jsonb(body.result),
            jid
        ))
        # Регистрация операции в журнале аудита.
        audit(
            db,
            target,
            "job." + job["kind"],
            jid,
            state
        )
        return {"state": state}

# Прием телеметрии VPN-подключений от исполнительных узлов с подтвержденной машинной идентичностью.
@router.post("/observe/{tunnel}")
def observe(tunnel: str, body: Sample, request: Request):
    # Прием телеметрии разрешен только VPN-шлюзам.
    gateway = node(request, {"hq", "bra"})
    # Определение разрешенных контуров наблюдения для каждой площадки.
    allowed = {
        "hq": {"s2s", "c2s"},
        "bra": {"s2s"}
    }
    # Запрет передачи телеметрии от имени контура, не принадлежащего соответствующему шлюзу.
    if tunnel not in allowed[gateway]:
        raise HTTPException(
            403,
            "Контур недоступен"
        )
    # Сохранение полученной телеметрии в PostgreSQL.
    with connect() as db:
        save_sample(
            db,
            gateway,
            tunnel,
            body
        )
    return {"received": True}