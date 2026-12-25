# Компонент идентификации исполнительных машин и предоставления доступа к машинному API АС УЗСВ.
from fastapi import APIRouter, HTTPException, Request
from uuid import UUID
from pathlib import Path
import os

from cryptography import x509
from pydantic import BaseModel, Field
from psycopg.types.json import Jsonb
from uzsv.db import audit, connect, one, rows
from uzsv.pki import certificate_result, parse_csr, verify_crl
from uzsv.monitor import Sample, save_sample
from uzsv.jobs import enqueue
from uzsv.revoke import revoke_request
from uzsv.admission import (
    lock_admission,
    queue_binding
)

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
            AND (
                kind <> 'rebind'
                OR EXISTS (
                    SELECT 1
                    FROM access_requests r
                    JOIN users u ON u.id=r.owner_id
                    JOIN devices d ON d.id=r.device_id
                    JOIN certificates c ON c.request_id=r.id
                    WHERE r.id=jobs.request_id
                      AND r.status='active'
                      AND r.expires_at>now()
                      AND u.active
                      AND u.role='staff'
                      AND d.managed
                      AND d.owner_id=u.id
                      AND c.revoked_at IS NULL
                      AND c.not_after>now()
                      AND c.serial=jobs.body->>'serial'
                      AND EXISTS (
                          SELECT 1
                          FROM group_members m
                          JOIN groups g ON g.id=m.group_id
                          WHERE m.user_id=u.id
                            AND g.code='teachers'
                      )
                )
            )
            AND (
                kind NOT IN ('bind', 'issue')
                OR EXISTS (
                    SELECT 1
                    FROM access_requests r
                    WHERE r.id=jobs.request_id
                     AND r.status=CASE kind
                         WHEN 'bind' THEN 'applying'
                         ELSE 'issuing'
                     END
                )
            )
            ORDER BY CASE WHEN kind LIKE 'revoke%%' THEN 0 ELSE 1 END, created_at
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
    # Получение заявки с тем же порядком блокировок, что и при первоначальном предоставлении доступа.
    row, owner = lock_admission(
        db,
        job["request_id"]
    )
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
    # Обновление локального представления состояния заявки после записи выпущенного сертификата.
    row["status"] = "issued"
    # Для заданий нового формата инициатор применения допуска сохраняется при их создании.
    apply_by = job["body"].get("apply_by")
    # Старые задания без этого параметра завершаются выпуском сертификата согласно прежней логике.
    if apply_by is None:
        return
    # Повторная проверка полномочий инициатора автоматического применения допуска.
    actor = one(
        db,
        """
        SELECT id, username, role
        FROM users
        WHERE id=%s
          AND role='net'
          AND active
        """,
        (apply_by,)
    )
    try:
        if not actor:
            raise HTTPException(
                409,
                "Инициатор допуска недоступен"
            )
        # Автоматическая постановка задания шлюзу после подтвержденного выпуска сертификата.
        queue_binding(
            db,
            row,
            owner,
            actor
        )
    except HTTPException:
        # Выпущенный сертификат сохраняется, но сетевой допуск не предоставляется, если условия его применения изменились.
        # Администратор может повторить применение после устранения причины отказа.
        audit(
            db,
            "system",
            "request.apply.deferred",
            job["request_id"],
            "deferred"
        )

# Проверка результатов выполнения заданий машинными агентами.
def accept_result(db, job, result):
    # Обработка подтверждения применения межплощадочной сетевой политики исполнительным VPN-шлюзом.
    if job["kind"] == "policy":
        accept_policy(db, job, result)
        return
    # Обработка результата отзыва сертификата на УЦ.
    if job["kind"] == "revoke-ca":
        pem = result["crl"]
        # Проверка подлинности и сохранение новой версии CRL.
        crl, number = store_crl(db, pem)
        # Подтверждение наличия отозванного сертификата в CRL.
        if crl.get_revoked_certificate_by_serial_number(
            int(job["body"]["serial"])
        ) is None:
            raise ValueError(
                "В CRL отсутствует отзываемый serial"
            )
        # Создание задания шлюзу на завершение отзыва.
        enqueue(
            db,
            "hq",
            "revoke-gw",
            dict(
                job["body"],
                crl=pem,
                number=number
            ),
            job["request_id"]
        )
    # Обработка подтверждения завершения отзыва на шлюзе.
    if job["kind"] == "revoke-gw":
        if (
            result.get("serial") != job["body"]["serial"]
            or result.get("closed") is not True
        ):
            raise ValueError(
                "Отзыв не подтвержден"
            )
        # Регистрация времени завершения отзыва сертификата.
        db.execute(
            """
            UPDATE certificates
            SET revoked_at=now()
            WHERE request_id=%s
            """,
            (job["request_id"],)
        )
        # Перевод заявки в окончательное состояние отзыва.
        db.execute(
            """
            UPDATE access_requests
            SET status='revoked'
            WHERE id=%s
            """,
            (job["request_id"],)
        )
    # Проверка подтверждения установки актуальной версии CRL.
    if job["kind"] == "refresh-crl":
        if result.get("number", -1) < job["body"]["number"]:
            raise ValueError(
                "CRL не подтвержден"
            )
    # Обработка результата выпуска сертификата.
    if job["kind"] == "issue":
        accept_issue(db, job, result)
    # Обработка результата повторной сверки существующего активного VPN-допуска.
    # Операция не изменяет состояние заявки и не предоставляет новый сертификат.
    if job["kind"] == "rebind":
        if (
            result.get("bound") is not True
            or result.get("serial")
            != job["body"]["serial"]
        ):
            raise ValueError(
                "Сверка активного допуска не подтверждена"
            )

        return

    # Обработка результата привязки VPN-допуска на шлюзе.
    if job["kind"] == "bind":
        if (
            not result.get("bound")
            or result.get("serial") != job["body"]["serial"]
        ):
            raise ValueError(
                "Привязка не подтверждена"
            )
        db.execute(
            """
            UPDATE access_requests
            SET status='active'
            WHERE id=%s
              AND status='applying'
              AND expires_at>now()
            """,
            (job["request_id"],)
        )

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
        # Обработка явно подтвержденной неуспешной операции исполнителя.
        if not body.ok:
            if job["kind"] == "issue":
                # Неуспешный выпуск освобождает резервирование VPN-адреса.
                db.execute(
                    """
                    UPDATE access_requests
                    SET status='failed'
                    WHERE id=%s
                      AND status='issuing'
                    """,
                    (job["request_id"],)
                )
            elif job["kind"] == "bind":
                # При ошибке шлюза возможна частичная установка допуска.
                # Из-за чего вместо простого освобождения адреса инициируется контролируемый отзыв.
                current = one(
                    db,
                    """
                    SELECT status
                    FROM access_requests
                    WHERE id=%s
                    FOR UPDATE
                    """,
                    (job["request_id"],)
                )
                if (
                    current
                    and current["status"] == "applying"
                ):
                    revoke_request(
                        db,
                        job["request_id"],
                        "system"
                    )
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

# Модель запроса на обновление списка отзыва сертификатов.
class CRLBody(BaseModel):
    crl: str = Field(
        min_length=80,
        max_length=65536
    )

# Проверка и сохранение актуальной версии CRL.
def store_crl(db, pem):
    # Транзакционная блокировка исключает параллельное изменение последовательности версий CRL.
    db.execute(
        "SELECT pg_advisory_xact_lock(64031)"
    )
    # Получение последней сохраненной версии.
    previous = one(
        db,
        """
        SELECT number, pem
        FROM crl_store
        ORDER BY number DESC
        LIMIT 1
        """
    )
    # Определение минимального допустимого номера CRL.
    floor = previous["number"] if previous else 0
    # Определение пути к доверенному сертификату УЦ.
    ca_path = Path(
        os.getenv("UZSV_PKI_DIR", "/etc/uzsv")
    ) / "c2s-ca.crt"
    # Проверка издателя, подписи, срока действия и порядкового номера списка отзыва.
    crl, number = verify_crl(
        pem,
        ca_path,
        floor
    )
    # Запрет использования одного номера версии для различающегося содержимого CRL.
    if (
        previous
        and number == floor
        and previous["pem"] != pem
    ):
        raise ValueError(
            "Повтор номера с другим содержимым"
        )
    # Сохранение проверенной версии CRL.
    db.execute(
        """
        INSERT INTO crl_store
        VALUES (%s, %s, %s)
        ON CONFLICT DO NOTHING
        """,
        (
            number,
            pem,
            crl.next_update_utc
        )
    )
    return crl, number

# Прием актуального списка отзыва от удостоверяющего центра.
@router.post("/crl")
def refresh_crl(body: CRLBody, request: Request):
    # Обновление доступно только машинной идентичности УЦ.
    node(request, {"ca"})
    with connect() as db:
        try:
            _, number = store_crl(
                db,
                body.crl
            )
        except (
            ValueError,
            OSError,
            x509.ExtensionNotFound
        ) as exc:
            raise HTTPException(
                422,
                "CRL не принят"
            ) from exc
        # Проверка наличия задания на установку данной версии.
        old = one(
            db,
            """
            SELECT id
            FROM jobs
            WHERE kind='refresh-crl'
              AND body->>'number'=%s
            """,
            (str(number),)
        )
        # Формирование задания шлюзу при отсутствии дубликата.
        if not old:
            enqueue(
                db,
                "hq",
                "refresh-crl",
                {
                    "crl": body.crl,
                    "number": number
                }
            )
        # Поиск заявок с истекшим сроком действия.
        for row in rows(
            db,
            """
            SELECT id
            FROM access_requests
            WHERE expires_at<=now()
              AND status NOT IN (
                  'revoking',
                  'revoked',
                  'failed'
              )
            ORDER BY id
            """
        ):
            # Автоматическое инициирование отзыва допуска.
            revoke_request(
                db,
                row["id"],
                "timer-ca"
            )
        return {
            "number": number
        }

# Обработка подтверждения применения версии сетевой политики.
# Версия считается полностью примененной только после получения корректных подтверждений от обоих VPN-шлюзов.
def accept_policy(db, job, result):
    # Получение параметров исходного задания.
    spec = job["body"]["spec"]
    version = job["body"]["version"]
    target = job["target"]
    # Проверка принадлежности задания допустимому шлюзу.
    if (
        target not in {"hq", "bra"}
        or job["body"]["target"] != target
    ):
        raise ValueError(
            "Некорректный исполнитель сетевой политики"
        )
    # Формирование ожидаемого результата исполнения.
    wanted = {
        "version": version,
        "digest": job["body"]["digest"],
        "permitted": spec["permitted"]
    }
    # Проверка соответствия подтверждения исходному заданию.
    if (
        result != wanted
        or type(result.get("version")) is not int
        or type(result.get("permitted")) is not bool
    ):
        raise ValueError(
            "Версия шлюза не подтверждена"
        )
    # Блокировка записи версии политики исключает одновременную обработку подтверждений двух шлюзов.
    policy = one(db, """
        SELECT id, state, digest
        FROM policy_versions
        WHERE id=%s
        FOR UPDATE
    """, (version,))
    # Проверка состояния согласованной версии политики.
    if (
        not policy
        or policy["state"] != "applying"
        or policy["digest"] != wanted["digest"]
    ):
        raise ValueError(
            "Некорректное состояние сетевой политики"
        )
    # Регистрация подтверждения конкретного VPN-шлюза с проверкой соответствия версии и задания.
    receipt = one(db, """
        UPDATE policy_receipts
        SET seen_at=now()
        WHERE version=%s
          AND target=%s
          AND job_id=%s
        RETURNING target
    """, (
        version,
        target,
        job["id"]
    ))
    if not receipt:
        raise ValueError(
            "Ожидаемое подтверждение шлюза отсутствует"
        )
    # Обновление сведений о действующей версии шлюза.
    db.execute("""
        UPDATE policy_targets
        SET version=%s,
            permitted=%s
        WHERE target=%s
    """, (
        version,
        result["permitted"],
        target
    ))
    # Получение подтверждений исполнительных узлов.
    receipts = rows(db, """
        SELECT target, seen_at
        FROM policy_receipts
        WHERE version=%s
    """, (version,))
    # Завершение применения допускается только при наличии подтверждений HQ-GW и BRA-GW.
    if (
        {receipt["target"] for receipt in receipts}
        == {"hq", "bra"}
        and all(
            receipt["seen_at"] is not None
            for receipt in receipts
        )
    ):
        db.execute("""
            UPDATE policy_versions
            SET state='applied'
            WHERE id=%s
        """, (version,))