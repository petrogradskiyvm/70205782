# Управление отзывом предоставленных VPN-допусков.
# Формирование заданий удостоверяющему центру и регистрация действий.

from fastapi import HTTPException
from uzsv.db import audit, one
from uzsv.jobs import enqueue

# Инициирование отзыва допуска по идентификатору заявки.
def revoke_request(db, rid, actor):
    # Блокировка записи заявки на время обработки.
    row = one(
        db,
        """
        SELECT id, status
        FROM access_requests
        WHERE id=%s
        FOR UPDATE
        """,
        (rid,)
    )
    if not row:
        raise HTTPException(
            404,
            "Заявка не найдена"
        )
    # Повторный запрос не создаёт дублирующих заданий.
    if row["status"] in ("revoking", "revoked"):
        return {
            "status": row["status"]
        }
    # Проверка наличия выпущенного сертификата.
    cert = one(
        db,
        """
        SELECT cn, serial
        FROM certificates
        WHERE request_id=%s
        """,
        (rid,)
    )
    # При наличии сертификата требуется исполнение отзыва на УЦ.
    # При его отсутствии заявка переводится в отозванное состояние.
    status = "revoking" if cert else "revoked"
    if cert:
        enqueue(
            db,
            "ca",
            "revoke-ca",
            dict(cert),
            rid
        )
    # Обновление состояния заявки.
    db.execute(
        """
        UPDATE access_requests
        SET status=%s
        WHERE id=%s
        """,
        (status, rid)
    )
    # Регистрация инициирования отзыва в журнале аудита.
    audit(
        db,
        actor,
        "request.revoke",
        rid,
        status
    )
    return {
        "status": status
    }

# Отзыв незавершённых и действующих допусков пользователя.
def revoke_user(db, uid, actor):
    pending = db.execute(
        """
        SELECT id
        FROM access_requests
        WHERE owner_id=%s
          AND status NOT IN ('revoked', 'revoking')
        ORDER BY id
        FOR UPDATE
        """,
        (uid,)
    ).fetchall()
    # Последовательная обработка заявок пользователя.
    for row in pending:
        revoke_request(
            db,
            row["id"],
            actor
        )