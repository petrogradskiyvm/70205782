# Управление последовательностью предоставления сетевого VPN-допуска и резервированием адреса.

from fastapi import HTTPException
from uzsv.db import audit, one
from uzsv.jobs import enqueue

# Получение заявки с транзакционными блокировками.
def lock_admission(db, rid):
    # Сериализация операций предоставления доступа с использованием единственного учебного VPN-адреса.
    db.execute(
        "SELECT pg_advisory_xact_lock(11010)"
    )
    reference = one(
        db,
        """
        SELECT owner_id
        FROM access_requests
        WHERE id=%s
        """,
        (rid,)
    )
    if not reference:
        raise HTTPException(
            404,
            "Заявка не найдена"
        )
    # Блокировка учетной записи сотрудника перед блокировкой заявки для согласования порядка доступа с операциями
    # блокировки пользователя.
    owner = one(
        db,
        """
        SELECT id, role, active
        FROM users
        WHERE id=%s
        FOR SHARE
        """,
        (reference["owner_id"],)
    )
    # Получение актуального состояния заявки.
    row = one(
        db,
        """
        SELECT *,
               expires_at>now() AS within_term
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
    return row, owner

# Проверка возможности предоставления сетевого допуска.
def validate_admission(db, row, owner, actor):
    # Проверка срока действия заявки.
    if not row["within_term"]:
        raise HTTPException(
            409,
            "Срок действия заявки истек"
        )
    # Проверка состояния учетной записи сотрудника.
    if (
        not owner
        or not owner["active"]
        or owner["role"] != "staff"
    ):
        raise HTTPException(
            409,
            "Учетная запись сотрудника недоступна"
        )
    # Проверка принадлежности согласования и исполнения разным администраторам.
    if (
        not row["approved_by"]
        or row["approved_by"] == actor["id"]
    ):
        raise HTTPException(
            409,
            "Нарушено разделение полномочий"
        )
    # Проверка действующего членства сотрудника в группе доступа.
    if not one(
        db,
        """
        SELECT 1
        FROM group_members m
        JOIN groups g ON g.id=m.group_id
        WHERE g.code='teachers'
          AND m.user_id=%s
        """,
        (row["owner_id"],)
    ):
        raise HTTPException(
            409,
            "Членство в группе доступа отсутствует"
        )
    # Проверка принадлежности зарегистрированного управляемого устройства сотруднику.
    if not one(
        db,
        """
        SELECT id
        FROM devices
        WHERE id=%s
          AND owner_id=%s
          AND managed
        """,
        (
            row["device_id"],
            row["owner_id"]
        )
    ):
        raise HTTPException(
            409,
            "Устройство сотрудника недоступно"
        )
    # Проверка занятости единственного VPN-адреса.
    # Текущая заявка исключается из проверки.
    if one(
        db,
        """
        SELECT id
        FROM access_requests
        WHERE id<>%s
          AND status IN (
              'issuing',
              'applying',
              'active',
              'revoking'
          )
        """,
        (row["id"],)
    ):
        raise HTTPException(
            409,
            "Фиксированный VPN-адрес занят"
        )

# Постановка задания шлюзу после успешного выпуска сертификата удостоверяющим центром.
def queue_binding(db, row, owner, actor):
    # Повторная проверка условий допуска непосредственно перед его применением.
    validate_admission(
        db,
        row,
        owner,
        actor
    )
    if row["status"] != "issued":
        raise HTTPException(
            409,
            "Сертификат еще не выпущен"
        )
    # Получение действительного и неотозванного сертификата сотрудника.
    cert = one(
        db,
        """
        SELECT cn, serial, pem
        FROM certificates
        WHERE request_id=%s
          AND revoked_at IS NULL
          AND not_after>now()
        """,
        (row["id"],)
    )
    if not cert:
        raise HTTPException(
            409,
            "Действительный сертификат отсутствует"
        )
    # Проверка ранее сформированного задания.
    existing = one(
        db,
        """
        SELECT id, state
        FROM jobs
        WHERE request_id=%s
          AND kind='bind'
        """,
        (row["id"],)
    )
    if existing:
        raise HTTPException(
            409,
            "Задание применения уже существует"
        )
    # Формирование задания исполнительному узлу головной площадки.
    job = enqueue(
        db,
        "hq",
        "bind",
        dict(
            cert,
            expires_at=row["expires_at"].isoformat()
        ),
        row["id"]
    )
    # Перевод заявки в состояние применения допуска.
    db.execute(
        """
        UPDATE access_requests
        SET status='applying'
        WHERE id=%s
        """,
        (row["id"],)
    )
    # Регистрация применения допуска от имени сетевого администратора, инициировавшего операцию.
    audit(
        db,
        actor["username"],
        "request.apply",
        row["id"]
    )
    return {
        "id": job,
        "state": "queued"
    }