# Серверный модуль управления сертификатами и выдачи VPN-профилей сотрудникам.

from hashlib import sha256
from pathlib import Path
import os
from fastapi import APIRouter, HTTPException, Request
from cryptography import x509
from uzsv.auth import identity
from uzsv.db import audit, connect, one, rows
from uzsv.pki import verify_crl

router = APIRouter(prefix="/v1")

# Шаблон конфигурации клиентского подключения OpenVPN.
TEMPLATE = """client
dev tun
proto udp4
remote 192.0.2.10 1195
nobind
disable-dco
remote-cert-tls server
verify-x509-name gw-hq-c2s name
tls-version-min 1.2
data-ciphers AES-256-GCM:AES-128-GCM
allow-compression no
ca c2s-ca.crt
cert employee.crt
key employee.key
crl-verify c2s-crl.pem
persist-tun
persist-key
verb 3
"""

# Формирование реестра сертификатов с учетом принадлежности сертификата и полномочий пользователя.
@router.get("/certificates")
def certificates(request: Request):
    with connect() as db:
        user = identity(db, request)
        return rows(db, """
            SELECT c.id,
                   c.request_id,
                   c.cn,
                   c.serial,
                   c.not_after,
                   c.revoked_at,
                   r.status
            FROM certificates c
            JOIN access_requests r ON r.id = c.request_id
            WHERE r.owner_id = %s
               OR %s IN ('sec', 'net')
            ORDER BY c.id DESC
        """, (user["id"], user["role"]))

# Выдача VPN-профиля владельцу действующего допуска.
@router.get("/requests/{rid}/profile")
def profile(rid: int, request: Request):
    with connect() as db:
        # Получение профиля доступно сотруднику.
        user = identity(db, request, {"staff"})
        # Проверка принадлежности заявки, состояния допуска, срока действия сертификата и отсутствия отзыва.
        cert = one(db, """
            SELECT c.pem, c.serial
            FROM certificates c
            JOIN access_requests r ON r.id = c.request_id
            WHERE r.id = %s
              AND r.owner_id = %s
              AND r.status = 'active'
              AND r.expires_at > now()
              AND c.revoked_at IS NULL
              AND c.not_after > now()
        """, (rid, user["id"]))
        if not cert:
            raise HTTPException(
                404,
                "Действующий собственный допуск отсутствует"
            )
        # Определение каталога материалов доверия.
        directory = Path(
            os.getenv("UZSV_PKI_DIR", "/etc/uzsv")
        )
        ca_path = directory / "c2s-ca.crt"
        crl_path = directory / "c2s-crl.pem"
        # Получение последней версии CRL из базы данных.
        latest = one(db, """
            SELECT number, pem
            FROM crl_store
            ORDER BY number DESC
            LIMIT 1
        """)

        # Получение сертификата УЦ и проверка актуальности списка отзыва.
        try:
            ca_pem = ca_path.read_text(encoding="ascii")
            # Начальный файл CRL используется только при отсутствии записей в БД.
            if latest is not None:
                crl_pem = latest["pem"]
                minimum = latest["number"]
            else:
                crl_pem = crl_path.read_text(encoding="ascii")
                minimum = 0
            crl, number = verify_crl(crl_pem, ca_path, minimum)
            # Номер подписанного CRL должен соответствовать записи в БД.
            if latest is not None and number != latest["number"]:
                raise ValueError("Номер CRL не соответствует записи в БД")
        except (ValueError, OSError, x509.ExtensionNotFound) as exc:
            raise HTTPException(
                503,
                "Материалы доверия недоступны или устарели"
            ) from exc
        # Запрет выдачи профиля при наличии сертификата в актуальном CRL.
        if crl.get_revoked_certificate_by_serial_number(
                int(cert["serial"])
        ) is not None:
            raise HTTPException(403, "Сертификат отозван")
        # Вычисление контрольной суммы конфигурации.
        digest = sha256(
            TEMPLATE.encode("ascii")
        ).hexdigest()
        # Регистрация факта выдачи VPN-профиля.
        db.execute("""
            INSERT INTO profiles(request_id, user_id, sha256)
            VALUES (%s, %s, %s)
        """, (rid, user["id"], digest))
        # Регистрация события в журнале аудита.
        audit(
            db,
            user["username"],
            "profile.export",
            rid
        )
        # Передача открытых материалов и сведений, необходимых для проверки принадлежности профиля.
        return {
            "request_id": rid,
            "owner_id": user["id"],
            "serial": str(cert["serial"]),
            "ovpn": TEMPLATE,
            "cert": cert["pem"],
            "ca": ca_pem,
            "crl": crl_pem
        }

# Получение актуальных сведений о собственном VPN-допуске без формирования и повторной выдачи профиля.
@router.get("/requests/{rid}/vpn-info")
def vpn_info(rid: int, request: Request):
    with connect() as db:
        # Просмотр собственного допуска доступен сотруднику.
        user = identity(db, request, {"staff"})
        # Определение актуального состояния допуска.
        info = one(db, """
            SELECT r.status,
                   r.expires_at,
                   c.not_after,
                   c.revoked_at,
                   (
                       r.status = 'active'
                       AND r.expires_at > now()
                       AND c.not_after > now()
                       AND c.revoked_at IS NULL
                   ) IS TRUE AS allowed
            FROM access_requests r
            LEFT JOIN certificates c
                ON c.request_id = r.id
            WHERE r.id = %s
              AND r.owner_id = %s
        """, (rid, user["id"]))
        if not info:
            raise HTTPException(
                404,
                "Заявка не найдена"
            )
        # Уточнение отображаемого состояния при окончании срока действия либо отзыве сертификата.
        if info["status"] == "active" and not info["allowed"]:
            info["status"] = (
                "expired"
                if not info["revoked_at"]
                else "revoked"
            )
        return info