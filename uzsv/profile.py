# Серверный модуль управления сертификатами и выдачи VPN-профилей сотрудникам.

from hashlib import sha256
from pathlib import Path
import os

from fastapi import APIRouter, HTTPException, Request
from uzsv.auth import identity
from uzsv.db import audit, connect, one, rows
from uzsv.pki import verify_crl

router = APIRouter(prefix="/v1")

# Шаблон конфигурации клиентского подключения OpenVPN.
# Закрытый ключ хранится на рабочей станции сотрудника.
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

# Получение реестра сертификатов с учетом принадлежности сертификата и полномочий пользователя.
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
        # Проверка принадлежности заявки, ее состояния, срока действия допуска и сертификата.
        cert = one(db, """
            SELECT c.pem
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
        # Получение каталога открытых материалов доверия.
        directory = Path(
            os.getenv("UZSV_PKI_DIR", "/etc/uzsv")
        )
        ca_path = directory / "c2s-ca.crt"
        crl_path = directory / "c2s-crl.pem"
        # Чтение сертификата УЦ и проверка актуальности CRL.
        try:
            ca_pem = ca_path.read_text(encoding="ascii")
            crl_pem = crl_path.read_text(encoding="ascii")

            verify_crl(crl_pem, ca_path)
        except (ValueError, OSError) as exc:
            raise HTTPException(
                503,
                "Материалы доверия недоступны или устарели"
            ) from exc
        # Вычисление контрольной суммы шаблона.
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
        # Передача только конфигурации и открытых криптографических материалов.
        return {
            "ovpn": TEMPLATE,
            "cert": cert["pem"],
            "ca": ca_pem,
            "crl": crl_pem
        }