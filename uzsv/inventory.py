# Модуль серверного доступа к реестрам сетевой инфраструктуры АС УЗСВ.
# Обеспечивает получение сведений о площадках, шлюзах и сетевых сегментах из PostgreSQL с проверкой
# полномочий пользователя.

from fastapi import APIRouter, Request
from uzsv.auth import identity
from uzsv.db import connect, rows

router = APIRouter(prefix="/v1")

# Площадки, доступные административным ролям.
@router.get("/sites")
def sites(request: Request):
    with connect() as db:
        identity(db, request, {"sec", "net"})
        return rows(db, "SELECT id,code,name,enabled FROM sites ORDER BY code")

# Шлюзы выводятся вместе с кодами площадок из связанной таблицы.
@router.get("/gateways")
def gateways(request: Request):
    with connect() as db:
        identity(db, request, {"sec", "net"})
        return rows(db, """
            SELECT g.id,g.code,s.name AS site,host(g.transport) AS transport,
                   host(g.management) AS management
            FROM gateways g JOIN sites s ON s.id=g.site_id ORDER BY g.code
        """)

# Представление сегментов отдает адреса вместе с назначением и площадкой.
@router.get("/segments")
def segments(request: Request):
    with connect() as db:
        identity(db, request, {"sec", "net"})
        return rows(db, """
            SELECT t.id,s.name AS site,t.label,t.network::text AS network
            FROM segments t JOIN sites s ON s.id=t.site_id ORDER BY t.id
        """)
