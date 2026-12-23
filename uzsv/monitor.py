# Прием, хранение и выдача наблюдений состояния VPN.
from fastapi import APIRouter, Request
from pydantic import BaseModel, Field
from uzsv.auth import identity
from uzsv.db import connect, rows, one

router = APIRouter()

# Модель телеметрии ограничивает количество зарегистрированных сеансов.
class Sample(BaseModel):
    running: bool
    peers: int = Field(ge=0, le=200)

# Последняя проба обновляет одну запись для каждой пары шлюз и туннель.
def save_sample(db, gateway, tunnel, body):
    db.execute("""
        INSERT INTO observations(gateway,tunnel,running,peers)
        VALUES (%s,%s,%s,%s)
        ON CONFLICT (gateway,tunnel) DO UPDATE SET
          running=excluded.running,
          peers=excluded.peers,
          received_at=now()
    """, (gateway, tunnel, body.running, body.peers))

# Отсутствие пробы, устаревшие данные и отказ службы показываются отдельно.
@router.get("/v1/monitor")
def monitor(request: Request):
    with connect() as db:
        identity(db, request, {"sec", "net"})
        return rows(db, """
            SELECT gateway AS id,gateway,tunnel,peers,received_at,
              CASE
                WHEN received_at < now()-interval '45 seconds'
                    THEN 'Данные устарели'
                WHEN NOT running
                    THEN 'Служба остановлена'
                WHEN peers=0
                    THEN 'Нет сеансов'
                ELSE 'Есть сеансы'
              END AS state
            FROM observations ORDER BY gateway,tunnel
        """)