# Модуль управления очередью заданий АС УЗСВ.
from uuid import uuid4
from psycopg.types.json import Jsonb
from uzsv.db import one


# Постановка задания в очередь с указанием исполнителя,
# типа операции, параметров и связанной заявки.
def enqueue(db, target, kind, body, request_id=None):

    # Формирование уникального идентификатора задания.
    # Конфликт по заявке и типу операции предотвращает дублирование.
    row=one(db,"""
        INSERT INTO jobs(id,request_id,target,kind,body) VALUES (%s,%s,%s,%s,%s)
        ON CONFLICT (request_id,kind) DO NOTHING RETURNING id
    """,(uuid4(),request_id,target,kind,Jsonb(body)))

    # Если задание уже существует, возвращаем его идентификатор вместо создания повторной записи.
    if not row:
        row=one(db,"SELECT id FROM jobs WHERE request_id=%s AND kind=%s",
                (request_id,kind))
    return row["id"]