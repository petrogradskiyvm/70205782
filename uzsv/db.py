# Модуль взаимодействия серверной части АС УЗСВ с PostgreSQL.
# Обеспечивает установление соединения с базой данных, выполнение SQL-запросов, получение результатов
# и регистрацию событий в журнале аудита.

from contextlib import contextmanager
import os

import psycopg
from psycopg.rows import dict_row

@contextmanager
# Сервер берет Data Source Name (DSN) из окружения и получает строки запроса как словари.
def connect():
    default = 'dbname=uzsv user=uzsv_app host=127.0.0.1 connect_timeout=3'
    with psycopg.connect(os.getenv('UZSV_DSN', default), row_factory=dict_row) as db:
        yield db

def rows (db, query, params=()):
    return db.execute(query, params).fetchall()

def one (db, query, params=()):
    return db.execute(query, params).fetchone()

# Событие привязывается к действию, исполнению, объекту и зоне запроса.
def audit (db, actor, action, target, outcome='ok', zone='mgmt'):
    db.execute(
        'INSERT INTO audit (actor, action, target, outcome, zone) VALUES (%s, %s, %s, %s, %s)',
        (actor, action, str(target), outcome, zone),
    )