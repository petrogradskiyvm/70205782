# Инструмент управления миграциями (модификации) базы данных PostgreSQL.
# Обеспечивает последовательное применение SQL-миграций, ведение истории изменений структуры базы данных
# и контроль целостности ранее применённых миграций посредством SHA-256.

import hashlib
import sys
from pathlib import Path

import psycopg

# Мигратор применяет SQL-файлы по порядку и учитывает ранее выполненные
def migrate(dsn, directory):
    with psycopg.connect(dsn, autocommit=True) as db:
        db.execute('SET ROLE uzsv_owner')
        # Сессионный замок оставляет один экземпляр мигратора на БД.
        db.execute('SELECT pg_advisory_lock(64030)')
        db.execute('''
            CREATE TABLE IF NOT EXISTS schema_migrations (
            name text PRIMARY KEY, sha256 text NOT NULL,
            applied_at timestamptz NOT NULL DEFAULT now()
            )
        ''')
        for path in sorted(directory.glob('[0-9]*.sql')):
            content = path.read_bytes()
            digest = hashlib.sha256(content).hexdigest()
            existing = db.execute(
                'SELECT sha256 FROM schema_migrations WHERE name=%s',(path.name,),
            ).fetchone()
            # Контрольная сумма выявляет изменение уже примененной миграции.
            if existing:
                if existing[0] != digest:
                    raise SystemExit(f'Изменена примененная миграция {path.name}')
                print('пропуск',path.name)
                continue
            # Миграция и запись об ее применении подтверждаются одной транзакцией.
            with db.transaction():
                db.execute(content.decode('utf-8'), prepare=False)
                db.execute('INSERT INTO schema_migrations (name, sha256) VALUES (%s, %s)',
                           (path.name,digest))
            print('применена',path.name)

if __name__ == '__main__':
    migrate(sys.argv[1], Path(__file__).resolve().parents[1]/'db')