-- Предоставление приложению прав на создание учётных записей.
GRANT INSERT (username, role, display_name, password_hash)
ON users TO uzsv_app;

-- Предоставление права на изменение ФИО пользователей.
GRANT UPDATE (display_name)
ON users TO uzsv_app;

-- Разрешение использования последовательности идентификаторов пользователей.
GRANT USAGE ON SEQUENCE users_id_seq TO uzsv_app;

-- Расширение журнала аудита для хранения дополнительных сведений об административных операциях
-- в формате JSONB.
ALTER TABLE audit
ADD COLUMN details jsonb NOT NULL DEFAULT '{}'::jsonb;