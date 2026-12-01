-- В сеансах хранятся хеши токенов и их срок действия.
CREATE TABLE sessions (
    digest text PRIMARY KEY,
    user_id integer NOT NULL REFERENCES users(id),
    expires_at timestamptz NOT NULL
);

CREATE INDEX sessions_user_idx ON sessions(user_id);

-- Хранение счетчиков попыток отдельно от пользовательских сеансов.
CREATE TABLE login_limits (
    username text PRIMARY KEY,
    since timestamptz NOT NULL,
    attempts integer NOT NULL
);

-- Событие аудита связывает исполнителя и результат с объектом.
CREATE TABLE audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at timestamptz NOT NULL DEFAULT now(),
    actor text NOT NULL,
    action text NOT NULL,
    target text NOT NULL,
    outcome text NOT NULL,
    zone text NOT NULL
);

-- Роль API получает права только на необходимые операции с каждой таблицей.
GRANT SELECT, INSERT, DELETE ON sessions TO uzsv_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON login_limits TO uzsv_app;
GRANT INSERT, SELECT ON audit TO uzsv_app;
GRANT USAGE ON SEQUENCE audit_id_seq TO uzsv_app;