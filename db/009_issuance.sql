-- Хранение выданных сертификатов и их привязка к соответствующим заявкам на VPN-доступ.
CREATE TABLE certificates (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    request_id integer NOT NULL UNIQUE REFERENCES access_requests(id),
    cn text NOT NULL UNIQUE,
    serial text NOT NULL UNIQUE,
    not_after timestamptz NOT NULL,
    issued_at timestamptz NOT NULL DEFAULT now(),
    pem text NOT NULL,
    revoked_at timestamptz
);

-- Очередь заданий для исполнительных компонентов АС УЗСВ.
-- Содержит параметры операции, исполнителя и состояние задания.
CREATE TABLE jobs (
    id uuid PRIMARY KEY,
    request_id integer REFERENCES access_requests(id),
    target text NOT NULL,
    kind text NOT NULL,
    body jsonb NOT NULL,
    state text NOT NULL DEFAULT 'queued'
      CHECK (state IN ('queued','leased','done','error','cancelled')),
    created_at timestamptz NOT NULL DEFAULT now(),
    lease_until timestamptz,
    attempts integer NOT NULL DEFAULT 0,
    result jsonb,

    -- Предотвращение создания повторного задания одного типа для одной заявки.
    UNIQUE(request_id,kind)
);

-- Индекс для ускорения выборки заданий исполнительными компонентами.
CREATE INDEX jobs_pick ON jobs(target,state,created_at);

-- Предоставление прикладной роли необходимых прав доступа.
GRANT SELECT,INSERT,UPDATE ON certificates,jobs TO uzsv_app;
GRANT USAGE ON SEQUENCE certificates_id_seq TO uzsv_app;