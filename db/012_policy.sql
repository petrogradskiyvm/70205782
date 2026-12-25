-- Хранение версий межплощадочной сетевой политики.
-- Каждая версия содержит параметры сетевого правила, контрольную сумму, сведения об авторе и согласовании.
CREATE TABLE policy_versions (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    creator integer NOT NULL REFERENCES users(id),
    approver integer REFERENCES users(id),
    created_at timestamptz NOT NULL DEFAULT now(),
    spec jsonb NOT NULL,
    digest text NOT NULL,
    state text NOT NULL CHECK (
        state IN ('draft', 'approved', 'applying', 'applied')
    ),
    UNIQUE(id, digest)
);

-- Хранение сведений о текущей версии сетевой политики на каждом исполнительном VPN-шлюзе.
CREATE TABLE policy_targets (
    target text PRIMARY KEY REFERENCES gateways(code),
    version integer NOT NULL DEFAULT 0,
    permitted boolean NOT NULL DEFAULT true
);

-- Регистрация VPN-шлюзов головной площадки и филиала.
-- Нулевая версия соответствует исходному состоянию политики.
INSERT INTO policy_targets(target)
VALUES ('hq'), ('bra');

-- Хранение подтверждений применения конкретной версии сетевой политики каждым исполнительным VPN-шлюзом.
CREATE TABLE policy_receipts (
    version integer NOT NULL REFERENCES policy_versions(id),
    target text NOT NULL REFERENCES policy_targets(target),
    job_id uuid NOT NULL REFERENCES jobs(id),
    seen_at timestamptz,
    PRIMARY KEY(version, target)
);

-- Предоставление прикладной роли необходимых прав доступа.
GRANT SELECT, INSERT, UPDATE
ON policy_versions, policy_targets, policy_receipts
TO uzsv_app;

GRANT USAGE
ON SEQUENCE policy_versions_id_seq
TO uzsv_app;