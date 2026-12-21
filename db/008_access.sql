-- Каждое устройство связано с владельцем.
CREATE TABLE devices (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    owner_id integer NOT NULL REFERENCES users(id),
    tag text UNIQUE NOT NULL,
    managed boolean NOT NULL DEFAULT true
);

-- Статус заявки и срок нужны для управления жизненным циклом допуска.
CREATE TABLE access_requests (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    owner_id integer NOT NULL REFERENCES users(id),
    device_id integer NOT NULL REFERENCES devices(id),
    purpose text NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    expires_at timestamptz NOT NULL,
    status text NOT NULL CHECK (status IN (
      'draft','approved','issuing','issued','applying','active','revoking','revoked','failed')),
    owner_ref text,
    approved_by integer REFERENCES users(id),
    csr text
);

-- Частичный индекс ограничивает число одновременно открытых заявок.
CREATE UNIQUE INDEX access_one_open ON access_requests(owner_id)
 WHERE status NOT IN ('revoked','failed');
GRANT SELECT,INSERT,UPDATE ON devices,access_requests TO uzsv_app;
GRANT USAGE ON SEQUENCE devices_id_seq,access_requests_id_seq TO uzsv_app;