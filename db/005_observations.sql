-- У каждого шлюза и туннеля хранится последняя принятая проба.

CREATE TABLE observations (
    gateway text NOT NULL REFERENCES gateways(code),
    tunnel text NOT NULL,
    running boolean NOT NULL,
    peers integer NOT NULL CHECK (peers >= 0),
    received_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(gateway,tunnel)
);

GRANT SELECT,INSERT,UPDATE ON observations TO uzsv_app;