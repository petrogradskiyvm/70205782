-- Реестр связывает площадки со шлюзами и адресами сегментов.
CREATE TABLE sites (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    code text NOT NULL UNIQUE,
    name text NOT NULL,
    enabled boolean NOT NULL DEFAULT true
);

CREATE TABLE gateways (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    site_id integer NOT NULL REFERENCES sites (id),
    code text NOT NULL UNIQUE,
    transport inet NOT NULL UNIQUE,
    management inet NOT NULL UNIQUE
);

CREATE TABLE segments (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    site_id integer NOT NULL REFERENCES sites (id),
    label text NOT NULL,
    network cidr NOT NULL UNIQUE
);

-- Нижеуказанные иллюстрационные данные соответствуют топологии учебного стенда.
INSERT INTO sites (code, name) VALUES ('HQ', 'Головная площадка'), ('BRA', 'Филиал-А');
INSERT INTO gateways (site_id, code, transport, management)
SELECT id, 'hq', '192.0.2.10'::inet, '10.64.30.11'::inet FROM sites WHERE code = 'HQ'
UNION ALL
SELECT id, 'bra', '192.0.2.20'::inet, '10.64.30.12'::inet FROM sites WHERE code = 'BRA';
INSERT INTO segments (site_id, label, network)
SELECT id, 'Сервисы центра', '10.64.10.0/24'::cidr FROM sites WHERE code = 'HQ'
UNION ALL SELECT id, 'Контрольная сеть', '10.64.11.0/24'::cidr FROM sites WHERE code = 'HQ'
UNION ALL SELECT id, 'Сервисы филиала', '10.64.20.0/24'::cidr FROM sites WHERE code = 'BRA';
GRANT SELECT ON sites, gateways, segments TO uzsv_app;