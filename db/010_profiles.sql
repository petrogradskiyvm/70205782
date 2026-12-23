-- Журнал выдачи VPN-профилей сотрудникам.
-- Каждая запись связывает пользователя, заявку, время выдачи и контрольную сумму конфигурации.

CREATE TABLE profiles (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    request_id integer NOT NULL REFERENCES access_requests(id),
    user_id integer NOT NULL REFERENCES users(id),
    exported_at timestamptz NOT NULL DEFAULT now(),
    sha256 text NOT NULL
);

-- Серверному приложению разрешается просматривать и добавлять записи о выдаче VPN-профилей.
GRANT SELECT, INSERT ON profiles TO uzsv_app;
GRANT USAGE ON SEQUENCE profiles_id_seq TO uzsv_app;