-- Закрепление ролей за справочником, которые используются при проверке полномочий.
CREATE TABLE roles (
    code text PRIMARY KEY CHECK (code IN ('sec','net','staff')),
    label text NOT NULL
);

INSERT INTO roles VALUES
    ('sec','Администратор ИБ'),
    ('net','Сетевой администратор'),
    ('staff','Сотрудник');

-- Учетная запись ссылается на роль и хранит хэш пароля.
CREATE TABLE users (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username text NOT NULL UNIQUE CHECK (username ~ '^[a-z][a-z0-9_-]{2,39}$'),
    role text NOT NULL REFERENCES roles(code),
    display_name text NOT NULL,
    password_hash text NOT NULL,
    active boolean NOT NULL DEFAULT true
);

GRANT SELECT ON roles, users TO uzsv_app;