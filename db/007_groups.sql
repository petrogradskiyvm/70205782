-- Группы доступа с уникальными идентификаторами и кодами.
CREATE TABLE groups (
    id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    code text NOT NULL UNIQUE CHECK (code ~ '^[a-z][a-z0-9_-]{2,29}$'),
    name text NOT NULL
);

-- Связь пользователей с группами доступа.
CREATE TABLE group_members (
    group_id integer NOT NULL REFERENCES groups(id),
    user_id integer NOT NULL REFERENCES users(id),
    PRIMARY KEY (group_id, user_id)
);

-- Начальная группа доступа преподавателей.
INSERT INTO groups (code, name)
VALUES ('teachers', 'Учебный кабинет преподавателя');

-- Права учетной записи приложения на управление группами.
GRANT SELECT, INSERT, UPDATE ON groups TO uzsv_app;
GRANT SELECT, INSERT, DELETE ON group_members TO uzsv_app;
GRANT USAGE ON SEQUENCE groups_id_seq TO uzsv_app;