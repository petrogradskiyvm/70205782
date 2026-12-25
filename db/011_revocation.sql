-- Хранение выпущенных версий списка отзыва сертификатов и сроков их действия.
CREATE TABLE crl_store (
    number bigint PRIMARY KEY CHECK (number > 0),
    pem text NOT NULL,
    next_update timestamptz NOT NULL
);

-- Разрешения серверного приложения на чтение и добавление версий списка отзыва.
GRANT SELECT, INSERT ON crl_store TO uzsv_app;