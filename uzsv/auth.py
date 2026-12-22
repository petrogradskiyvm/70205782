# Модуль аутентификации и контроля доступа пользователей.
# Обеспечивает проверку паролей, ограничение попыток входа, создание и завершение пользовательских сеансов,
# проверку полномочий и регистрацию событий безопасности.

from hashlib import sha256
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError
from fastapi import HTTPException, Request

from uzsv.db import audit, connect, one

hasher = PasswordHasher()
# Фиктивный хеш позволяет выполнить Argon2 и для неизвестного логина.
_dummy = hasher.hash(secrets.token_urlsafe())

# Значение токена отправляется клиенту, а сервер хранит его SHA-256.
def digest(token):
    return sha256(token.encode("utf-8")).hexdigest()

def zone(request):
    return request.headers.get("x-uzsv-zone", "local")

def verify_password(encoded, supplied):
    try:
        return hasher.verify(encoded, supplied)
    except (VerificationError, InvalidHashError):
        return False

# Вход применяет ограничение попыток до выдачи серверного сеанса.
def authenticate(username, password, request):
    with connect() as db:
        source = request.headers.get("x-uzsv-peer", "local")
        # Хеш логина определяет корзину для учета попыток входа.
        # Число корзин ограничивает объем таблицы login_limits.
        bucket = sha256(username.encode()).digest()[0] % 32
        key = f"login-{bucket:02d}"
        limit = one(db, """
            INSERT INTO login_limits VALUES (%s, now(), 1)
            ON CONFLICT (username) DO UPDATE SET
              attempts=CASE WHEN login_limits.since < now()-interval '5 min'
                             THEN 1 ELSE login_limits.attempts+1 END,
              since=CASE WHEN login_limits.since < now()-interval '5 min'
                          THEN now() ELSE login_limits.since END
            RETURNING attempts
        """, (key,))

        # Блокировка строки согласует проверку входа с отключением этой записи.
        account = one(db, "SELECT * FROM users WHERE username=%s FOR NO KEY UPDATE",
                      (username,))
        if limit["attempts"] > 5:
            audit(db, username, "login", source, "limited", zone(request))
            return 429, None
        ok = verify_password(account["password_hash"] if account else _dummy, password)
        # Проверка учётных данных, активности учётной записи и разрешения на вход из соответствующей сетевой зоны.
        # Из сети выдачи допускается вход только сотрудникам.
        if not ok or not account or not account["active"] or (
                zone(request) == "issue" and account["role"] != "staff"
        ):
            audit(db, username, "login", source, "denied", zone(request))
            return 401, None

        # После входа очищаются просроченные сеансы и создается новый токен.
        db.execute("DELETE FROM login_limits WHERE username=%s", (key,))
        db.execute("DELETE FROM sessions WHERE expires_at <= now()")
        token = secrets.token_urlsafe(32)
        db.execute(
            "INSERT INTO sessions VALUES (%s,%s,now()+interval '30 min')",
            (digest(token), account["id"]),
        )
        audit(db, username, "login", source, zone=zone(request))
    return 200, {"token": token, "role": account["role"], "username": username}

def bearer(request):
    kind, _, token = request.headers.get("authorization", "").partition(" ")
    if kind.lower() != "bearer" or not 30 <= len(token) <= 100:
        raise HTTPException(401, "Войдите в систему")
    return token

# Для редактирования нужны действующий сеанс, активная запись и разрешенная роль.
def identity(db, request, allowed=None):
    account = one(db, """
        SELECT u.id,u.username,u.role,u.display_name
        FROM sessions s JOIN users u ON u.id=s.user_id
        WHERE s.digest=%s AND s.expires_at>now() AND u.active
        FOR SHARE OF u
    """, (digest(bearer(request)),))
    if not account:
        raise HTTPException(401, "Сеанс истек")
    if allowed and account["role"] not in allowed:
        raise HTTPException(403, "Недостаточно прав")
    if zone(request) == "issue" and account["role"] != "staff":
        raise HTTPException(403, "Требуется отдельное АРМ")
    return account

# Выход удаляет серверную запись сеанса и оставляет событие аудита.
def logout(request):
    with connect() as db:
        account = identity(db, request)
        db.execute("DELETE FROM sessions WHERE digest=%s", (digest(bearer(request)),))
        audit(db, account["username"], "logout", account["id"], zone=zone(request))
