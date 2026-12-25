# Основной модуль серверного API АС УЗСВ.
# Обрабатывает HTTP-запросы клиентского приложения, обеспечивает вход и выход пользователей,
# получение сведений о текущем пользователе и проверку готовности БД.

import psycopg
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from uzsv.auth import authenticate, identity, logout
from uzsv.db import connect
from uzsv.inventory import router as inventory_router
from uzsv.monitor import router as monitor_router
from uzsv.accounts import router as accounts_router
from uzsv.access import router as access_router
from uzsv.machine import router as machine_router
from uzsv.profile import router as profile_router
from uzsv.policy import router as policy_router

app = FastAPI(title='АС УЗСВ', version='0.1.0')

# Проверка работоспособности без обращений к PostgreSQL.
@app.get('/health/live')
def live():
    return {'status': 'live'}

# Ограничения модели проверяются до обращения обработчика к данным.
class LoginBody(BaseModel):
    username: str = Field(pattern=r'^[a-z][a-z0-9_-]{2,39}$')
    password: str = Field(min_length=1, max_length=128)

# Ответ о неверном вводе не возвращает переданные значения полей.
@app.exception_handler(RequestValidationError)
def invalid_input(request, exc):
    details = [
        {'field': '.'.join(map(str, x['loc'])), 'type': x['type']}
        for x in exc.errors()
    ]
    return JSONResponse(status_code=422, content={'detail': details})

# Сбой PostgreSQL приводится к ответу о временной недоступности API.
@app.exception_handler(psycopg.OperationalError)
def database_not_ready(request, exc):
    return JSONResponse(
        status_code=503,
        content={'detail': 'База данных недоступна'}
    )

# Проверка готовности выполняет запрос к БД под прикладной ролью.
@app.get('/health/ready')
def ready():
    try:
        with connect() as db:
            db.execute('SELECT 1 FROM roles LIMIT 1').fetchone()
    except psycopg.Error as exc:
        raise HTTPException(503, 'База данных недоступна') from exc
    return {'status': 'ready'}

# Клиент получает токен только при успешной аутентификации.
@app.post('/v1/login')
def login(body: LoginBody, request: Request):
    status, result = authenticate(body.username, body.password, request)
    if status != 200:
        raise HTTPException(status, 'Вход отклонен')
    return result

# Личный кабинет получает профиль из действующего серверного сеанса.
@app.get('/v1/me')
def me(request: Request):
    with connect() as db:
        return identity(db, request)

# Завершение пользовательского сеанса.
@app.post('/v1/logout')
def leave(request: Request):
    logout(request)
    return {'status': 'closed'}

# Подключение маршрутов серверного доступа к реестрам.
app.include_router(inventory_router)

# Регистрация маршрутов приема и выдачи телеметрии VPN.
app.include_router(monitor_router)

# Подключение маршрутов управления учетными записями.
app.include_router(accounts_router)

# Подключение маршрутов API для регистрации устройств и управления заявками на VPN-доступ.
app.include_router(access_router)

# Подключение маршрутов машинного API, предназначенных для защищенного взаимодействия исполнительных узлов
# с серверной частью АС УЗСВ.
app.include_router(machine_router)

# Подключение маршрутов реестра сертификатов и выдачи VPN-профилей сотрудникам.
app.include_router(profile_router)

# Подключение маршрутов создания, просмотра и согласования версий межплощадочной сетевой политики.
app.include_router(policy_router)