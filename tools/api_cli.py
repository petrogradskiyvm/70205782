# api_cli.py вспомогательный инструмент.
# Позволяет проверять серверную часть АС УЗСВ без запуска графического приложения, отправлять запросы к API
# и контролировать соответствие полученных HTTP-ответов ожидаемым.

from argparse import ArgumentParser
import getpass
import json
import sys
import httpx

from uzsv.config import ISSUE_URL, MGMT_URL, api_trust

# Консольная проверка использует тот же API и проверяет доверие TLS.
def main():
    parser = ArgumentParser()
    parser.add_argument(
        "method",
        choices=("GET", "POST", "PUT")
    )
    parser.add_argument("path")
    parser.add_argument("--user")
    parser.add_argument("--issue", action="store_true")
    parser.add_argument(
        "--stdin",
        action="store_true",
        help="Получить одно тело JSON из Terminal"
    )
    parser.add_argument("--expect", type=int, default=200)
    args = parser.parse_args()
    if not args.path.startswith("/") or args.path.startswith("//"):
        parser.error(
            "Укажите относительный путь, например /v1/me"
        )
    location = ISSUE_URL if args.issue else MGMT_URL
    tls = api_trust()
    body = (
        json.loads(sys.stdin.buffer.read().decode("utf-8"))
        if args.stdin
        else None
    )
    with httpx.Client(
        base_url=location,
        verify=tls,
        trust_env=False,
        timeout=4
    ) as http:
        token = None
        if args.user:
            # getpass читает пароль без хранения в командной строке.
            login = http.post(
                "/v1/login",
                json={
                    "username": args.user,
                    "password": getpass.getpass(
                        "Пароль Вашего пользователя: "
                    ),
                }
            )
            if login.status_code != 200:
                print(
                    "Вход отклонен, HTTP",
                    login.status_code
                )
                return 1
            token = login.json()["token"]
            http.headers["Authorization"] = "Bearer " + token
        try:
            response = http.request(
                args.method,
                args.path,
                json=body
            )
            print("HTTP", response.status_code)
            reply = response.json()
            # Исключение токена из отображаемого ответа.
            if isinstance(reply, dict) and "token" in reply:
                reply = dict(reply, token="[выдан]")
            print(
                json.dumps(
                    reply,
                    ensure_ascii=False,
                    indent=2
                )
            )
            return int(response.status_code != args.expect)
        finally:
            # Завершение временного пользовательского сеанса.
            if token:
                http.post("/v1/logout")

if __name__ == "__main__":
    raise SystemExit(main())