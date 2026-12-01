# api_cli.py вспомогательный инструмент.
# Позволяет проверять серверную часть АС УЗСВ без запуска графического приложения, отправлять запросы к API
# и контролировать соответствие полученных HTTP-ответов ожидаемым.

from argparse import ArgumentParser
import getpass
import json
from pathlib import Path
import ssl
import sys
import httpx

# Консольная проверка использует тот же API и проверяет доверие TLS.
def main():
    parser = ArgumentParser()
    parser.add_argument("method", choices=("GET", "POST", "PUT"))
    parser.add_argument("path")
    parser.add_argument("--user")
    parser.add_argument("--issue", action="store_true")
    parser.add_argument("--stdin", action="store_true",
                        help="Получить одно тело JSON из Terminal")
    parser.add_argument("--expect", type=int, default=200)
    args = parser.parse_args()
    if not args.path.startswith("/") or args.path.startswith("//"):
        parser.error("Укажите относительный путь, например /v1/me")
    location = "10.64.31.2" if args.issue else "10.64.30.10"
    ca = Path.home() / "Desktop" / "UZSV-LAB" / "api.crt"
    tls = ssl.create_default_context(cafile=str(ca))
    body = json.loads(sys.stdin.buffer.read().decode("utf-8")) if args.stdin else None
    with httpx.Client(
        base_url=f"https://{location}",
        verify=tls,
        trust_env=False,
        timeout=4
    ) as http:
        token = None
        if args.user:
            # getpass читает пароль из консоли без хранения в командной строке.
            login = http.post("/v1/login", json={
                "username": args.user,
                "password": getpass.getpass("Пароль Вашего пользователя: "),
            })
            if login.status_code != 200:
                print("Вход отклонён, HTTP", login.status_code)
                return 1
            token = login.json()["token"]
            http.headers["Authorization"] = "Bearer " + token
        try:
            response = http.request(args.method, args.path, json=body)
            print("HTTP", response.status_code)
            reply = response.json()
            if isinstance(reply, dict) and "token" in reply:
                reply = dict(reply, token="[выдан]")

            print(json.dumps(reply, ensure_ascii=False, indent=2))
            return int(response.status_code != args.expect)
        finally:
            if token:
                http.post("/v1/logout")

if __name__ == "__main__":
    raise SystemExit(main())