# Моудль позволяет проверить, что завершение пользовательского сеанса приводит к отзыву токена
# на сервере, а не только к закрытию графического окна.
# Пароль и токен хранятся только в памяти процесса.

import getpass
import httpx

from uzsv.config import MGMT_URL, api_trust

def main():
    username = input("Логин: ").strip()
    password = getpass.getpass("Пароль: ")
    with httpx.Client(
        base_url=MGMT_URL,
        verify=api_trust(),
        timeout=4,
        trust_env=False
    ) as http:
        login = http.post(
            "/v1/login",
            json={
                "username": username,
                "password": password
            }
        )
        del password
        login.raise_for_status()
        http.headers["Authorization"] = (
            "Bearer " + login.json()["token"]
        )
        try:
            assert http.get("/v1/me").status_code == 200
        finally:
            logout = http.post("/v1/logout")
        assert logout.status_code == 200
        assert http.get("/v1/me").status_code == 401
    print("Профиль 200, завершение 200, старый сеанс 401")

if __name__ == "__main__":
    main()