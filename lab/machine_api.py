# Клиент защищенного машинного API АС УЗСВ.
import json
from pathlib import Path
import ssl

from urllib.request import (
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener
)

# Компонент взаимодействия исполнительных узлов с сервером приложений посредством mTLS.
class MachineAPI:
    def __init__(self, directory="/etc/uzsv-machine"):
        # Каталог хранения машинных сертификатов и закрытого ключа исполнительного узла.
        paths = Path(directory)
        # Создание TLS-контекста с использованием доверенного сертификата сервера API.
        self.tls = ssl.create_default_context(
            cafile=str(paths / "api.crt")
        )
        # Загрузка собственного машинного сертификата и закрытого ключа для взаимной аутентификации.
        self.tls.load_cert_chain(
            paths / "node.crt",
            paths / "node.key"
        )
        # Создание HTTPS-клиента без использования системных прокси-серверов.
        self.http = build_opener(
            ProxyHandler({}),
            HTTPSHandler(context=self.tls)
        )

    # Универсальный метод обращения к машинному API.
    def call(self, path, body=None):
        # Преобразование передаваемых данных в формат JSON с кодировкой UTF-8.
        data = (
            None if body is None
            else json.dumps(body).encode("utf-8")
        )
        # Формирование запроса к серверу приложений.
        request = Request(
            "https://10.64.30.10/machine" + path,
            data=data,
            headers={
                "Content-Type": "application/json"
            }
        )
        # Выполнение HTTPS-запроса с ограничением времени ожидания ответа.
        with self.http.open(request, timeout=4) as response:
            return json.load(response)

    # Получение следующего доступного задания.
    def next(self):
        return self.call(
            "/jobs/next",
            {}
        )["job"]
    # Передача результата выполнения задания с идентификатором и номером попытки.
    def complete(self, job, ok, data):
        return self.call(
            f'/jobs/{job["id"]}/result',
            {
                "attempt": job["attempt"],
                "ok": ok,
                "result": data
            }
        )