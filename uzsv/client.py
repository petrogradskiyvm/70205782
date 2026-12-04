# Модуль взаимодействия клиентского приложения с серверным API.
# Обеспечивает отправку HTTP-запросов, проверку TLS-сертификата,
# передачу токена пользовательского сеанса и обработку серверных ошибок.

import httpx

class ClientError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status

# Получение ответа, который не соответствует ожидаемому формату.
class InvalidResponse(ClientError):
    pass

# Хранение клиентом настроек доверия и токена активного сеанса.
class HttpClient:
    def __init__(self, url, verify=True):
        self.url = url.rstrip('/')
        self.verify = verify
        self.token = None
    def call(self, method, path, data=None):
        headers = {
            'Authorization': f'Bearer {self.token}'
        } if self.token else {}
        try:
            # Тайм-аут для ограничения ожидания.
            with httpx.Client(
                timeout=3.0,
                verify=self.verify,
                trust_env=False
            ) as session:
                response = session.request(
                    method,
                    self.url + path,
                    json=data,
                    headers=headers
                )
            response.raise_for_status()
            return response.json()
        # Коды API преобразуются в понятные пользователю сообщения.
        except httpx.HTTPStatusError as exc:
            messages = {
                401: 'Проверьте введенные данные и повторите вход.',
                403: 'Для этого действия необходимы другие права.',
                404: 'Запись не найдена.',
                409: 'Запрашиваемое изменение конфликтует с активным состоянием.',
                422: 'Проверьте корректность введенных данных.',
                429: 'Превышен лимит попыток входа в систему.'
            }
            status = exc.response.status_code
            raise ClientError(
                messages.get(status, f'Ошибка API {status}'),
                status
            ) from exc
        except httpx.RequestError as exc:
            raise ClientError(
                'Сервер недоступен или TLS-проверка не пройдена.'
            ) from exc
        except ValueError as exc:
            raise InvalidResponse(
                'Некорректный ответ API.'
            ) from exc