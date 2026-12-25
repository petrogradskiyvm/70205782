# Модуль проверки и нормализации параметров межплощадочной сетевой политики АС УЗСВ.
# Обеспечивает проверку допустимости сетевых правил и формирование контрольной суммы версии политики.

import hashlib
import json
from ipaddress import IPv4Address

# IP-адреса информационных ресурсов головной площадки и филиала.
CENTRAL = "10.64.10.10"
BRANCH = "10.64.20.10"

# Формирование контрольной суммы сетевой политики.
# Каноническое представление JSON обеспечивает получение одинакового хэша на сервере приложений и VPN-шлюзах.
def digest_policy(spec):
    canonical = json.dumps(
        spec,
        sort_keys=True,
        ensure_ascii=True,
        separators=(",", ":")
    )
    return hashlib.sha256(
        canonical.encode("ascii")
    ).hexdigest()

# Проверка допустимости параметров сетевого правила.
# Управление ограничено HTTPS-взаимодействием между информационными ресурсами головной площадки и филиала.
def checked_rule(source, destination, port, permitted):
    if (
        str(IPv4Address(source)) != CENTRAL
        or str(IPv4Address(destination)) != BRANCH
    ):
        raise ValueError(
            "Доступна только пара сервисов HQ и BRA"
        )
    if (
        type(port) is not int
        or port != 443
        or type(permitted) is not bool
    ):
        raise ValueError(
            "Допустимый сервис — TCP 443"
        )
    return {
        "source": CENTRAL,
        "destination": BRANCH,
        "port": 443,
        "permitted": permitted
    }