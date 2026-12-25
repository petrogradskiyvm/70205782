# Исполнительный агент VPN-шлюза АС УЗСВ.
import json
from pathlib import Path
import subprocess
import sys

from lab.machine_api import MachineAPI
from lab.observe import sample

# Передача задания ограниченному привилегированному исполнителю на локальном VPN-шлюзе.
def root_job(job):
    # Запуск разрешенной обертки через sudo без интерактивного запроса пароля.
    result = subprocess.run(
        [
            "/usr/bin/sudo",
            "-n",
            "/usr/local/sbin/uzsv-act"
        ],
        # Задание передается в формате JSON через стандартный поток ввода.
        input=json.dumps(job),
        text=True,
        capture_output=True,
        check=False,
        timeout=12
    )
    # Проверка результата привилегированной операции.
    if result.returncode:
        raise RuntimeError(
            "Исполнитель отклонил операцию"
        )
    # Возврат подтвержденного результата задания.
    return json.loads(result.stdout)

# Сбор и передача телеметрии VPN-подключений.
def send_observations(api, node):
    # Главный шлюз обслуживает два контура VPN: Site-to-Site и Client-to-Site.
    if node == "hq":
        probes = (
            (
                "s2s",
                "openvpn-server@s2s",
                "s2s.tsv"
            ),
            (
                "c2s",
                "openvpn-server@c2s",
                "c2s.tsv"
            )
        )
    # Шлюз филиала обслуживает контур Site-to-Site.
    else:
        probes = (
            (
                "s2s",
                "openvpn-client@s2s",
                "s2s.tsv"
            ),
        )
    # Последовательный сбор наблюдений для каждого VPN-контура.
    for tunnel, unit, name in probes:
        # Получение состояния службы OpenVPN и сведений о текущих подключениях.
        observation = sample(
            unit,
            Path("/var/lib/uzsv-vpn") / name
        )
        # Передача телеметрии через машинный API.
        api.call(
            "/observe/" + tunnel,
            observation
        )

# Основной цикл работы агента VPN-шлюза.
def run(node):
    # Создание клиента API с взаимной TLS-аутентификацией.
    api = MachineAPI()
    # Получение очередного задания от серверной части.
    job = api.next()
    # Выполнение заданий, предназначенных текущему VPN-шлюзу.
    # Допустимость конкретной операции проверяется привилегированным исполнительным модулем.
    if job:
        try:
            # Выполнение задания привилегированным исполнительным модулем VPN-шлюза.
            result = root_job(job)

        except subprocess.TimeoutExpired:
            # При превышении времени выполнения результат операции неизвестен.
            # Задание будет повторно выдано после истечения срока аренды.
            raise
        except (RuntimeError, ValueError, OSError):
            # Подтвержденные локальные ошибки применения политики и сверки допуска регистрируются для последующего
            # контролируемого повтора.
            if job["kind"] in ("policy", "rebind"):
                api.complete(
                    job,
                    False,
                    {
                        "code": "local-verification-failed"
                    }
                )
            else:
                # Для ранее реализованных операций сохраняется существующий механизм повторной выдачи после
                # истечения аренды.
                raise

        else:
            # Передача подтвержденного успешного результата.
            api.complete(
                job,
                True,
                result
            )
    # Передача наблюдений о состоянии VPN.
    send_observations(api, node)

# Запуск агента с указанием идентификатора шлюза: hq — головная площадка, bra — филиал.
if __name__ == "__main__":
    run(sys.argv[1])