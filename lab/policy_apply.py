# Исполнительный модуль применения межплощадочной сетевой политики на VPN-шлюзах АС УЗСВ.
# Обеспечивает проверку согласованной версии политики, изменение управляемого набора nftables, сохранение
# состояния и последующее восстановление политики.

import json
from pathlib import Path
import re
from uzsv.rules import BRANCH, checked_rule, digest_policy

# Каталог хранения состояния действующей сетевой политики.
DIRECTORY = Path("/var/lib/uzsv-policy")

# Файл последней успешно примененной версии политики.
STATE = DIRECTORY / "applied.json"

# Абсолютный путь к программе управления nftables.
NFT = "/usr/sbin/nft"

# Формирование транзакции обновления управляемого набора.
# Изменяется только набор s2s_allow.
# Правила персонального VPN-доступа не затрагиваются.
def nft_batch(permitted):
    if type(permitted) is not bool:
        raise ValueError("Некорректное состояние политики")
    lines = [
        "flush set inet uzsv s2s_allow"
    ]
    if permitted:
        lines.append(
            f"add element inet uzsv s2s_allow {{ {BRANCH} }}"
        )
    return "\n".join(lines) + "\n"

# Проверка и применение транзакции nftables.
# Перед изменением проверяется допустимость всего пакета команд, после изменения контролируется состав набора.
def load_rules(run, permitted):
    batch = nft_batch(permitted)
    # Предварительная проверка транзакции без применения.
    run(NFT, "-c", "-f", "-", input=batch)
    # Атомарное обновление управляемого набора.
    run(NFT, "-f", "-", input=batch)
    # Получение фактического состояния набора в формате JSON.
    result = json.loads(
        run(
            NFT, "-j", "list", "set",
            "inet", "uzsv", "s2s_allow"
        )
    )
    sets = [
        item["set"]
        for item in result["nftables"]
        if "set" in item
        and item["set"].get("family") == "inet"
        and item["set"].get("table") == "uzsv"
        and item["set"].get("name") == "s2s_allow"
    ]
    # Отсутствие набора не является подтверждением успешного применения запрещающей политики.
    if len(sets) != 1:
        raise RuntimeError(
            "Управляемый набор nftables не найден"
        )
    expected = [BRANCH] if permitted else []
    # Проверяется точное соответствие фактического содержимого набора утвержденной политике.
    if sets[0].get("elem", []) != expected:
        raise RuntimeError(
            "Фактический состав набора "
            "не соответствует версии"
        )

# Получение последней сохраненной версии сетевой политики.
def applied():
    if not STATE.exists():
        return None

    return json.loads(
        STATE.read_text(encoding="utf-8")
    )

# Проверка и применение согласованной версии политики.
def apply_policy(body, run, atom, expected):
    spec = body["spec"]
    # Проверка допустимости параметров сетевого правила.
    rule = checked_rule(**{
        key: spec[key]
        for key in (
            "source",
            "destination",
            "port",
            "permitted"
        )
    })
    version = body["version"]
    # Проверка состава исполнительных узлов.
    if (
        expected not in {"hq", "bra"}
        or set(spec["bases"]) != {"hq", "bra"}
    ):
        raise ValueError(
            "Некорректный состав исполнительных узлов"
        )
    base = spec["bases"][expected]
    # Проверка адресата задания, номера версии и контрольной суммы сетевой политики.
    if (
        type(version) is not int
        or type(base) is not int
        or base < 0
        or version <= base
        or body["target"] != expected
        or digest_policy(spec) != body["digest"]
        or not re.fullmatch(
            r"[0-9a-f]{64}",
            body["digest"]
        )
    ):
        raise ValueError(
            "Несогласованная версия или шлюз"
        )
    current = applied()
    # Перед первым применением требуется инициализация исходного состояния сетевой политики VPN-шлюза.
    if current is None:
        raise ValueError(
            "Состояние шлюза ещё не инициализировано"
        )
    # Защита от применения версии, сформированной на основании устаревшего состояния шлюза.
    if current["version"] not in (base, version):
        raise ValueError(
            "Расхождение базовой версии"
        )
    # Повторное выполнение того же задания допускается только при совпадении контрольной суммы.
    if (
        current["version"] == version
        and current["digest"] != body["digest"]
    ):
        raise ValueError(
            "Повтор версии с другим хешем"
        )
    # Формирование подтверждения исполнения.
    outcome = {
        "version": version,
        "digest": body["digest"],
        "permitted": rule["permitted"]
    }
    # Применение сетевой политики и проверка результата.
    load_rules(run, rule["permitted"])
    # Атомарное сохранение примененного состояния для восстановления после перезапуска шлюза.
    atom(
        STATE,
        json.dumps(outcome)
    )
    return outcome

# Восстановление последней сохраненной сетевой политики.
# При отсутствии сохраненного состояния управляемый межплощадочный доступ остается закрытым.
def restore_policy(run):
    current = applied()
    permitted = (
        current["permitted"]
        if current is not None
        else False
    )
    load_rules(run, permitted)
    return current or {"permitted": False}