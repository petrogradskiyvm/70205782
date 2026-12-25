#!/usr/bin/env bash

# Установочный скрипт компонентов управления межплощадочной сетевой политикой АС УЗСВ.

set -euo pipefail

# Проверка наличия необходимых аргументов.
if [[ $# -ne 2 ]]; then
    echo "Использование: install-policy.sh <hq|bra> <stage>" >&2
    exit 2
fi

# Проверка административных полномочий.
if [[ $EUID -ne 0 ]]; then
    echo "Скрипт должен выполняться от имени root" >&2
    exit 1
fi

# Получение идентификатора шлюза и каталога передачи.
node=$1
stage=$2

# Проверка допустимого идентификатора исполнительного узла.
if [[ "$node" != "hq" && "$node" != "bra" ]]; then
    echo "Неизвестный идентификатор VPN-шлюза" >&2
    exit 2
fi

# Проверка соответствия идентификатора фактическому шлюзу.
actual=$(hostname -s)

if [[ "${actual,,}" != "$node-gw" ]]; then
    echo "Идентификатор не соответствует VPN-шлюзу" >&2
    exit 1
fi

# Определение файла конфигурации межсетевого экрана.
rules="$stage/lab/nft/$node-gw.nft"

# Каталог и файл сохраняемого состояния политики.
state_dir="/var/lib/uzsv-policy"
state_file="$state_dir/applied.json"

# Перед обновлением исполнительный агент должен быть остановлен для исключения выполнения заданий во время установки
# программных компонентов.
if systemctl is-active --quiet "uzsv-gateway@$node.timer" ||
   systemctl is-active --quiet "uzsv-gateway@$node.service"; then
    echo "Сначала остановите исполнительный агент" >&2
    exit 1
fi

# Перед загрузкой полной конфигурации HQ-GW необходимо убедиться в отсутствии действующего персонального допуска.
if [[ "$node" == "hq" ]]; then

    if [[ -e /etc/openvpn/uzsv-c2s/binding.json ]]; then
        echo "Обнаружен действующий локальный VPN-допуск" >&2
        echo "Сначала штатно завершите и отзовите допуск" >&2
        exit 1
    fi

    # Проверка отсутствия разрешенных адресов сотрудников. При наличии элементов полная загрузка правил запрещена.
    if ! nft -j list set inet uzsv staff_allow | python3 -c '
import json
import sys

data = json.load(sys.stdin)

sets = [
    item["set"]
    for item in data["nftables"]
    if "set" in item
    and item["set"].get("name") == "staff_allow"
    and item["set"].get("table") == "uzsv"
    and item["set"].get("family") == "inet"
]

sys.exit(
    0 if len(sets) == 1
    and not sets[0].get("elem", [])
    else 1
)
'; then
        echo "Набор staff_allow не пуст или не подтвержден" >&2
        exit 1
    fi
fi

# Предварительная проверка конфигурации nftables.
# Правила на данном шаге не изменяются.
nft -c -f "$rules"

# Проверка корректности конфигурации sudoers.
visudo -c -f "$stage/lab/uzsv-agent.sudoers"

# Создание защищенного каталога хранения действующей сетевой политики.
install -d -o root -g root -m 700 "$state_dir"

# Однократная инициализация исходной версии политики.
# При повторной установке ранее сохраненное состояние не перезаписывается.
if [[ ! -f "$state_file" ]]; then
    umask 077

    temporary=$(mktemp "$state_dir/.initial-XXXXXX")

    printf '%s\n' \
        '{"version":0,"digest":"initial","permitted":true}' \
        > "$temporary"

    mv "$temporary" "$state_file"
fi

# Сохранение резервной копии исходной конфигурации межсетевого экрана перед первым переходом на C42.
if [[ -f /etc/nftables.conf ]] &&
   [[ ! -e /etc/nftables.conf.c41-before ]]; then
    cp -a /etc/nftables.conf \
        /etc/nftables.conf.c41-before
fi

# Установка существующей обертки привилегированного исполнителя и нового скрипта восстановления политики.
install -o root -g root -m 755 \
    "$stage/lab/openvpn/uzsv-act" \
    /usr/local/sbin/uzsv-act

install -o root -g root -m 755 \
    "$stage/lab/uzsv-restore-policy" \
    /usr/local/sbin/uzsv-restore-policy

# Установка ограниченных полномочий исполнителя.
install -o root -g root -m 440 \
    "$stage/lab/uzsv-agent.sudoers" \
    /etc/sudoers.d/uzsv-agent

# Установка службы восстановления сетевой политики.
install -o root -g root -m 644 \
    "$stage/lab/uzsv-restore-policy.service" \
    /etc/systemd/system/uzsv-restore-policy.service

# Установка новой конфигурации межсетевого экрана.
install -o root -g root -m 644 \
    "$rules" \
    /etc/nftables.conf

# Обновление конфигурации systemd.
systemctl daemon-reload

# Загрузка новой конфигурации межсетевого экрана.
systemctl reload nftables

# Включение автоматического восстановления сохраненного состояния при загрузке системы.
systemctl enable uzsv-restore-policy.service

# Немедленное восстановление сохраненной версии.
systemctl restart uzsv-restore-policy.service

# Отображение фактического состояния управляемого набора.
nft list set inet uzsv s2s_allow

echo "Установка сетевой политики завершена: $node"