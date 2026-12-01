# !/usr/bin/env bash

# Скрипт установки сетевой конфигурации виртуальных машин.
# Предназначен для сохранения предыдущих сетевых настроек и применения подготовленной конфигурации Netplan
# в соответствии с топологией учебного стенда АС УЗСВ.

set -euo pipefail

# Принимается существующий YAML-файл и сохраняется прежняя конфигурация.
[[ $# == 1 && -f $1 ]] || exit 2
backup=$(mktemp -d /root/uzsv-netplan-before.XXXXXXXX)

if [[ -d /etc/cloud/cloud.cfg.d ]]; then
    printf '%s\n' 'network: {config: disabled}' > /etc/cloud/cloud.cfg.d/99-uzsv-network.cfg
fi

shopt -s nullglob
for file in /etc/netplan/*.yaml; do
    if [[ $file != /etc/netplan/90-uzsv.yaml ]]; then
        mv "$file" "$backup/"
    fi
done

# Новый файл проверяет Netplan перед применением.
install -m 600 "$1" /etc/netplan/90-uzsv.yaml
netplan generate
netplan apply
ip -br address
