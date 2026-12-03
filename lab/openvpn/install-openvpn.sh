#!/usr/bin/env bash

# Скрипт автоматизирует установку OpenVPN и проверяет соответствие установленной версии.

set -euo pipefail

# Шлюзам нужен OpenVPN Community и средства проверки сертификатов.
apt-get update
apt-get install --yes openvpn openssl easy-rsa

version=$(dpkg-query -W -f='${Version}' openvpn)

case "${version#*:}" in
    2.6.*|2.7.*) printf 'OpenVPN %s\n' "$version" ;;
    *) echo "Сверьте профиль с руководством установленной версии" >&2; exit 2 ;;
esac

openvpn --version | sed -n '1p'