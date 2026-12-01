# !/usr/bin/env bash

# Скрипт первоначальной подготовки серверной среды АС УЗСВ.
# Обеспечивает создание необходимых каталогов, TLS-сертификата, закрытого ключа и технической учетной записи,
# используемой для запуска серверного приложения.

set -euo pipefail

# Сертификат содержит оба адреса APP, которые использует настольный клиент.
install -d -m 750 -o root -g www-data /etc/uzsv

if [[ ! -f /etc/uzsv/api.key ]]; then
    umask 077
    openssl req -x509 -newkey rsa:3072 -nodes -days 120 -sha256 \
      -subj /CN=uzsv-app -addext "subjectAltName=IP:10.64.30.10,IP:10.64.31.2" \
      -addext "extendedKeyUsage=serverAuth" \
      -keyout /etc/uzsv/api.key -out /etc/uzsv/api.crt
fi

# Для переноса выгружается только открытый сертификат.
install -m 644 /etc/uzsv/api.crt /var/tmp/uzsv-api.crt
install -d -m 755 /opt/uzsv

if ! id uzsv-api >/dev/null 2>&1; then
    useradd --system --gid www-data --no-create-home --shell /usr/sbin/nologin uzsv-api
fi
