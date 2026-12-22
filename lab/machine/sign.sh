#!/usr/bin/env bash

# Завершение выполнения скрипта при возникновении ошибки.
set -euo pipefail

# Проверка допустимого идентификатора машинного узла.
case "$1" in
    hq|bra|ca|app|audit) ;;
    *) exit 2 ;;
esac

# Переход в каталог отдельного удостоверяющего центра предназначенного для выпуска машинных сертификатов.
cd "$HOME/uzsv-machine-pki"

# Определение пути к полученному запросу на выпуск машинного сертификата.
request="$HOME/material/$1.req"

# Проверка криптографической подписи CSR.
openssl req -in "$request" -verify -noout

# Проверка соответствия имени в CSR ожидаемому идентификатору виртуальной машины.
[[ $(openssl req -in "$request" -noout -subject -nameopt RFC2253) == "subject=CN=$1" ]]

# Выпуск машинного сертификата сроком на 100 дней.
# Сертификат подписывается выделенным машинным УЦ.
# Расширения ограничивают назначение сертификата аутентификацией клиента и запрещают использование сертификата
# в качестве удостоверяющего центра.
openssl x509 -req -days 100 -sha256 -in "$request" \
  -CA machine-ca.crt -CAkey machine-ca.key -CAcreateserial \
  -extfile <(printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n') \
  -out "$HOME/material/$1-node.crt"