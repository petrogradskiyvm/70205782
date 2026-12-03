#!/usr/bin/env bash

# При выполнении скрипта создается:
# - техническй пользователь: uzsv-web;
# - каталог программы: /opt/uzsv-web/;
# - каталог сертификата и ключей: /etc/uzsv-web/;
# - алгоритм ключей: RSA 3072 бит;
# - хэш-алгоритм подписи: SHA256;
# - срок действия сертификатов: 120 дней;
# - тип сертификата: самоподписные;
# - управление службами: systemd;
# - транспортный порт: TCP 443.


set -euo pipefail

install -d -m 755 /opt/uzsv-web
id uzsv-web >/dev/null 2>&1 || useradd -r -U -s /usr/sbin/nologin uzsv-web
install -m 644 "$HOME_MATERIAL/web.py" /opt/uzsv-web/web.py
install -d -o root -g uzsv-web -m 750 /etc/uzsv-web

# Для каждого ресурса готовятся собственный сертификат и служба.
unit() {
    local name=$1 ip=$2 label=$3
    local path=/etc/uzsv-web/$name
    if [[ ! -f $path.key ]]; then
        umask 077
        openssl req -x509 -newkey rsa:3072 -nodes -days 120 -sha256 \
          -subj "/CN=$label" -addext "subjectAltName=IP:$ip" \
          -keyout "$path.key" -out "$path.crt"
    fi
    chgrp uzsv-web "$path.key" "$path.crt"
    chmod 640 "$path.key" "$path.crt"
    install -m 644 "$path.crt" "/var/tmp/$name.crt"
    cat > "/etc/systemd/system/uzsv-web-$name.service" <<EOF
[Unit]
After=network-online.target
Wants=network-online.target

[Service]
User=uzsv-web
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ExecStart=/usr/bin/python3 /opt/uzsv-web/web.py $ip $label $path.crt $path.key
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF

    systemctl daemon-reload
    systemctl enable --now "uzsv-web-$name"
}

# Каждая машина запускает только экземпляры своего сегмента.
case "$1" in
    hq)
        unit hq 10.64.10.10 HQ-SERVICE
        unit teacher 10.64.10.20 TEACHER
        unit control 10.64.11.10 CONTROL
        ;;
    bra)
        unit bra 10.64.20.10 BRA-SERVICE
        ;;
    *) exit 2 ;;
esac