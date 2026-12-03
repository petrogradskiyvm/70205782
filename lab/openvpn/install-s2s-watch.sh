#!/usr/bin/env bash

# Создание скрипта установки механизма контроля.

set -euo pipefail
p=$1

# Переопределение службы подбирается по роли шлюза.
case "$(hostname -s)" in
    hq-gw) svc=openvpn-server@s2s ;;
    bra-gw) svc=openvpn-client@s2s ;;
    *) exit 2 ;;
esac

# Проверки привязываются и к старту службы и к отдельному таймеру.
install -d "/etc/systemd/system/$svc.service.d"
install -m 644 "$p/check-before-start.conf" "/etc/systemd/system/$svc.service.d/10-trust.conf"
install -m 755 "$p/s2s-watch.sh" /usr/local/sbin/uzsv-s2s-watch
install -m 644 "$p"/uzsv-s2s-watch.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now uzsv-s2s-watch.timer
systemctl restart "$svc"