#!/usr/bin/env bash

# Механизм проверки криптографического доверия перед запуском OpenVPN, а так же проверка во время его работы.
# Если сертификат удалённого шлюза будет отозван, истечёт срок его действия или CRL перестанет быть
# действительным, соответствующая служба OpenVPN должна автоматически остановиться.

set -euo pipefail

# Имя ВМ определяет проверяемый экземпляр OpenVPN.
case "$(hostname -s)" in
    hq-gw) svc=openvpn-server@s2s ;;
    bra-gw) svc=openvpn-client@s2s ;;
    *) exit 2 ;;
esac

# При сбое проверки доверия экземпляр OpenVPN останавливается.
if ! /usr/local/sbin/uzsv-s2s-check; then
    systemctl stop "$svc"
fi