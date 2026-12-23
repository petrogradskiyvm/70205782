#!/usr/bin/env bash

# Завершение работы при возникновении ошибки.
set -euo pipefail

# Получение идентификатора шлюза и каталога с подготовленными исходными файлами.
node=$1
stage=$2

# Создание отдельной системной учетной записи агента, если она отсутствует.
id uzsv-agent >/dev/null 2>&1 || useradd -r -U -s /usr/sbin/nologin uzsv-agent

# Создание защищенного каталога приложения.
install -d -m 755 /opt/uzsv-gw

# Развертывание исходных файлов с правами чтения для системной учетной записи исполнителя.
# Изменять программные компоненты может только root.
rsync -a --chown=root:root --chmod=D755,F644 --exclude='__pycache__/' --exclude='*.pyc' "$stage"/{uzsv,lab} /opt/uzsv-gw/

# Создание виртуального окружения Python при его отсутствии.
[[ -x /opt/uzsv-gw/.venv/bin/python ]] || python3 -m venv /opt/uzsv-gw/.venv

# Предоставление агенту доступа к машинному ключу посредством отдельной служебной группы.
chgrp uzsv-agent /etc/uzsv-machine /etc/uzsv-machine/node.key
chmod 640 /etc/uzsv-machine/node.key

# Установка шаблонов службы и таймера systemd.
install -m 644 "$stage"/lab/uzsv-gateway@.{service,timer} /etc/systemd/system/

# Обновление конфигурации systemd.
systemctl daemon-reload

# Активация экземпляра таймера конкретного шлюза.
systemctl enable --now "uzsv-gateway@$node.timer"