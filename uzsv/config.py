# Общие адреса учебного API и настройка доверия к открытому сертификату.
# Адрес API и путь к TLS-сертификату задавались в отдельных компонентах приложения.

import os
from pathlib import Path
import ssl

MGMT_URL = "https://10.64.30.10"
ISSUE_URL = "https://10.64.31.2"

def api_trust():
    # Переменная среды позволяет перенести клиент и EXE на другое рабочее место.
    override = os.environ.get("UZSV_API_CA")
    path = (
        Path(override).expanduser()
        if override
        else Path.home() / "Desktop" / "UZSV-LAB" / "api.crt"
    )
    if path.is_file() or override:
        return ssl.create_default_context(cafile=str(path))
    # При отсутствии локального файла сохраняется системная проверка TLS.
    return True