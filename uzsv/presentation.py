# Преобразование технических значений для отображения в графическом интерфейсе приложения.

from datetime import datetime, timedelta, timezone
MSK = timezone(timedelta(hours=3))

TIME_FIELDS = {
    "at", "not_after", "revoked_at", "expires_at",
    "created_at", "completed_at", "received_at",
    "crl_next", "first_seen", "last_seen",
    "lease_until", "exported_at",
}
GATEWAYS = {
    "hq": "Головная площадка (HQ-GW)",
    "bra": "Филиал А (BRA-GW)",
}
TUNNELS = {
    "s2s": "Межплощадочный (Site-to-Site)",
    "c2s": "Удаленный доступ (Client-to-Site)",
}

# Наименования состояний заявок на VPN-доступ.
REQUEST_STATES = {
    "draft": "Черновик",
    "approved": "Согласована",
    "issuing": "Передана на выпуск",
    "issued": "Сертификат выпущен",
    "applying": "Настраивается доступ",
    "active": "Доступ активен",
    "revoking": "Отзывается",
    "revoked": "Отозвана",
    "failed": "Ошибка обработки",
}

# Преобразование времени в московский часовой пояс.
def moscow_time(value):
    if not isinstance(value, str):
        return value
    try:
        timestamp = datetime.fromisoformat(value)
    except ValueError:
        return value
    if timestamp.tzinfo is None:
        return value
    return timestamp.astimezone(MSK).strftime(
        "%d-%m-%Y %H:%M:%S"
    )

# Преобразование технических значений API в читаемые значения графического интерфейса.
def display_value(key, item):
    value = item.get(key)
    # Отображение наименований сетевых шлюзов.
    if key == "gateway" and isinstance(value, str):
        return item.get("gateway_label") or GATEWAYS.get(value, value)
    # Отображение наименований типов VPN-туннелей.
    if key == "tunnel" and isinstance(value, str):
        return TUNNELS.get(value, value)
    # Преобразование дат в московское время.
    if key in TIME_FIELDS:
        return moscow_time(value)
    # Отображение состояния учётной записи.
    if key == "active" and isinstance(value, bool):
        return "Активна" if value else "Заблокирована"
    # Отображение результата загрузки CSR.
    if key == "has_csr" and isinstance(value, bool):
        return "Принят" if value else "Не принят"
    # Отображение признака управляемого устройства.
    if key == "managed" and isinstance(value, bool):
        return "Да" if value else "Нет"
    # Преобразование состояний заявок без изменения
    # технических значений, используемых сервером.
    if key == "status" and "device_id" in item:
        return REQUEST_STATES.get(value, "Неизвестное состояние")
    return value

# Формирование заголовков столбцов пользовательских таблиц.
def display_header(key, label):
    # Для срока действия заявки используется сокращённый заголовок.
    if key == "expires_at" and label == "Сроком до":
        return label
    # Для остальных временных полей сохраняется обозначение часового пояса.
    if key in TIME_FIELDS:
        return (label.replace(" UTC", "").replace("UTC", "Время") + " (UTC+3)")
    return label