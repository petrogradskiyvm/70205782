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

# Преобразование значений полей реестра.
def display_value(key, item):
    value = item.get(key)
    if key == "gateway" and isinstance(value, str):
        return item.get("gateway_label") or GATEWAYS.get(
            value, value
        )
    if key == "tunnel" and isinstance(value, str):
        return TUNNELS.get(value, value)
    if key in TIME_FIELDS:
        return moscow_time(value)
    return value

# Обозначение часового пояса в заголовках таблиц.
def display_header(key, label):
    if key in TIME_FIELDS:
        return (
            label.replace(" UTC", "").replace("UTC", "Время")
            + " (UTC+3)"
        )
    return label