# Проверка криптографических материалов сотрудника и безопасное сохранение открытых файлов VPN-профиля.

from datetime import datetime, timezone
from pathlib import Path
from tempfile import NamedTemporaryFile
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

# Разрешенные файлы и соответствующие поля ответа API.
FILES = {
    "employee.crt": "cert",
    "c2s-ca.crt": "ca",
    "c2s-crl.pem": "crl",
    "as-uzsv.ovpn": "ovpn"
}

# Ограничение максимального размера поля ответа API.
MAX_BUNDLE_FIELD = 262144

# Определение локального каталога конкретной заявки.
def profile_directory(rid):
    if type(rid) is not int or rid <= 0:
        raise ValueError(
            "Выберите заявку сотрудника."
        )
    return (
        Path.home()
        / "OpenVPN"
        / "config"
        / f"as-uzsv-{rid}"
    )

# Проверка полученного комплекта VPN-профиля.
def bundle_certificate(bundle, rid, user_id):
    # Проверка принадлежности профиля выбранной заявке и авторизованному сотруднику.
    if (
        not isinstance(bundle, dict)
        or bundle.get("request_id") != rid
        or bundle.get("owner_id") != user_id
    ):
        raise ValueError(
            "Полученный профиль не соответствует "
            "выбранной заявке."
        )
    # Проверка наличия и допустимого размера всех обязательных материалов.
    if any(
        not isinstance(bundle.get(field), str)
        or not 0 < len(bundle[field]) <= MAX_BUNDLE_FIELD
        for field in FILES.values()
    ):
        raise ValueError(
            "Неполный комплект VPN-профиля."
        )
    try:
        # Загрузка сертификата сотрудника.
        cert = x509.load_pem_x509_certificate(
            bundle["cert"].encode("ascii")
        )
        # Загрузка сертификата удостоверяющего центра.
        ca = x509.load_pem_x509_certificate(
            bundle["ca"].encode("ascii")
        )
        # Загрузка списка отозванных сертификатов.
        crl = x509.load_pem_x509_crl(
            bundle["crl"].encode("ascii")
        )
        # Проверка издателя и подписи сертификата.
        cert.verify_directly_issued_by(ca)
        # Проверка подписи и принадлежности списка отзыва.
        if (
            not crl.is_signature_valid(ca.public_key())
            or crl.issuer != ca.subject
        ):
            raise ValueError(
                "Неверная подпись списка отзыва."
            )
    except (
        ValueError,
        TypeError,
        UnicodeError,
        InvalidSignature
    ) as exc:
        raise ValueError(
            "Не удалось проверить сертификат и CRL профиля."
        ) from exc
    now = datetime.now(timezone.utc)
    # Проверка серийного номера сертификата.
    if str(cert.serial_number) != bundle.get("serial"):
        raise ValueError(
            "Серийный номер сертификата "
            "не соответствует профилю."
        )
    # Проверка периода действия сертификата.
    if not cert.not_valid_before_utc <= now < cert.not_valid_after_utc:
        raise ValueError(
            "Сертификат действует в другое время."
        )
    # Проверка актуальности списка отзыва.
    if (
        not crl.next_update_utc
        or not crl.last_update_utc <= now < crl.next_update_utc
    ):
        raise ValueError(
            "Список отзыва устарел или имеет неверную дату."
        )
    # Проверка наличия сертификата в списке отзыва.
    if crl.get_revoked_certificate_by_serial_number(
        cert.serial_number
    ) is not None:
        raise ValueError(
            "Сертификат отозван."
        )
    return cert

# Проверка соответствия локального закрытого ключа полученному сертификату сотрудника.
def check_key(directory, secret, cert):
    path = directory / "employee.key"
    # Проверка наличия и допустимого размера файла.
    if not path.is_file() or path.stat().st_size > 32768:
        raise ValueError(
            "Локальный employee.key отсутствует либо поврежден."
        )
    try:
        # Загрузка зашифрованного закрытого ключа с использованием введенной парольной фразы.
        key = serialization.load_pem_private_key(
            path.read_bytes(),
            secret.encode("utf-8")
        )
    except (ValueError, TypeError) as exc:
        raise ValueError(
            "Пароль закрытого ключа неверен "
            "либо файл ключа поврежден."
        ) from exc
    # Проверка типа и минимального размера RSA-ключа.
    if (
        not isinstance(key, rsa.RSAPrivateKey)
        or key.key_size < 3072
    ):
        raise ValueError(
            "Для профиля требуется RSA-ключ от 3072 бит."
        )
    # Проверка соответствия открытого ключа сертификата открытой части локального закрытого ключа.
    if (
        not isinstance(cert.public_key(), rsa.RSAPublicKey)
        or key.public_key().public_numbers()
        != cert.public_key().public_numbers()
    ):
        raise ValueError(
            "Локальный ключ принадлежит другому сертификату."
        )

# Сохранение полученного комплекта открытых материалов.
def store_bundle(directory, bundle):
    # Каждый файл сначала полностью записывается во временный файл, а затем заменяет прежнюю версию.
    for name, field in FILES.items():
        temporary = None
        try:
            with NamedTemporaryFile(
                "w",
                dir=directory,
                suffix=".new",
                delete=False,
                encoding="ascii",
                newline="\n"
            ) as out:
                temporary = Path(out.name)
                out.write(bundle[field])
            # Замена ранее сохраненного файла.
            temporary.replace(directory / name)
        finally:
            # Удаление временного файла при ошибке.
            if temporary is not None:
                temporary.unlink(missing_ok=True)