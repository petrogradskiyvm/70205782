# Автоматическое формирование криптографических материалов сотрудника для получения VPN-доступа.

import os

from cryptography import x509
from cryptography.hazmat.primitives import (
    hashes,
    serialization
)
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from uzsv.pki import parse_csr
from uzsv.vpn import password_line

# Проверка парольной фразы нового закрытого ключа.
def validate_new_secret(secret):
    password_line(secret)
    if len(secret) < 12:
        raise ValueError(
            "Пароль нового ключа должен содержать "
            "не менее 12 символов."
        )

# Безопасное создание нового файла без перезаписи ранее сформированных криптографических материалов.
def write_new(path, data):
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(path, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    except OSError:
        # Удаление недописанного файла при ошибке записи.
        path.unlink(missing_ok=True)
        raise

# Создание или повторное использование локального закрытого ключа и запроса на выпуск сертификата.
def prepare_csr(directory, secret):
    # Проверка совместимости парольной фразы с OpenVPN.
    password_line(secret)
    directory.mkdir(
        parents=True,
        exist_ok=True
    )
    key_path = directory / "employee.key"
    csr_path = directory / "employee.req"
    # Запрет использования символических ссылок вместо файлов криптографических материалов.
    if key_path.is_symlink() or csr_path.is_symlink():
        raise ValueError(
            "Недопустимая ссылка на файл ключа или CSR."
        )
    # Повторное использование ранее созданного ключа.
    if key_path.exists():
        if (
            not key_path.is_file()
            or key_path.stat().st_size > 32768
        ):
            raise ValueError(
                "Некорректный файл закрытого ключа."
            )
        try:
            key = serialization.load_pem_private_key(
                key_path.read_bytes(),
                secret.encode("utf-8")
            )
        except (ValueError, TypeError) as exc:
            raise ValueError(
                "Неверный пароль или поврежденный "
                "закрытый ключ."
            ) from exc
    else:
        # Запрет создания нового ключа при наличии CSR от ранее сформированной ключевой пары.
        if csr_path.exists():
            raise ValueError(
                "CSR существует, но закрытый ключ "
                "отсутствует. Обратитесь к администратору."
            )
        validate_new_secret(secret)
        # Генерация новой ключевой пары RSA-3072.
        key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=3072
        )
        # Сохранение закрытого ключа в зашифрованном формате PEM с использованием PKCS#8.
        write_new(
            key_path,
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(
                    secret.encode("utf-8")
                )
            )
        )
    # Проверка характеристик закрытого ключа.
    if (
        not isinstance(key, rsa.RSAPrivateKey)
        or key.key_size < 3072
    ):
        raise ValueError(
            "Требуется RSA-ключ от 3072 бит."
        )
    # Повторное использование ранее созданного CSR.
    if csr_path.exists():
        if (
            not csr_path.is_file()
            or csr_path.stat().st_size > 8192
        ):
            raise ValueError(
                "Некорректный файл CSR."
            )
        pem = csr_path.read_text(
            encoding="ascii"
        )
        csr = parse_csr(pem)
        # Проверка соответствия CSR локальному ключу.
        if (
            csr.public_key().public_numbers()
            != key.public_key().public_numbers()
        ):
            raise ValueError(
                "CSR не соответствует локальному "
                "закрытому ключу."
            )
        return pem
    # Формирование и подписание нового запроса на выпуск сертификата с использованием SHA-256.
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(
            x509.Name([
                x509.NameAttribute(
                    NameOID.COMMON_NAME,
                    "enrollment"
                )
            ])
        )
        .sign(key, hashes.SHA256())
    )
    data = csr.public_bytes(
        serialization.Encoding.PEM
    )
    # Сохранение CSR в каталоге конкретной заявки.
    write_new(csr_path, data)
    return data.decode("ascii")