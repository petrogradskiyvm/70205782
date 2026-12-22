# Проверка запроса на выпуск сертификата и открытых данных УЦ.
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from datetime import datetime, timedelta, timezone
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

# Проверка формата CSR, действительности его подписи, типа открытого ключа и минимально допустимой длины ключа RSA.
def parse_csr(pem):
    csr=x509.load_pem_x509_csr(pem.encode("ascii"))
    key=csr.public_key()

    if not csr.is_signature_valid or not isinstance(key,RSAPublicKey) or key.key_size < 3072:
        raise ValueError("Нужны действующая подпись CSR и RSA от 3072 бит")
    return csr

# Использование единой временной зоны UTC при вычислении сроков действия сертификатов.
UTC = timezone.utc

# Преобразование сертификата X.509 в текстовый формат PEM для последующей передачи и хранения.
def pem_cert(cert):
    return cert.public_bytes(
        serialization.Encoding.PEM
    ).decode("ascii")

# Загрузка закрытого ключа и сертификата удостоверяющего центра.
def load_trust(directory):
    directory = Path(directory)
    # Чтение зашифрованного закрытого ключа УЦ.
    encoded = (directory / "ca.key").read_bytes()
    # Чтение парольной фразы закрытого ключа.
    password = (directory / "passphrase").read_bytes().strip()
    # Расшифрование закрытого ключа для выполнения
    # криптографической операции подписания.
    key = serialization.load_pem_private_key(
        encoded,
        password=password
    )
    # Загрузка открытого сертификата издателя.
    cert = x509.load_pem_x509_certificate(
        (directory / "ca.crt").read_bytes()
    )
    return cert, key

# Выпуск сертификата на основании предварительно проверенного запроса CSR.
def sign_csr(directory, pem, cn, kind, expires_at):
    # Проверка подписи CSR и характеристик открытого ключа.
    csr = parse_csr(pem)
    # Загрузка ключевых материалов удостоверяющего центра.
    ca, key = load_trust(directory)
    # Определение текущего времени.
    now = datetime.now(UTC)
    # Максимальный срок действия зависит от назначения: 90 дней для клиента, 180 дней для VPN-сервера.
    limit = 90 if kind == "client" else 180
    # Срок сертификата не должен превышать срок заявки, установленный предел и срок действия самого УЦ.
    end = min(
        expires_at,
        now + timedelta(days=limit),
        ca.not_valid_after_utc
    )
    # Запрет выпуска сертификата с истекшим сроком действия.
    if end <= now:
        raise ValueError("Срок действия уже истек")
    # Разграничение назначения клиентских и серверных сертификатов.
    eku = {
        "client": ExtendedKeyUsageOID.CLIENT_AUTH,
        "server": ExtendedKeyUsageOID.SERVER_AUTH
    }
    # Формирование имени субъекта сертификата.
    name = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, cn)
    ])
    # Формирование полей и расширений сертификата X.509.
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(ca.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(end)
        # Сертификат конечного субъекта не может использоваться как сертификат УЦ.
        .add_extension(
            x509.BasicConstraints(
                ca=False,
                path_length=None
            ),
            critical=True
        )
        # Определение допустимых операций с открытым ключом сертификата.
        .add_extension(
            x509.KeyUsage(
                True,
                False,
                kind == "server",
                False,
                False,
                False,
                False,
                False,
                False
            ),
            critical=True
        )
        # Ограничение расширенного назначения сертификата.
        .add_extension(
            x509.ExtendedKeyUsage([eku[kind]]),
            critical=False
        )
        # Привязка сертификата к открытому ключу издателя.
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(
                ca.public_key()
            ),
            critical=False
        )
    )
    # Подписание сертификата закрытым ключом УЦ с использованием хеш-функции SHA-256.
    return builder.sign(key, hashes.SHA256())

# Формирование результата выпуска для передачи серверной части АС УЗСВ.
def certificate_result(cert):
    return {
        "pem": pem_cert(cert),
        "serial": str(cert.serial_number),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "cn": cert.subject.get_attributes_for_oid(
            NameOID.COMMON_NAME
        )[0].value
    }