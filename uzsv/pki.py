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

# Формирование подписанного списка отозванных сертификатов Client-to-Site.
def make_crl(directory, revoked, number):
    # Загрузка сертификата и закрытого ключа УЦ.
    ca, key = load_trust(directory)
    # Определение текущего времени в UTC.
    now = datetime.now(UTC)
    # Формирование списка отзыва с установленным сроком действия и порядковым номером.
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca.subject)
        .last_update(now)
        .next_update(now + timedelta(hours=24))
        .add_extension(
            x509.CRLNumber(number),
            critical=False
        )
    )

    # Включение сведений об отозванных сертификатах: серийного номера и времени отзыва.
    for serial, when in revoked:
        item = (
            x509.RevokedCertificateBuilder()
            .serial_number(int(serial))
            .revocation_date(when)
            .build()
        )
        builder = builder.add_revoked_certificate(item)

    # Подписание списка закрытым ключом УЦ и преобразование результата в формат PEM.
    return builder.sign(
        key,
        hashes.SHA256()
    ).public_bytes(
        serialization.Encoding.PEM
    ).decode("ascii")

# Проверка списка отзыва сертификатов по содержимому PEM.
# Проверяются издатель, цифровая подпись, срок действия и допустимый минимальный номер версии CRL.
def verify_crl(pem, ca_path, minimum=0):
    ca = x509.load_pem_x509_certificate(
        Path(ca_path).read_bytes()
    )
    crl = x509.load_pem_x509_crl(
        pem.encode("ascii")
    )
    # Проверка принадлежности списка отзыва соответствующему удостоверяющему центру.
    if crl.issuer != ca.subject or not crl.is_signature_valid(ca.public_key()):
        raise ValueError(
            "Список отзыва выпущен другим УЦ или повреждён"
        )
    # Проверка периода действия списка отзыва.
    now = datetime.now(UTC)
    if not crl.last_update_utc <= now < crl.next_update_utc:
        raise ValueError(
            "Список отзыва недействителен по времени"
        )
    # Получение и проверка номера версии CRL.
    number = crl.extensions.get_extension_for_class(
        x509.CRLNumber
    ).value.crl_number
    if number < minimum:
        raise ValueError(
            "Версия CRL ниже установленной"
        )
    return crl, number

# Проверка списка отзыва, хранящегося в локальном файле.
# Использует общую функцию проверки содержимого CRL.
def checked_crl(path, ca_path, minimum=0):
    return verify_crl(
        Path(path).read_text(encoding="ascii"),
        ca_path,
        minimum
    )