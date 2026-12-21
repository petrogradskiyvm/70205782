# Проверка запроса на выпуск сертификата и открытых данных УЦ.
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

# Проверка формата CSR, действительности его подписи, типа открытого ключа и минимально допустимой длины ключа RSA.
def parse_csr(pem):
    csr=x509.load_pem_x509_csr(pem.encode("ascii"))
    key=csr.public_key()

    if not csr.is_signature_valid or not isinstance(key,RSAPublicKey) or key.key_size < 3072:
        raise ValueError("Нужны действующая подпись CSR и RSA от 3072 бит")
    return csr