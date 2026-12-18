"""Shared wire formats. Binary fields are Base64 strings."""
import base64
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, serialization as ser
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encode(data: bytes) -> str:
    return base64.b64encode(data).decode('ascii')


def decode(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


@dataclass(frozen=True)
class RsaKeys:
    public: str
    private: str


class RsaService:
    scheme = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                          algorithm=hashes.SHA256(), label=None)

    @staticmethod
    def generate() -> RsaKeys:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub = key.public_key().public_bytes(ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo)
        priv = key.private_bytes(ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption())
        return RsaKeys(encode(pub), encode(priv))

    @staticmethod
    def encrypt(public: str, text: str) -> str:
        key = ser.load_der_public_key(decode(public))
        return encode(key.encrypt(text.encode(), RsaService.scheme))

    @staticmethod
    def decrypt(private: str, data: str) -> str:
        key = ser.load_der_private_key(decode(private), None)
        return key.decrypt(decode(data), RsaService.scheme).decode()


@dataclass(frozen=True)
class AesKey:
    key: str
    iv: str

    def __post_init__(self):
        if len(decode(self.key)) != 32 or len(decode(self.iv)) != 12:
            raise ValueError('Invalid AES parameters')


class AesService:
    @staticmethod
    def generate() -> AesKey:
        return AesKey(encode(AESGCM.generate_key(bit_length=256)), encode(os.urandom(12)))

    @staticmethod
    def encrypt(secret: AesKey, text: str, context: str = '') -> str:
        # Mask the session IV with fresh random bytes for every direction/message.
        mask = os.urandom(12)
        nonce = bytes(a ^ b for a, b in zip(mask, decode(secret.iv)))
        encrypted = AESGCM(decode(secret.key)).encrypt(nonce, text.encode(), context.encode())
        return encode(mask + encrypted)

    @staticmethod
    def decrypt(secret: AesKey, data: str, context: str = '') -> str:
        raw = decode(data)
        if len(raw) < 28:
            raise ValueError('Incomplete message')
        nonce = bytes(a ^ b for a, b in zip(raw[:12], decode(secret.iv)))
        return AESGCM(decode(secret.key)).decrypt(nonce, raw[12:], context.encode()).decode()
