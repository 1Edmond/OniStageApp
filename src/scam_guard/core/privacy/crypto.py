import base64
import hashlib
import hmac

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from scam_guard.core.schemas import Platform

_HKDF_SALT = b"scam-guard-152fz-hkdf-salt"
_HKDF_INFO = b"scam-guard-chat-id-fernet-v1"


class PrivacyCrypto:
    """152-FZ pseudonymization (HMAC-SHA256) and opt-in chat_id encryption (HKDF + Fernet)."""

    def __init__(self, secret_salt: str, encryption_key: str | None = None) -> None:
        if not secret_salt or not secret_salt.strip():
            raise ValueError("secret_salt must be a non-empty string.")
        self._salt_bytes = secret_salt.encode("utf-8")

        key_source = (
            encryption_key
            if encryption_key is not None and encryption_key.strip()
            else secret_salt
        )
        derived = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=_HKDF_SALT,
            info=_HKDF_INFO,
        ).derive(key_source.encode("utf-8"))
        self._fernet = Fernet(base64.urlsafe_b64encode(derived))

    def hash_user_id(self, platform: Platform, raw_user_id: str) -> str:
        """Return deterministic HMAC-SHA256 hex digest scoped by platform."""
        payload = f"{platform}:{raw_user_id}".encode()
        return hmac.new(self._salt_bytes, payload, hashlib.sha256).hexdigest()

    def encrypt_chat_id(self, raw_chat_id: str) -> str:
        """Encrypt a raw chat_id for opt-in reminder delivery."""
        return self._fernet.encrypt(raw_chat_id.encode("utf-8")).decode("ascii")

    def decrypt_chat_id(self, token: str) -> str:
        """Decrypt a stored Fernet chat_id token."""
        return self._fernet.decrypt(token.encode("ascii")).decode("utf-8")
