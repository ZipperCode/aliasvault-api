import base64
import json
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from vault_cli.auth import AliasVaultAuth, AuthError
from vault_cli.client import ApiClient
from vault_cli.vault_ops import VaultOperations


class EmailService:
    def __init__(self, auth: AliasVaultAuth, vault_ops: VaultOperations) -> None:
        session = auth.get_session()
        base_url = session.get("base_url")
        if not base_url:
            raise AuthError("Missing base_url in session, run login first")
        self.client = ApiClient(base_url, auth)
        self.vault_ops = vault_ops

    def list_emails(self, email: str) -> list[dict[str, Any]]:
        response = self.client.request("GET", f"EmailBox/{email}", timeout=30)
        if not response.ok:
            raise AuthError(f"Failed to list emails: {response.status_code} {response.text}")
        data = response.json()
        keys = self.vault_ops.list_encryption_keys()
        mails = data.get("mails") or []
        return [self._decrypt_mail_preview(mail, keys) for mail in mails]

    def get_email(self, email_id: int) -> dict[str, Any]:
        response = self.client.request("GET", f"Email/{email_id}", timeout=30)
        if not response.ok:
            raise AuthError(f"Failed to fetch email: {response.status_code} {response.text}")
        data = response.json()
        keys = self.vault_ops.list_encryption_keys()
        return self._decrypt_email_detail(data, keys)

    def delete_email(self, email_id: int) -> None:
        response = self.client.request("DELETE", f"Email/{email_id}", timeout=30)
        if not response.ok:
            raise AuthError(f"Failed to delete email: {response.status_code} {response.text}")

    def _decrypt_mail_preview(self, mail: dict[str, Any], keys: list[Any]) -> dict[str, Any]:
        symmetric_key = self._decrypt_symmetric_key(mail["encryptedSymmetricKey"], mail["encryptionKey"], keys)
        decrypted = dict(mail)
        for field in ("subject", "fromDisplay", "fromDomain", "fromLocal", "messagePreview"):
            if decrypted.get(field):
                decrypted[field] = self._decrypt_field(decrypted[field], symmetric_key)
        return decrypted

    def _decrypt_email_detail(self, mail: dict[str, Any], keys: list[Any]) -> dict[str, Any]:
        symmetric_key = self._decrypt_symmetric_key(mail["encryptedSymmetricKey"], mail["encryptionKey"], keys)
        decrypted = dict(mail)
        for field in ("subject", "fromDisplay", "fromDomain", "fromLocal", "messageHtml", "messagePlain"):
            if decrypted.get(field):
                decrypted[field] = self._decrypt_field(decrypted[field], symmetric_key)
        return decrypted

    @staticmethod
    def _decrypt_field(ciphertext_b64: str, symmetric_key: bytes) -> str:
        raw = base64.b64decode(ciphertext_b64)
        iv, ciphertext = raw[:12], raw[12:]
        plaintext = AESGCM(symmetric_key).decrypt(iv, ciphertext, None)
        return plaintext.decode("utf-8")

    def _decrypt_symmetric_key(self, encrypted_key_b64: str, public_key: str, keys: list[Any]) -> bytes:
        key_record = next((item for item in keys if item.public_key == public_key), None)
        if key_record is None:
            raise AuthError("Matching encryption key not found in vault")
        private_key = self._load_private_key(key_record.private_key)
        return private_key.decrypt(
            base64.b64decode(encrypted_key_b64),
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

    @staticmethod
    def _load_private_key(jwk_json: str) -> rsa.RSAPrivateKey:
        jwk = json.loads(jwk_json)

        def decode_int(value: str) -> int:
            padded = value + "=" * (-len(value) % 4)
            return int.from_bytes(base64.urlsafe_b64decode(padded), "big")

        numbers = rsa.RSAPrivateNumbers(
            p=decode_int(jwk["p"]),
            q=decode_int(jwk["q"]),
            d=decode_int(jwk["d"]),
            dmp1=decode_int(jwk["dp"]),
            dmq1=decode_int(jwk["dq"]),
            iqmp=decode_int(jwk["qi"]),
            public_numbers=rsa.RSAPublicNumbers(
                e=decode_int(jwk["e"]),
                n=decode_int(jwk["n"]),
            ),
        )
        return numbers.private_key()
