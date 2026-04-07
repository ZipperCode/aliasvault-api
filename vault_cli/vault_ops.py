import base64
import json
import os
import sqlite3
import tempfile
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterator

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from vault_cli.auth import AliasVaultAuth, AuthError
from vault_cli.client import ApiClient


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class EncryptionKeyRecord:
    public_key: str
    private_key: str


class VaultOperations:
    def __init__(self, auth: AliasVaultAuth) -> None:
        session = auth.get_session()
        base_url = session.get("base_url")
        if not base_url:
            raise AuthError("Missing base_url in session, run login first")
        self.auth = auth
        self.client = ApiClient(base_url, auth)

    def fetch_vault(self) -> dict[str, Any]:
        response = self.client.request("GET", "Vault", timeout=30)
        if not response.ok:
            raise AuthError(f"Failed to fetch vault: {response.status_code} {response.text}")
        payload = response.json()
        payload["_vault_base64"] = self._decrypt_vault_blob(payload["vault"]["blob"])
        return payload

    def save_vault(self, payload: dict[str, Any]) -> None:
        vault = payload["vault"]
        decrypted_base64 = payload.get("_vault_base64")
        if decrypted_base64 is None:
            raise AuthError("Missing decrypted vault payload")

        encrypted_blob = self._encrypt_vault_blob(decrypted_base64)
        vault["blob"] = encrypted_blob
        now = _utc_now()
        upload_payload = {
            "username": vault["username"],
            "blob": encrypted_blob,
            "version": vault["version"],
            "currentRevisionNumber": vault["currentRevisionNumber"],
            "credentialsCount": self._count_active_items(decrypted_base64),
            "createdAt": now,
            "updatedAt": now,
            "encryptionPublicKey": vault.get("encryptionPublicKey", ""),
            "emailAddressList": vault.get("emailAddressList") or [],
            "privateEmailDomainList": vault.get("privateEmailDomainList") or [],
            "hiddenPrivateEmailDomainList": vault.get("hiddenPrivateEmailDomainList") or [],
            "publicEmailDomainList": vault.get("publicEmailDomainList") or [],
        }
        response = self.client.request("POST", "Vault", json=upload_payload, timeout=30)
        if not response.ok:
            raise AuthError(f"Failed to upload vault: {response.status_code} {response.text}")
        data = response.json()
        if data.get("status") != 0:
            raise AuthError(f"Vault upload failed with status {data.get('status')}")
        vault["currentRevisionNumber"] = data["newRevisionNumber"]

    def create_alias_entry(self, payload: dict[str, Any], email: str) -> None:
        vault = payload["vault"]
        with self._open_sqlite(payload["_vault_base64"]) as connection:
            now = _utc_now()
            item_id = str(uuid.uuid4())
            field_id = str(uuid.uuid4())
            connection.execute(
                """
                INSERT INTO Items (Id, Name, ItemType, LogoId, FolderId, CreatedAt, UpdatedAt, IsDeleted)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (item_id, email, "Login", None, None, now, now, 0),
            )
            connection.execute(
                """
                INSERT INTO FieldValues (Id, ItemId, FieldDefinitionId, FieldKey, Value, Weight, CreatedAt, UpdatedAt, IsDeleted)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (field_id, item_id, None, "login.email", email, 0, now, now, 0),
            )
            connection.commit()
            payload["_vault_base64"] = self._read_db_base64(connection)
        addresses = list(vault.get("emailAddressList") or [])
        if email not in addresses:
            addresses.append(email)
        vault["emailAddressList"] = addresses

    def delete_alias_entry(self, payload: dict[str, Any], email: str) -> None:
        vault = payload["vault"]
        with self._open_sqlite(payload["_vault_base64"]) as connection:
            now = _utc_now()
            item_ids = [
                row[0]
                for row in connection.execute(
                    """
                    SELECT DISTINCT fv.ItemId
                    FROM FieldValues fv
                    JOIN Items i ON i.Id = fv.ItemId
                    WHERE fv.FieldKey = 'login.email'
                      AND fv.Value = ?
                      AND fv.IsDeleted = 0
                      AND i.IsDeleted = 0
                      AND i.DeletedAt IS NULL
                    """,
                    (email,),
                ).fetchall()
            ]
            for item_id in item_ids:
                connection.execute(
                    "UPDATE Items SET DeletedAt = ?, UpdatedAt = ? WHERE Id = ? AND IsDeleted = 0",
                    (now, now, item_id),
                )
            connection.commit()
            payload["_vault_base64"] = self._read_db_base64(connection)
        vault["emailAddressList"] = [item for item in (vault.get("emailAddressList") or []) if item != email]

    def list_encryption_keys(self, payload: dict[str, Any] | None = None) -> list[EncryptionKeyRecord]:
        current_payload = payload or self.fetch_vault()
        with self._open_sqlite(current_payload["_vault_base64"]) as connection:
            rows = connection.execute(
                """
                SELECT PublicKey, PrivateKey
                FROM EncryptionKeys
                WHERE IsDeleted = 0
                """
            ).fetchall()
        return [EncryptionKeyRecord(public_key=row[0], private_key=row[1]) for row in rows]

    def _decrypt_vault_blob(self, encrypted_blob: str) -> str:
        session = self.auth.get_session()
        key_b64 = session.get("password_key_base64")
        if not key_b64:
            raise AuthError("Missing derived vault key, run login again")
        raw = base64.b64decode(encrypted_blob)
        iv, ciphertext = raw[:12], raw[12:]
        plaintext = AESGCM(base64.b64decode(key_b64)).decrypt(iv, ciphertext, None)
        return plaintext.decode("utf-8")

    def _encrypt_vault_blob(self, decrypted_base64: str) -> str:
        session = self.auth.get_session()
        key_b64 = session.get("password_key_base64")
        if not key_b64:
            raise AuthError("Missing derived vault key, run login again")
        iv = os.urandom(12)
        plaintext = decrypted_base64.encode("utf-8")
        ciphertext = AESGCM(base64.b64decode(key_b64)).encrypt(iv, plaintext, None)
        return base64.b64encode(iv + ciphertext).decode("ascii")

    def _count_active_items(self, decrypted_base64: str) -> int:
        with self._open_sqlite(decrypted_base64) as connection:
            row = connection.execute(
                "SELECT COUNT(*) FROM Items WHERE IsDeleted = 0 AND DeletedAt IS NULL"
            ).fetchone()
        return int(row[0]) if row else 0

    @contextmanager
    def _open_sqlite(self, db_base64: str) -> Iterator[sqlite3.Connection]:
        raw = base64.b64decode(db_base64)
        fd, path = tempfile.mkstemp(prefix="aliasvault-", suffix=".db")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(raw)
            connection = sqlite3.connect(path)
            try:
                yield connection
            finally:
                connection.close()
        finally:
            if os.path.exists(path):
                os.remove(path)

    @staticmethod
    def _read_db_base64(connection: sqlite3.Connection) -> str:
        result = connection.execute("PRAGMA database_list").fetchone()
        db_path = result[2]
        with open(db_path, "rb") as handle:
            return base64.b64encode(handle.read()).decode("ascii")
