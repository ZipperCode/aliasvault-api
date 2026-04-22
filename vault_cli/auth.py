import json
from base64 import b64encode
from dataclasses import dataclass
import hashlib
from typing import Any

from argon2.low_level import Type, hash_secret_raw
import requests
from srptools import SRPClientSession, SRPContext, constants

from vault_cli.config import CLIENT_HEADER
from vault_cli.store import SessionStore


class AuthError(RuntimeError):
    pass


@dataclass
class LoginResult:
    access_token: str
    refresh_token: str
    salt: str
    encryption_type: str
    encryption_settings: str
    password_key_base64: str


class AliasVaultAuth:
    def __init__(self, store: SessionStore, transport: requests.Session | None = None) -> None:
        self.store = store
        self.transport = transport or requests.Session()

    def get_access_token(self) -> str:
        session = self.store.load()
        token = session.get("access_token")
        if not token:
            raise AuthError("No access token available, run login first")
        return token

    def get_session(self) -> dict[str, Any]:
        return self.store.load()

    def login(
        self,
        base_url: str,
        username: str,
        password: str,
        remember_me: bool = True,
    ) -> dict[str, Any]:
        result = self._perform_login(base_url, username, password, remember_me=remember_me)
        session = {
            "base_url": base_url.rstrip("/"),
            "username": username.strip().lower(),
            "password": password,
            "access_token": result.access_token,
            "refresh_token": result.refresh_token,
            "salt": result.salt,
            "encryption_type": result.encryption_type,
            "encryption_settings": result.encryption_settings,
            "password_key_base64": result.password_key_base64,
            "token_source": "login",
        }
        self.store.save(session)
        return session

    def login_with_password(self) -> None:
        session = self.store.load()
        required = ("base_url", "username", "password")
        if not all(session.get(key) for key in required):
            raise AuthError("Missing saved base_url/username/password for automatic login")
        self.login(
            base_url=session["base_url"],
            username=session["username"],
            password=session["password"],
        )

    def refresh_access_token(self) -> bool:
        session = self.store.load()
        base_url = session.get("base_url")
        refresh_token = session.get("refresh_token")
        access_token = session.get("access_token")
        if not base_url or not refresh_token:
            return False

        response = self.transport.post(
            self._build_url(base_url, "Auth/refresh"),
            json={
                "token": access_token,
                "refreshToken": refresh_token,
            },
            headers={
                "Content-Type": "application/json",
                "X-Ignore-Failure": "true",
            },
            timeout=30,
        )
        if not response.ok:
            return False

        data = response.json()
        session["access_token"] = data["token"]
        session["refresh_token"] = data["refreshToken"]
        session["token_source"] = "refresh"
        self.store.save(session)
        return True

    def check_status(self, base_url: str) -> dict[str, Any]:
        headers = {
            "Content-Type": "application/json",
            "X-AliasVault-Client": CLIENT_HEADER,
        }
        session = self.store.load()
        access_token = session.get("access_token")
        if access_token:
            headers["Authorization"] = f"Bearer {access_token}"
        response = self.transport.get(
            self._build_url(base_url, "Auth/status"),
            headers=headers,
            timeout=30,
        )
        return self._read_json(response)

    def logout(self) -> None:
        session = self.store.load()
        base_url = session.get("base_url")
        access_token = session.get("access_token")
        refresh_token = session.get("refresh_token")
        if base_url and access_token and refresh_token:
            try:
                self.transport.post(
                    self._build_url(base_url, "Auth/revoke-token"),
                    json={"token": access_token, "refreshToken": refresh_token},
                    headers={
                        "Content-Type": "application/json",
                        "Authorization": f"Bearer {access_token}",
                        "X-AliasVault-Client": CLIENT_HEADER,
                    },
                    timeout=30,
                )
            except requests.RequestException:
                pass
        self.store.save({})

    def _perform_login(
        self,
        base_url: str,
        username: str,
        password: str,
        remember_me: bool,
    ) -> LoginResult:
        normalized_username = username.strip().lower()
        login_response = self._initiate_login(base_url, normalized_username)
        password_hash_hex, password_hash_base64 = self._derive_password_material(
            password=password,
            salt=login_response["salt"],
            encryption_type=login_response["encryptionType"],
            encryption_settings=login_response["encryptionSettings"],
        )
        srp_identity = (login_response.get("srpIdentity") or normalized_username).strip().lower()
        context = SRPContext(
            srp_identity,
            password_hash_hex,
            prime=constants.PRIME_2048,
            generator=constants.PRIME_2048_GEN,
            hash_func=hashlib.sha256,
        )
        client_session = SRPClientSession(context)
        _, proof, _ = client_session.process(
            login_response["serverEphemeral"],
            login_response["salt"],
        )
        if isinstance(proof, bytes):
            proof = proof.decode("ascii")
        proof = proof.upper()
        client_public = client_session.public.upper()

        response = self.transport.post(
            self._build_url(base_url, "Auth/validate"),
            json={
                "username": normalized_username,
                "rememberMe": remember_me,
                "clientPublicEphemeral": client_public,
                "clientSessionProof": proof,
            },
            headers={
                "Content-Type": "application/json",
            },
            timeout=30,
        )
        data = self._read_json(response)
        if data.get("requiresTwoFactor"):
            raise AuthError("Two-factor authentication is required and is not supported by this script yet")
        token_data = data.get("token") or {}
        if not token_data.get("token") or not token_data.get("refreshToken"):
            raise AuthError("Login succeeded but token payload is missing")
        return LoginResult(
            access_token=token_data["token"],
            refresh_token=token_data["refreshToken"],
            salt=login_response["salt"],
            encryption_type=login_response["encryptionType"],
            encryption_settings=login_response["encryptionSettings"],
            password_key_base64=password_hash_base64,
        )

    def _initiate_login(self, base_url: str, username: str) -> dict[str, Any]:
        response = self.transport.post(
            self._build_url(base_url, "Auth/login"),
            json={"username": username},
            headers={
                "Content-Type": "application/json",
            },
            timeout=30,
        )
        return self._read_json(response)

    @staticmethod
    def _derive_password_material(
        password: str,
        salt: str,
        encryption_type: str,
        encryption_settings: str,
    ) -> tuple[str, str]:
        if encryption_type != "Argon2Id":
            raise AuthError(f"Unsupported encryption type: {encryption_type}")
        settings = json.loads(encryption_settings)
        key = hash_secret_raw(
            secret=password.encode("utf-8"),
            salt=salt.encode("utf-8"),
            time_cost=settings["Iterations"],
            memory_cost=settings["MemorySize"],
            parallelism=settings["DegreeOfParallelism"],
            hash_len=32,
            type=Type.ID,
        )
        return key.hex().upper(), b64encode(key).decode("ascii")

    @staticmethod
    def _build_url(base_url: str, endpoint: str) -> str:
        return base_url.rstrip("/") + "/v1/" + endpoint

    @staticmethod
    def _read_json(response: requests.Response) -> dict[str, Any]:
        data = response.json()
        if response.ok:
            return data
        message = data.get("title") or data.get("message") or response.text
        raise AuthError(message or f"HTTP {response.status_code}")
