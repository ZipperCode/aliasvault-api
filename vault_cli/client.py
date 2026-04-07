from typing import Any, Protocol

import requests

from vault_cli.config import CLIENT_HEADER


class AuthLike(Protocol):
    def get_access_token(self) -> str: ...

    def refresh_access_token(self) -> bool: ...

    def login_with_password(self) -> None: ...


class ApiClient:
    def __init__(
        self,
        base_url: str,
        auth: AuthLike,
        transport: requests.Session | Any | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/") + "/v1/"
        self.auth = auth
        self.transport = transport or requests.Session()

    def request(self, method: str, endpoint: str, **kwargs) -> Any:
        response = self._send(method, endpoint, self.auth.get_access_token(), **kwargs)
        if response.status_code != 401:
            return response

        if self.auth.refresh_access_token():
            return self._send(method, endpoint, self.auth.get_access_token(), **kwargs)

        self.auth.login_with_password()
        return self._send(method, endpoint, self.auth.get_access_token(), **kwargs)

    def _send(self, method: str, endpoint: str, token: str, **kwargs) -> Any:
        headers = dict(kwargs.pop("headers", {}))
        headers["Authorization"] = f"Bearer {token}"
        headers.setdefault("X-AliasVault-Client", CLIENT_HEADER)
        return self.transport.request(
            method,
            self.base_url + endpoint,
            headers=headers,
            **kwargs,
        )
