from vault_cli.client import ApiClient


class DummyResponse:
    def __init__(self, status_code: int, payload: dict | None = None) -> None:
        self.status_code = status_code
        self._payload = payload or {}

    def json(self) -> dict:
        return self._payload

    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 300


class DummyTransport:
    def __init__(self, responses: list[DummyResponse]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, str, dict]] = []

    def request(self, method: str, url: str, **kwargs) -> DummyResponse:
        self.calls.append((method, url, kwargs))
        return self.responses.pop(0)


class DummyAuth:
    def __init__(self) -> None:
        self.access_token = "access-1"
        self.refresh_calls = 0
        self.login_calls = 0

    def get_access_token(self) -> str:
        return self.access_token

    def refresh_access_token(self) -> bool:
        self.refresh_calls += 1
        self.access_token = "access-2"
        return True

    def login_with_password(self) -> None:
        self.login_calls += 1
        self.access_token = "access-3"


def test_client_retries_request_after_refresh() -> None:
    transport = DummyTransport(
        [
            DummyResponse(401),
            DummyResponse(200, {"ok": True}),
        ]
    )
    auth = DummyAuth()
    client = ApiClient("https://example.com", auth, transport=transport)

    response = client.request("GET", "Vault")

    assert response.json() == {"ok": True}
    assert auth.refresh_calls == 1
    assert auth.login_calls == 0
    assert transport.calls[1][2]["headers"]["Authorization"] == "Bearer access-2"


def test_client_retries_request_after_relogin_when_refresh_fails() -> None:
    class FailingRefreshAuth(DummyAuth):
        def refresh_access_token(self) -> bool:
            self.refresh_calls += 1
            return False

    transport = DummyTransport(
        [
            DummyResponse(401),
            DummyResponse(200, {"ok": True}),
        ]
    )
    auth = FailingRefreshAuth()
    client = ApiClient("https://example.com", auth, transport=transport)

    response = client.request("GET", "Email/1")

    assert response.json() == {"ok": True}
    assert auth.refresh_calls == 1
    assert auth.login_calls == 1
    assert transport.calls[1][2]["headers"]["Authorization"] == "Bearer access-3"
