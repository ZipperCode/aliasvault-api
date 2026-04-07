from vault_cli.aliases import AliasService


class DummyVaultOps:
    def __init__(self) -> None:
        self.state = {
            "vault": {
                "emailAddressList": ["old@example.com"],
                "privateEmailDomainList": ["example.com"],
                "publicEmailDomainList": [],
            }
        }
        self.saved_payload = None

    def fetch_vault(self) -> dict:
        return self.state

    def save_vault(self, payload: dict) -> None:
        self.saved_payload = payload
        self.state = payload


def test_create_alias_appends_generated_email() -> None:
    ops = DummyVaultOps()
    service = AliasService(ops)

    email = service.create_alias(prefix="newbox")

    assert email == "newbox@example.com"
    assert ops.saved_payload["vault"]["emailAddressList"] == [
        "old@example.com",
        "newbox@example.com",
    ]


def test_delete_alias_removes_email_from_vault() -> None:
    ops = DummyVaultOps()
    service = AliasService(ops)

    service.delete_alias("old@example.com")

    assert ops.saved_payload["vault"]["emailAddressList"] == []
