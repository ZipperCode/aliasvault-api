import random
import string
from typing import Protocol


class VaultOpsLike(Protocol):
    def fetch_vault(self) -> dict: ...

    def save_vault(self, payload: dict) -> None: ...


class AliasService:
    def __init__(self, vault_ops: VaultOpsLike) -> None:
        self.vault_ops = vault_ops

    def create_alias(self, prefix: str | None = None) -> str:
        payload = self.vault_ops.fetch_vault()
        vault = payload["vault"]
        domain = self._pick_domain(vault)
        local_prefix = prefix or self._random_prefix()
        email = f"{local_prefix}@{domain}"
        if hasattr(self.vault_ops, "create_alias_entry"):
            self.vault_ops.create_alias_entry(payload, email)
        else:
            addresses = list(vault.get("emailAddressList") or [])
            if email not in addresses:
                addresses.append(email)
            vault["emailAddressList"] = addresses
        self.vault_ops.save_vault(payload)
        return email

    def delete_alias(self, email: str) -> None:
        payload = self.vault_ops.fetch_vault()
        if hasattr(self.vault_ops, "delete_alias_entry"):
            self.vault_ops.delete_alias_entry(payload, email)
        else:
            vault = payload["vault"]
            addresses = list(vault.get("emailAddressList") or [])
            vault["emailAddressList"] = [item for item in addresses if item != email]
        self.vault_ops.save_vault(payload)

    @staticmethod
    def _pick_domain(vault: dict) -> str:
        private_domains = vault.get("privateEmailDomainList") or []
        public_domains = vault.get("publicEmailDomainList") or []
        domain = (private_domains + public_domains)[0] if (private_domains + public_domains) else ""
        if not domain:
            raise ValueError("No available email domains")
        return domain

    @staticmethod
    def _random_prefix(length: int = 10) -> str:
        alphabet = string.ascii_lowercase + string.digits
        return "".join(random.choice(alphabet) for _ in range(length))
