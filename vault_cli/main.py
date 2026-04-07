import argparse
import json

from vault_cli.aliases import AliasService
from vault_cli.auth import AliasVaultAuth, AuthError
from vault_cli.config import DEFAULT_BASE_URL, SESSION_PATH
from vault_cli.emails import EmailService
from vault_cli.store import SessionStore
from vault_cli.vault_ops import VaultOperations


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aliasvault-cli")
    subparsers = parser.add_subparsers(dest="command", required=True)

    login = subparsers.add_parser("login")
    login.add_argument("--base-url", default=DEFAULT_BASE_URL)
    login.add_argument("--username", required=True)
    login.add_argument("--password", required=True)

    alias_create = subparsers.add_parser("alias-create")
    alias_create.add_argument("--email-prefix")

    alias_delete = subparsers.add_parser("alias-delete")
    alias_delete.add_argument("--email", required=True)

    mail_list = subparsers.add_parser("mail-list")
    mail_list.add_argument("--email", required=True)

    mail_get = subparsers.add_parser("mail-get")
    mail_get.add_argument("--id", required=True, type=int)

    mail_delete = subparsers.add_parser("mail-delete")
    mail_delete.add_argument("--id", required=True, type=int)

    subparsers.add_parser("whoami")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    store = SessionStore(SESSION_PATH)
    auth = AliasVaultAuth(store)

    try:
        if args.command == "login":
            session = auth.login(
                base_url=args.base_url,
                username=args.username,
                password=args.password,
            )
            print(f"login ok: {session['username']}")
            return 0

        if args.command == "whoami":
            session = store.load()
            if not session:
                print("no session")
                return 1
            print(
                json.dumps(
                    {
                        "base_url": session.get("base_url"),
                        "username": session.get("username"),
                        "token_source": session.get("token_source"),
                    },
                    ensure_ascii=True,
                    indent=2,
                )
            )
            return 0

        vault_ops = VaultOperations(auth)

        if args.command == "alias-create":
            email = AliasService(vault_ops).create_alias(prefix=args.email_prefix)
            print(email)
            return 0

        if args.command == "alias-delete":
            AliasService(vault_ops).delete_alias(args.email)
            print(f"deleted alias: {args.email}")
            return 0

        email_service = EmailService(auth, vault_ops)

        if args.command == "mail-list":
            mails = email_service.list_emails(args.email)
            print(json.dumps(mails, ensure_ascii=True, indent=2))
            return 0

        if args.command == "mail-get":
            mail = email_service.get_email(args.id)
            print(json.dumps(mail, ensure_ascii=True, indent=2))
            return 0

        if args.command == "mail-delete":
            email_service.delete_email(args.id)
            print(f"deleted email: {args.id}")
            return 0

        parser.error(f"unsupported command: {args.command}")
        return 2
    except AuthError as exc:
        print(f"error: {exc}")
        return 1
