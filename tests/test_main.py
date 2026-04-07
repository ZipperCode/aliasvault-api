from vault_cli.main import build_parser


def test_parser_supports_login_command() -> None:
    parser = build_parser()

    args = parser.parse_args(
        [
            "login",
            "--username",
            "user@example.com",
            "--password",
            "secret",
        ]
    )

    assert args.command == "login"
    assert args.base_url == "https://app.aliasvault.net/api"


def test_parser_supports_mail_delete_command() -> None:
    parser = build_parser()

    args = parser.parse_args(["mail-delete", "--id", "123"])

    assert args.command == "mail-delete"
    assert args.id == 123
