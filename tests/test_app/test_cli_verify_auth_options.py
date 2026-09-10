"""
Created: 2026-09-10 11:12:53 KST
Purpose: Prevent the verify CLI parser from omitting autonomous authentication options
required by the verification execution path.
Inputs: Command-line arguments accepted by sage.app.cli._build_parser.
Outputs: Parsed boolean auto_auth and auto_idor flags.
Dependencies: pytest and sage.app.cli.
"""

from sage.app import cli


def test_verify_parser_defines_autonomous_auth_defaults() -> None:
    args = cli._build_parser().parse_args(["verify", "http://127.0.0.1:3000/"])

    assert args.auto_auth is False
    assert args.auto_idor is False


def test_verify_parser_accepts_autonomous_auth_flags() -> None:
    args = cli._build_parser().parse_args(
        ["verify", "http://127.0.0.1:3000/", "--auto-auth", "--auto-idor"]
    )

    assert args.auto_auth is True
    assert args.auto_idor is True
