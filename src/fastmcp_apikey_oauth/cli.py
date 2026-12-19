"""``fastmcp-apikey-oauth`` command line.

``stdio`` never writes to stdout. ``key status`` and ``key delete`` may.
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from fastmcp_apikey_oauth.keychain import KeychainUnavailable, delete_api_key, get_api_key
from fastmcp_apikey_oauth.stdio import (
    StdioLaunchError,
    eprint,
    launch_stdio,
    resolve_service_name,
    strip_remainder,
    validate_env_var,
)


def main(argv: Sequence[str] | None = None) -> int:
    """Parse arguments and run a subcommand. Returns a process exit code."""

    parser = _parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.command == "stdio":
            return launch_stdio(
                env_var=args.env_var,
                command=args.wrapped,
                service=args.service,
                reset=args.reset,
                timeout=args.timeout,
                open_browser=not args.no_browser,
            )
        if args.command == "key":
            return _run_key(args)
    except KeychainUnavailable as exc:
        eprint(str(exc))
        return 1
    except StdioLaunchError as exc:
        eprint(str(exc))
        return 1
    parser.error("unknown command")
    return 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fastmcp-apikey-oauth",
        description="Collect an API key in the browser and keep it out of mcp.json.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    stdio = sub.add_parser(
        "stdio",
        help="Run a stdio MCP server with the API key injected from the OS keychain.",
    )
    stdio.add_argument("--env-var", required=True, help="Environment variable the child process reads.")
    stdio.add_argument("--service", help="Keychain service slug. Defaults to a slug of the wrapped command.")
    stdio.add_argument("--reset", action="store_true", help="Ignore a stored key and prompt again.")
    stdio.add_argument("--timeout", type=float, default=300.0, help="Seconds to wait for the browser form.")
    stdio.add_argument("--no-browser", action="store_true", help="Print the form URL and do not open a browser.")
    stdio.add_argument("wrapped", nargs=argparse.REMAINDER, help="Command to run, usually after --.")

    key = sub.add_parser("key", help="Inspect or delete a stored stdio API key.")
    key_sub = key.add_subparsers(dest="key_command", required=True)
    for name, help_text in (
        ("status", "Report whether a key is stored. Never prints the key."),
        ("delete", "Delete a stored key from the OS keychain."),
    ):
        item = key_sub.add_parser(name, help=help_text)
        item.add_argument("--env-var", required=True)
        item.add_argument("--service")
        item.add_argument("wrapped", nargs=argparse.REMAINDER)
    return parser


def _run_key(args: argparse.Namespace) -> int:
    env_var = validate_env_var(args.env_var)
    service_name = resolve_service_name(args.service, strip_remainder(args.wrapped))
    if args.key_command == "status":
        stored = get_api_key(service_name, env_var)
        if stored is None:
            print(f"No API key stored for {service_name} ({env_var}).")
        else:
            print(f"API key stored for {service_name} ({env_var}).")
        return 0
    if args.key_command == "delete":
        removed = delete_api_key(service_name, env_var)
        if removed:
            print(f"Deleted API key for {service_name} ({env_var}).")
        else:
            print(f"No API key stored for {service_name} ({env_var}).")
        return 0
    raise StdioLaunchError("unknown key command")


if __name__ == "__main__":
    raise SystemExit(main())
