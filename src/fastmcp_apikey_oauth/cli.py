"""``fastmcp-apikey-oauth`` command line.

``stdio`` and ``key update`` never write to stdout. ``key status``, ``key delete``,
and ``suggest`` may.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from fastmcp_apikey_oauth import __version__
from fastmcp_apikey_oauth.keychain import (
    KeychainUnavailable,
    delete_api_key,
    delete_tool_permissions,
    get_api_key,
    get_tool_permissions,
)
from fastmcp_apikey_oauth.permissions import ToolPermissionPolicy, format_permission_status
from fastmcp_apikey_oauth.stdio import (
    StdioLaunchError,
    eprint,
    launch_stdio,
    normalize_env_vars,
    resolve_service_name,
    strip_remainder,
    update_stdio_credentials,
)
from fastmcp_apikey_oauth.suggest import SuggestError, analyze_mcp_file, format_human, format_json


def main(argv: Sequence[str] | None = None) -> int:
    """Parse arguments and run a subcommand. Returns a process exit code."""

    parser = _parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.command == "stdio":
            return launch_stdio(
                env_var=args.env_vars,
                command=args.wrapped,
                service=args.service,
                reset=args.reset,
                timeout=args.timeout,
                open_browser=not args.no_browser,
                probe_timeout=args.probe_timeout,
            )
        if args.command == "key":
            return _run_key(args)
        if args.command == "suggest":
            return _run_suggest(args)
    except KeychainUnavailable as exc:
        eprint(str(exc))
        return 1
    except StdioLaunchError as exc:
        eprint(str(exc))
        return 1
    except SuggestError as exc:
        eprint(str(exc))
        return 1
    parser.error("unknown command")
    return 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fastmcp-apikey-oauth",
        description="Collect an API key in the browser and keep it out of mcp.json.",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    stdio = sub.add_parser(
        "stdio",
        help="Run a stdio MCP server with the API key injected from the OS keychain.",
    )
    stdio.add_argument(
        "--env-var",
        required=True,
        action="append",
        dest="env_vars",
        help="Environment variable the child process reads. Repeat for more than one secret.",
    )
    stdio.add_argument("--service", help="Keychain service slug. Defaults to a slug of the wrapped command.")
    stdio.add_argument("--reset", action="store_true", help="Ignore a stored key and prompt again.")
    stdio.add_argument(
        "--timeout",
        type=float,
        default=300.0,
        help=(
            "Seconds to wait for the browser form after the MCP client disconnects. "
            "While the client stays connected, /connect remains available past this limit."
        ),
    )
    stdio.add_argument(
        "--probe-timeout",
        type=float,
        default=30.0,
        help="Seconds to wait for the wrapped MCP server to start and list tools.",
    )
    stdio.add_argument("--no-browser", action="store_true", help="Print the form URL and do not open a browser.")
    stdio.add_argument("wrapped", nargs=argparse.REMAINDER, help="Command to run, usually after --.")

    key = sub.add_parser("key", help="Inspect, update, or delete a stored stdio API key.")
    key_sub = key.add_subparsers(dest="key_command", required=True)
    for name, help_text in (
        ("status", "Report whether a key is stored. Never prints the key."),
        ("delete", "Delete a stored key from the OS keychain."),
    ):
        item = key_sub.add_parser(name, help=help_text)
        item.add_argument(
            "--env-var",
            required=True,
            action="append",
            dest="env_vars",
            help="Environment variable to inspect. Repeat for more than one secret.",
        )
        item.add_argument("--service")
        item.add_argument("wrapped", nargs=argparse.REMAINDER)
    update = key_sub.add_parser(
        "update",
        help="Update a stored API key and tool permissions in the browser, then exit.",
    )
    update.add_argument(
        "--env-var",
        required=True,
        action="append",
        dest="env_vars",
        help="Environment variable the child process reads. Repeat for more than one secret.",
    )
    update.add_argument("--service", help="Keychain service slug. Defaults to a slug of the wrapped command.")
    update.add_argument(
        "--permissions-only",
        action="store_true",
        help="Skip the key form and open the saved tool permissions. Fails if a key is missing.",
    )
    update.add_argument("--timeout", type=float, default=300.0, help="Seconds to wait for the browser form.")
    update.add_argument(
        "--probe-timeout",
        type=float,
        default=30.0,
        help="Seconds to wait for the wrapped MCP server to start and list tools.",
    )
    update.add_argument("--no-browser", action="store_true", help="Print the form URL and do not open a browser.")
    update.add_argument("wrapped", nargs=argparse.REMAINDER, help="Command to probe, usually after --.")

    suggest = sub.add_parser(
        "suggest",
        help="Inspect mcp.json and suggest removing plaintext API keys. Does not modify the file.",
    )
    suggest.add_argument("path", help="Path to mcp.json, mcp_config.json, or another MCP client config.")
    suggest.add_argument(
        "--json",
        action="store_true",
        help="Print the suggested mcp.json to stdout. Secret values are omitted.",
    )
    suggest.add_argument(
        "--check",
        action="store_true",
        help="Exit 1 when plaintext API keys are found. Still does not modify the file.",
    )
    return parser


def _run_key(args: argparse.Namespace) -> int:
    env_vars = normalize_env_vars(args.env_vars)
    wrapped = strip_remainder(args.wrapped)
    service_name = resolve_service_name(args.service, wrapped)
    if args.key_command == "update":
        return update_stdio_credentials(
            env_var=env_vars,
            command=wrapped,
            service=args.service,
            permissions_only=args.permissions_only,
            timeout=args.timeout,
            open_browser=not args.no_browser,
            probe_timeout=args.probe_timeout,
        )
    if args.key_command == "status":
        for env_var in env_vars:
            stored = get_api_key(service_name, env_var)
            if stored is None:
                print(f"No API key stored for {service_name} ({env_var}).")
            else:
                print(f"API key stored for {service_name} ({env_var}).")
        policy = ToolPermissionPolicy.from_json(get_tool_permissions(service_name))
        print(format_permission_status(service_name, policy))
        return 0
    if args.key_command == "delete":
        for env_var in env_vars:
            removed = delete_api_key(service_name, env_var)
            if removed:
                print(f"Deleted API key for {service_name} ({env_var}).")
            else:
                print(f"No API key stored for {service_name} ({env_var}).")
        if delete_tool_permissions(service_name):
            print(f"Deleted tool permission policy for {service_name}.")
        return 0
    raise StdioLaunchError("unknown key command")


def _run_suggest(args: argparse.Namespace) -> int:
    report = analyze_mcp_file(args.path)
    output = format_json(report) if args.json else format_human(report)
    sys.stdout.write(output)
    if args.check and report.has_plaintext_secrets:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
