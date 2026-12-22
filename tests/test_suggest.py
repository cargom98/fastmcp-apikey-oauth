from __future__ import annotations

import json
from pathlib import Path

import pytest

from fastmcp_apikey_oauth.cli import main
from fastmcp_apikey_oauth.suggest import (
    CLEAN_MESSAGE,
    analyze_mcp_config,
    analyze_mcp_file,
    format_human,
    format_json,
    is_placeholder,
    is_secret_env_name,
    is_secret_header_name,
    is_wrapped_stdio,
    redact_config,
)

STDIO_SECRET = "sk-suggest-STDIO-SECRET-VALUE-9f3a"
HTTP_SECRET = "sk-suggest-HTTP-SECRET-VALUE-2c81"
SECOND_SECRET = "sk-suggest-SECOND-SECRET-VALUE-7b10"
HEADER_SECRET = "Bearer sk-suggest-HEADER-SECRET-VALUE-4d22"
NON_SECRET = "info"


def _write(path: Path, payload: object) -> Path:
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _assert_no_secrets(*texts: str) -> None:
    for text in texts:
        assert STDIO_SECRET not in text
        assert HTTP_SECRET not in text
        assert SECOND_SECRET not in text
        assert HEADER_SECRET not in text
        assert "sk-suggest-HEADER-SECRET-VALUE-4d22" not in text


def test_secret_name_and_placeholder_helpers() -> None:
    assert is_secret_env_name("FIRECRAWL_API_KEY")
    assert is_secret_env_name("GITHUB_TOKEN")
    assert is_secret_env_name("AWS_SECRET_ACCESS_KEY")
    assert is_secret_env_name("DB_PASSWORD")
    assert not is_secret_env_name("NODE_ENV")
    assert not is_secret_env_name("LOG_LEVEL")
    assert not is_secret_env_name("PORT")
    assert not is_secret_env_name("DEBUG")
    assert not is_secret_env_name("HOST")
    assert not is_secret_env_name("URL")
    assert not is_secret_env_name("REGION")
    assert is_placeholder("")
    assert is_placeholder("   ")
    assert is_placeholder("${env:FIRECRAWL_API_KEY}")
    assert is_placeholder("$FIRECRAWL_API_KEY")
    assert is_placeholder("${FIRECRAWL_API_KEY}")
    assert is_placeholder("Bearer ${env:TOKEN}")
    assert not is_placeholder(STDIO_SECRET)
    assert is_secret_header_name("Authorization")
    assert is_secret_header_name("X-API-Key")
    assert is_secret_header_name("Api-Key")
    assert is_secret_header_name("X-Auth-Token")
    assert not is_secret_header_name("Content-Type")
    assert is_wrapped_stdio(
        {
            "command": "uvx",
            "args": [
                "fastmcp-apikey-oauth",
                "stdio",
                "--env-var",
                "FIRECRAWL_API_KEY",
                "--",
                "npx",
                "-y",
                "firecrawl-mcp",
            ],
        }
    )


def test_stdio_single_secret_mcp_servers(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _write(
        tmp_path / "mcp.json",
        {
            "mcpServers": {
                "firecrawl": {
                    "command": "npx",
                    "args": ["-y", "firecrawl-mcp"],
                    "env": {"FIRECRAWL_API_KEY": STDIO_SECRET, "LOG_LEVEL": NON_SECRET},
                }
            }
        },
    )
    original = path.read_text(encoding="utf-8")
    code = main(["suggest", str(path)])
    captured = capsys.readouterr()
    assert code == 0
    assert path.read_text(encoding="utf-8") == original
    _assert_no_secrets(captured.out, captured.err)
    assert "FIRECRAWL_API_KEY" in captured.out
    assert "uvx fastmcp-apikey-oauth stdio --env-var FIRECRAWL_API_KEY --service firecrawl -- npx -y firecrawl-mcp" in (
        captured.out
    )
    suggested = analyze_mcp_file(path).suggested
    entry = suggested["mcpServers"]["firecrawl"]
    assert entry["command"] == "uvx"
    assert entry["args"][:6] == [
        "fastmcp-apikey-oauth",
        "stdio",
        "--env-var",
        "FIRECRAWL_API_KEY",
        "--service",
        "firecrawl",
    ]
    assert entry["args"][-3:] == ["npx", "-y", "firecrawl-mcp"]
    assert entry["env"] == {"LOG_LEVEL": NON_SECRET}
    assert STDIO_SECRET not in json.dumps(suggested)


def test_stdio_multiple_secrets_and_servers_layout(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _write(
        tmp_path / ".mcp.json",
        {
            "servers": {
                "combo": {
                    "type": "stdio",
                    "command": "uvx",
                    "args": ["example-mcp-server"],
                    "env": {
                        "EXAMPLE_API_KEY": STDIO_SECRET,
                        "EXAMPLE_TOKEN": SECOND_SECRET,
                        "NODE_ENV": "production",
                    },
                }
            }
        },
    )
    code = main(["suggest", str(path), "--json"])
    captured = capsys.readouterr()
    assert code == 0
    _assert_no_secrets(captured.out, captured.err)
    suggested = json.loads(captured.out)
    entry = suggested["servers"]["combo"]
    assert entry["command"] == "uvx"
    assert entry["args"] == [
        "fastmcp-apikey-oauth",
        "stdio",
        "--env-var",
        "EXAMPLE_API_KEY",
        "--env-var",
        "EXAMPLE_TOKEN",
        "--service",
        "combo",
        "--",
        "uvx",
        "example-mcp-server",
    ]
    assert entry["env"] == {"NODE_ENV": "production"}
    assert "type" in entry


def test_placeholders_and_safe_env_are_ignored(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _write(
        tmp_path / "mcp.json",
        {
            "mcpServers": {
                "safe": {
                    "command": "npx",
                    "args": ["-y", "demo"],
                    "env": {
                        "FIRECRAWL_API_KEY": "${env:FIRECRAWL_API_KEY}",
                        "OTHER_TOKEN": "$OTHER_TOKEN",
                        "EMPTY_SECRET": "",
                        "NODE_ENV": "production",
                        "LOG_LEVEL": NON_SECRET,
                    },
                }
            }
        },
    )
    code = main(["suggest", str(path)])
    captured = capsys.readouterr()
    assert code == 0
    assert CLEAN_MESSAGE in captured.out
    _assert_no_secrets(captured.out, captured.err)


def test_already_wrapped_stdio_is_clean(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _write(
        tmp_path / "mcp.json",
        {
            "mcpServers": {
                "firecrawl": {
                    "command": "uvx",
                    "args": [
                        "fastmcp-apikey-oauth",
                        "stdio",
                        "--env-var",
                        "FIRECRAWL_API_KEY",
                        "--",
                        "npx",
                        "-y",
                        "firecrawl-mcp",
                    ],
                }
            }
        },
    )
    code = main(["suggest", str(path), "--check"])
    captured = capsys.readouterr()
    assert code == 0
    assert CLEAN_MESSAGE in captured.out
    assert "already wrapped" in captured.out


def test_wrapped_stdio_with_leftover_secret_env(tmp_path: Path) -> None:
    report = analyze_mcp_config(
        {
            "mcpServers": {
                "firecrawl": {
                    "command": "uvx",
                    "args": ["fastmcp-apikey-oauth", "stdio", "--env-var", "FIRECRAWL_API_KEY", "--", "npx", "demo"],
                    "env": {"FIRECRAWL_API_KEY": STDIO_SECRET},
                }
            }
        }
    )
    assert report.has_plaintext_secrets
    entry = report.suggested["mcpServers"]["firecrawl"]
    assert entry["command"] == "uvx"
    assert entry["args"][0] == "fastmcp-apikey-oauth"
    assert "env" not in entry
    human = format_human(report)
    _assert_no_secrets(human, format_json(report))


def test_http_authorization_header_url_and_server_url(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _write(
        tmp_path / "mcp.json",
        {
            "mcpServers": {
                "catalog": {
                    "url": "http://127.0.0.1:8000/mcp",
                    "headers": {
                        "Authorization": HEADER_SECRET,
                        "X-Request-Id": "abc",
                    },
                },
                "windsurf": {
                    "serverUrl": "http://127.0.0.1:8001/mcp",
                    "headers": {"X-API-Key": HTTP_SECRET},
                },
            }
        },
    )
    code = main(["suggest", str(path)])
    captured = capsys.readouterr()
    assert code == 0
    _assert_no_secrets(captured.out, captured.err)
    assert "Authorization" in captured.out
    assert "X-API-Key" in captured.out
    assert "fastmcp-apikey-oauth proxy" in captured.out
    report = analyze_mcp_file(path)
    catalog = report.suggested["mcpServers"]["catalog"]
    windsurf = report.suggested["mcpServers"]["windsurf"]
    assert catalog["command"] == "uvx"
    assert catalog["args"][:4] == ["fastmcp-apikey-oauth", "proxy", "http://127.0.0.1:8000/mcp", "--header"]
    assert catalog["args"][4] == "Authorization"
    assert catalog["headers"] == {"X-Request-Id": "abc"}
    assert "url" not in catalog
    assert windsurf["command"] == "uvx"
    assert windsurf["args"][2] == "http://127.0.0.1:8001/mcp"
    assert windsurf["args"][4] == "X-API-Key"
    assert "serverUrl" not in windsurf
    assert "headers" not in windsurf


def test_http_placeholder_header_is_ignored() -> None:
    report = analyze_mcp_config(
        {
            "mcpServers": {
                "catalog": {
                    "type": "http",
                    "url": "http://127.0.0.1:8000/mcp",
                    "headers": {"Authorization": "Bearer ${env:CATALOG_TOKEN}"},
                }
            }
        }
    )
    assert not report.has_plaintext_secrets
    assert CLEAN_MESSAGE in format_human(report)


def test_clean_http_and_stdio_config(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _write(
        tmp_path / "mcp.json",
        {
            "mcpServers": {
                "catalog": {"url": "http://127.0.0.1:8000/mcp"},
                "local": {"command": "npx", "args": ["-y", "demo"], "env": {"LOG_LEVEL": NON_SECRET}},
            }
        },
    )
    code = main(["suggest", str(path), "--check"])
    captured = capsys.readouterr()
    assert code == 0
    assert CLEAN_MESSAGE in captured.out
    _assert_no_secrets(captured.out, captured.err)


def test_check_exits_nonzero_when_secrets_found(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _write(
        tmp_path / "mcp.json",
        {
            "mcpServers": {
                "firecrawl": {
                    "command": "npx",
                    "args": ["-y", "firecrawl-mcp"],
                    "env": {"FIRECRAWL_API_KEY": STDIO_SECRET},
                }
            }
        },
    )
    code = main(["suggest", str(path), "--check"])
    captured = capsys.readouterr()
    assert code == 1
    _assert_no_secrets(captured.out, captured.err)


def test_redacted_diff_and_json_never_include_raw_secrets() -> None:
    config = {
        "mcpServers": {
            "firecrawl": {
                "command": "npx",
                "args": ["-y", "firecrawl-mcp"],
                "env": {"FIRECRAWL_API_KEY": STDIO_SECRET},
            },
            "catalog": {
                "url": "http://127.0.0.1:8000/mcp",
                "headers": {"Authorization": HEADER_SECRET},
            },
        }
    }
    report = analyze_mcp_config(config)
    redacted = redact_config(config, report.secret_values)
    human = format_human(report)
    dumped = format_json(report)
    _assert_no_secrets(human, dumped, json.dumps(redacted), json.dumps(report.original_redacted))
    assert "<redacted>" in json.dumps(report.original_redacted)
    assert STDIO_SECRET in report.secret_values
    assert HEADER_SECRET in report.secret_values


def test_missing_file_invalid_json_and_unexpected_shape(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    missing = main(["suggest", str(tmp_path / "missing.json")])
    captured = capsys.readouterr()
    assert missing == 1
    assert "not found" in captured.err.lower()
    assert captured.out == ""

    bad = tmp_path / "bad.json"
    bad.write_text("{not json " + STDIO_SECRET, encoding="utf-8")
    invalid = main(["suggest", str(bad)])
    captured = capsys.readouterr()
    assert invalid == 1
    assert "not valid JSON" in captured.err
    _assert_no_secrets(captured.out, captured.err)

    array_path = _write(tmp_path / "array.json", ["nope"])
    shaped = main(["suggest", str(array_path)])
    captured = capsys.readouterr()
    assert shaped == 1
    assert "JSON object" in captured.err

    empty = _write(tmp_path / "empty.json", {"inputs": []})
    unexpected = main(["suggest", str(empty)])
    captured = capsys.readouterr()
    assert unexpected == 1
    assert "mcpServers or servers" in captured.err

    servers_not_object = _write(tmp_path / "servers.json", {"mcpServers": ["catalog"]})
    bad_servers = main(["suggest", str(servers_not_object)])
    captured = capsys.readouterr()
    assert bad_servers == 1
    assert "mcpServers must be a JSON object" in captured.err


def test_analyze_does_not_mutate_input() -> None:
    config = {
        "mcpServers": {
            "firecrawl": {
                "command": "npx",
                "args": ["-y", "firecrawl-mcp"],
                "env": {"FIRECRAWL_API_KEY": STDIO_SECRET},
            }
        }
    }
    snapshot = json.dumps(config)
    analyze_mcp_config(config)
    assert json.dumps(config) == snapshot
