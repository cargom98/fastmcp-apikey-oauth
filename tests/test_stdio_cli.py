from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from io import BytesIO
from pathlib import Path

import httpx
import keyring
import pytest
from keyring.backend import KeyringBackend
from keyring.backends.fail import Keyring as FailKeyring
from keyring.errors import PasswordDeleteError

from fastmcp_apikey_oauth import __version__
from fastmcp_apikey_oauth.cli import main
from fastmcp_apikey_oauth.form import PROBE_FAILED, STDIO_CONNECTED, STDIO_KEYCHAIN_NOTICE
from fastmcp_apikey_oauth.keychain import KEYRING_SERVICE, credential_username, permissions_username
from fastmcp_apikey_oauth.permissions import ToolPermissionPolicy
from fastmcp_apikey_oauth.stdio import begin_stdio_connect, command_slug, prompt_for_api_key
from fastmcp_apikey_oauth.stdio_rpc import StdioProbeError, probe_stdio_tools, run_permission_proxy

API_KEY = "sk-stdio-VERY-UNIQUE-API-KEY-7c21"
NEW_KEY = "sk-stdio-RESET-API-KEY-1b90"
ENV_VAR = "DEMO_API_KEY"
SERVICE = "demo"


class MemoryKeyring(KeyringBackend):
    """In-memory keyring used by unit tests."""

    priority = 1  # type: ignore[assignment]

    def __init__(self) -> None:
        super().__init__()
        self._store: dict[tuple[str, str], str] = {}

    def get_password(self, service: str, username: str) -> str | None:
        return self._store.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        self._store[(service, username)] = password

    def delete_password(self, service: str, username: str) -> None:
        try:
            del self._store[(service, username)]
        except KeyError as exc:
            raise PasswordDeleteError("not found") from exc


@pytest.fixture
def memory_keyring() -> Iterator[MemoryKeyring]:
    previous = keyring.get_keyring()
    backend = MemoryKeyring()
    keyring.set_keyring(backend)
    try:
        yield backend
    finally:
        keyring.set_keyring(previous)


def _username(service: str = SERVICE, env_var: str = ENV_VAR) -> str:
    return credential_username(service, env_var)


def _store(backend: MemoryKeyring, value: str = API_KEY, service: str = SERVICE) -> None:
    backend.set_password(KEYRING_SERVICE, _username(service), value)


def test_cli_version_flags_print_package_version(capsys: pytest.CaptureFixture[str]) -> None:
    for flag in ("--version", "-V"):
        with pytest.raises(SystemExit) as exited:
            main([flag])
        captured = capsys.readouterr()
        assert exited.value.code == 0
        assert captured.out.strip() == f"fastmcp-apikey-oauth {__version__}"
        assert captured.err == ""

    completed = subprocess.run(
        [sys.executable, "-m", "fastmcp_apikey_oauth.cli", "--version"],
        check=False,
        capture_output=True,
        cwd=Path.cwd(),
    )
    assert completed.returncode == 0
    assert completed.stdout.decode().strip() == f"fastmcp-apikey-oauth {__version__}"
    short = subprocess.run(
        [sys.executable, "-m", "fastmcp_apikey_oauth.cli", "-V"],
        check=False,
        capture_output=True,
        cwd=Path.cwd(),
    )
    assert short.returncode == 0
    assert short.stdout.decode().strip() == f"fastmcp-apikey-oauth {__version__}"


def test_command_slug_is_deterministic() -> None:
    assert command_slug(["npx", "-y", "firecrawl-mcp"]) == "npx-y-firecrawl-mcp"
    assert command_slug(["/usr/bin/npx", "-y", "firecrawl-mcp"]) == "npx-y-firecrawl-mcp"


def test_cache_hit_skips_browser(tmp_path: Path) -> None:
    keyring_file = tmp_path / "keyring.json"
    _seed_file_keyring(keyring_file, API_KEY)
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "fastmcp_apikey_oauth.cli",
            "stdio",
            "--env-var",
            ENV_VAR,
            "--service",
            SERVICE,
            "--no-browser",
            "--",
            sys.executable,
            "-c",
            "raise SystemExit(0)",
        ],
        check=False,
        capture_output=True,
        env=_subprocess_env(keyring_file),
        cwd=Path.cwd(),
    )
    assert completed.returncode == 0
    assert completed.stdout == b""
    stderr = completed.stderr.decode()
    assert "Opening http://127.0.0.1:" not in stderr
    assert API_KEY not in stderr


def test_cache_miss_connect_csrf_and_store(memory_keyring: MemoryKeyring) -> None:
    session = begin_stdio_connect(
        service_name=SERVICE,
        env_var=ENV_VAR,
        command=_fake_mcp_command(),
        open_browser=False,
    )
    try:
        assert "txn=" in session.url
        assert API_KEY not in session.url
        base = session.url.split("/connect", 1)[0]
        with httpx.Client(timeout=5) as client:
            page = client.get(session.url)
            assert page.status_code == 200
            assert page.headers["cache-control"] == "no-store"
            assert 'method="post"' in page.text
            assert 'type="password"' in page.text
            assert "Service:" in page.text
            assert "demo" in page.text
            assert "fake_mcp_stdio.py" in page.text
            assert "Environment variable:" in page.text
            assert ENV_VAR in page.text
            assert STDIO_KEYCHAIN_NOTICE in page.text
            assert API_KEY not in page.text
            csrf = page.cookies["apikey_oauth_csrf"]
            rejected = client.post(
                session.url,
                data={"csrf_token": "wrong-token", "api_key": API_KEY},
            )
            assert rejected.status_code == 400
            assert memory_keyring.get_password(KEYRING_SERVICE, _username()) is None
            empty = client.post(session.url, data={"csrf_token": csrf, "api_key": "   "})
            assert empty.status_code == 400
            probed = client.post(session.url, data={"csrf_token": csrf, "step": "key", "api_key": API_KEY})
            assert probed.status_code == 200
            assert "Choose tool permissions" in probed.text
            assert 'value="lookup_item"' in probed.text
            assert 'value="remove_item"' in probed.text
            assert "checked" in probed.text.split('value="lookup_item"', 1)[1].split(">", 1)[0]
            assert "checked" not in probed.text.split('value="remove_item"', 1)[1].split(">", 1)[0]
            assert API_KEY not in probed.text
            assert memory_keyring.get_password(KEYRING_SERVICE, _username()) is None
            saved = client.post(
                session.url,
                data={"csrf_token": csrf, "step": "permissions", "tool": "lookup_item"},
            )
            assert saved.status_code == 200
            assert STDIO_CONNECTED in saved.text
            assert API_KEY not in saved.text
        assert session.submitted.wait(5)
        stored, policy = session.credentials()
        assert stored[ENV_VAR] == API_KEY
        assert memory_keyring.get_password(KEYRING_SERVICE, _username()) == API_KEY
        stored_policy = memory_keyring.get_password(KEYRING_SERVICE, permissions_username(SERVICE))
        assert stored_policy is not None
        assert "lookup_item" in stored_policy
        assert API_KEY not in stored_policy
        assert policy.allows("lookup_item")
    finally:
        session.close()
    deadline = time.time() + 2
    while time.time() < deadline:
        try:
            httpx.get(f"{base}/connect", timeout=0.2)
        except httpx.HTTPError:
            break
    else:
        raise AssertionError("ephemeral connect server stayed up after submission")


def test_reset_overwrites_stored_key(tmp_path: Path) -> None:
    keyring_file = tmp_path / "keyring.json"
    _seed_file_keyring(keyring_file, API_KEY)
    env = _subprocess_env(keyring_file)
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "fastmcp_apikey_oauth.cli",
            "stdio",
            "--env-var",
            ENV_VAR,
            "--service",
            SERVICE,
            "--reset",
            "--no-browser",
            "--timeout",
            "15",
            "--",
            *_fake_mcp_command(),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=Path.cwd(),
    )
    url = _wait_for_connect_url(process)
    with httpx.Client(timeout=5) as client:
        page = client.get(url)
        csrf = page.cookies["apikey_oauth_csrf"]
        probed = client.post(url, data={"csrf_token": csrf, "step": "key", "api_key": NEW_KEY})
        assert probed.status_code == 200
        assert NEW_KEY not in probed.text
        assert API_KEY not in probed.text
        saved = client.post(url, data={"csrf_token": csrf, "step": "permissions", "tool": "lookup_item"})
        assert saved.status_code == 200
    stdout, stderr = process.communicate(input=b"", timeout=15)
    assert process.returncode == 0
    assert NEW_KEY.encode() not in stdout
    stored = json.loads(keyring_file.read_text(encoding="utf-8"))
    assert stored[f"{KEYRING_SERVICE}\0{_username()}"] == NEW_KEY
    assert permissions_username(SERVICE) in "".join(stored)
    assert API_KEY not in stderr.decode()
    assert NEW_KEY not in stderr.decode()


def test_key_status_and_delete(memory_keyring: MemoryKeyring, capsys: pytest.CaptureFixture[str]) -> None:
    missing = main(["key", "status", "--env-var", ENV_VAR, "--service", SERVICE])
    captured = capsys.readouterr()
    assert missing == 0
    assert "No API key stored" in captured.out
    assert API_KEY not in captured.out
    assert API_KEY not in captured.err

    _store(memory_keyring)
    present = main(["key", "status", "--env-var", ENV_VAR, "--service", SERVICE])
    captured = capsys.readouterr()
    assert present == 0
    assert "API key stored" in captured.out
    assert API_KEY not in captured.out
    assert API_KEY not in captured.err

    deleted = main(["key", "delete", "--env-var", ENV_VAR, "--service", SERVICE])
    captured = capsys.readouterr()
    assert deleted == 0
    assert "Deleted API key" in captured.out
    assert memory_keyring.get_password(KEYRING_SERVICE, _username()) is None

    status_after = main(["key", "status", "--env-var", ENV_VAR, "--", "npx", "-y", "firecrawl-mcp"])
    captured = capsys.readouterr()
    assert status_after == 0
    assert "npx-y-firecrawl-mcp" in captured.out


def test_missing_keyring_backend_is_an_error(capsys: pytest.CaptureFixture[str]) -> None:
    previous = keyring.get_keyring()
    keyring.set_keyring(FailKeyring())
    try:
        code = main(
            [
                "stdio",
                "--env-var",
                ENV_VAR,
                "--service",
                SERVICE,
                "--no-browser",
                "--",
                sys.executable,
                "-c",
                "raise SystemExit(0)",
            ]
        )
    finally:
        keyring.set_keyring(previous)
    captured = capsys.readouterr()
    assert code != 0
    assert captured.out == ""
    assert "keychain" in captured.err.lower() or "keyring" in captured.err.lower()
    assert "plaintext" in captured.err.lower()
    assert API_KEY not in captured.err


def _fake_mcp_command() -> list[str]:
    return [sys.executable, str(Path(__file__).with_name("fake_mcp_stdio.py"))]


def _proxy_session(*, call_remove: bool) -> bytes:
    frames = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "0"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "lookup_item", "arguments": {}}},
    ]
    if call_remove:
        frames.append(
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "remove_item", "arguments": {}}}
        )
    return b"".join(json.dumps(frame).encode() + b"\n" for frame in frames)


def _subprocess_env(keyring_file: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHON_KEYRING_BACKEND"] = "tests.stdio_keyring.FileKeyring"
    env["FASTMCP_TEST_KEYRING_FILE"] = str(keyring_file)
    env["PYTHONPATH"] = os.pathsep.join([str(Path.cwd()), env.get("PYTHONPATH", "")]).rstrip(os.pathsep)
    return env


def _seed_file_keyring(path: Path, value: str, service: str = SERVICE) -> None:
    path.write_text(
        json.dumps({f"{KEYRING_SERVICE}\0{_username(service)}": value}),
        encoding="utf-8",
    )


class _StderrCapture:
    def __init__(self) -> None:
        self.parts: list[str] = []

    def write(self, text: str) -> int:
        self.parts.append(text)
        return len(text)

    def flush(self) -> None:
        return None

    def text(self) -> str:
        return "".join(self.parts)


def _opening_connect_url(text: str) -> str:
    for line in text.splitlines():
        if "Opening http://127.0.0.1:" in line and "/connect" in line:
            url = line.split("Opening ", 1)[1].split(" ...", 1)[0].strip()
            assert url.startswith("http://127.0.0.1:")
            assert "txn=" in url
            return url
    raise AssertionError("stdio launcher did not print the ephemeral /connect URL")


def _wait_for_connect_url(process: subprocess.Popen[bytes]) -> str:
    assert process.stderr is not None
    deadline = time.time() + 8
    while time.time() < deadline:
        chunk = process.stderr.readline().decode()
        if not chunk:
            if process.poll() is not None:
                break
            time.sleep(0.05)
            continue
        if "Opening http://127.0.0.1:" in chunk and "/connect" in chunk:
            url = chunk.split("Opening ", 1)[1].split(" ...", 1)[0].strip()
            assert url.startswith("http://127.0.0.1:")
            assert "txn=" in url
            return url
    raise AssertionError("stdio launcher did not print the ephemeral /connect URL")


def test_subprocess_injects_repeated_env_vars(tmp_path: Path) -> None:
    keyring_file = tmp_path / "keyring.json"
    second_var = "DEMO_TOKEN"
    second_key = "sk-stdio-SECOND-UNIQUE-TOKEN-9aa1"
    keyring_file.write_text(
        json.dumps(
            {
                f"{KEYRING_SERVICE}\0{_username()}": API_KEY,
                f"{KEYRING_SERVICE}\0{_username(env_var=second_var)}": second_key,
            }
        ),
        encoding="utf-8",
    )
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "fastmcp_apikey_oauth.cli",
            "stdio",
            "--env-var",
            ENV_VAR,
            "--env-var",
            second_var,
            "--service",
            SERVICE,
            "--no-browser",
            "--",
            *_fake_mcp_command(),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_subprocess_env(keyring_file),
        cwd=Path.cwd(),
    )
    try:
        _handshake_cli(process)
        _send_cli(process, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        listed = _read_cli(process, timeout=5)
        assert listed["id"] == 2
        _send_cli(
            process,
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "lookup_item", "arguments": {}}},
        )
        called = _read_until_cli_id(process, 3, timeout=5)
        text = called["result"]["content"][0]["text"]
        assert f"key={len(API_KEY)}" in text
        assert f"token={len(second_key)}" in text
        assert API_KEY not in text
        assert second_key not in text
    finally:
        _stop_cli(process)
        stderr = b"" if process.stderr is None else process.stderr.read()
        assert API_KEY not in stderr.decode()
        assert second_key not in stderr.decode()


def test_subprocess_injects_env_and_keeps_stdout_clean(tmp_path: Path) -> None:
    keyring_file = tmp_path / "keyring.json"
    _seed_file_keyring(keyring_file, API_KEY)
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "fastmcp_apikey_oauth.cli",
            "stdio",
            "--env-var",
            ENV_VAR,
            "--service",
            SERVICE,
            "--no-browser",
            "--",
            *_fake_mcp_command(),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_subprocess_env(keyring_file),
        cwd=Path.cwd(),
    )
    try:
        _handshake_cli(process)
        _send_cli(
            process,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "lookup_item", "arguments": {}}},
        )
        called = _read_until_cli_id(process, 2, timeout=5)
        text = called["result"]["content"][0]["text"]
        assert f"key={len(API_KEY)}" in text
        assert API_KEY not in json.dumps(called)
        stdout_preview = json.dumps(called)
        assert "Opening" not in stdout_preview
        assert "API key stored" not in stdout_preview
    finally:
        _stop_cli(process)
        stderr = b"" if process.stderr is None else process.stderr.read()
        assert API_KEY not in stderr.decode()


def test_subprocess_cache_miss_serves_connect_form(tmp_path: Path) -> None:
    keyring_file = tmp_path / "keyring.json"
    env = _subprocess_env(keyring_file)
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "fastmcp_apikey_oauth.cli",
            "stdio",
            "--env-var",
            ENV_VAR,
            "--service",
            SERVICE,
            "--no-browser",
            "--timeout",
            "15",
            "--",
            *_fake_mcp_command(),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=Path.cwd(),
    )
    url = _wait_for_connect_url(process)
    with httpx.Client(timeout=5) as client:
        page = client.get(url)
        assert page.status_code == 200
        csrf = page.cookies["apikey_oauth_csrf"]
        bad = client.post(url, data={"csrf_token": "nope", "api_key": API_KEY})
        assert bad.status_code == 400
        probed = client.post(url, data={"csrf_token": csrf, "step": "key", "api_key": API_KEY})
        assert probed.status_code == 200
        assert "Choose tool permissions" in probed.text
        assert API_KEY not in probed.text
        saved = client.post(url, data={"csrf_token": csrf, "step": "permissions", "tool": "lookup_item"})
        assert saved.status_code == 200
        assert STDIO_CONNECTED in saved.text
    stdout, stderr = process.communicate(input=_proxy_session(call_remove=True), timeout=15)
    assert process.returncode == 0
    text = stdout.decode()
    assert "lookup_item" in text
    assert "remove_item" not in text
    assert "mystery_action" not in text
    assert "called:lookup_item:" in text
    assert "called:remove_item:" not in text
    assert "not permitted" in text
    assert API_KEY not in text
    stored = json.loads(keyring_file.read_text(encoding="utf-8"))
    assert stored[f"{KEYRING_SERVICE}\0{_username()}"] == API_KEY
    assert API_KEY not in stderr.decode()


def test_probe_failure_is_redacted_and_can_be_retried(memory_keyring: MemoryKeyring) -> None:
    ready = threading.Event()
    errors: list[BaseException] = []
    captured = _StderrCapture()

    def run_prompt() -> None:
        try:
            prompt_for_api_key(
                service_name=SERVICE,
                env_var=ENV_VAR,
                command=[sys.executable, "-c", "raise SystemExit(3)"],
                timeout=3,
                open_browser=False,
                stderr=captured,  # type: ignore[arg-type]
                on_listen=lambda _port: ready.set(),
            )
        except BaseException as exc:
            errors.append(exc)

    thread = threading.Thread(target=run_prompt)
    thread.start()
    assert ready.wait(5)
    url = _opening_connect_url(captured.text())
    with httpx.Client(timeout=5) as client:
        page = client.get(url)
        csrf = page.cookies["apikey_oauth_csrf"]
        failed = client.post(url, data={"csrf_token": csrf, "step": "key", "api_key": API_KEY})
        assert failed.status_code == 400
        assert PROBE_FAILED in failed.text
        assert API_KEY not in failed.text
        assert memory_keyring.get_password(KEYRING_SERVICE, _username()) is None
    thread.join(6)
    assert errors
    assert memory_keyring.get_password(KEYRING_SERVICE, _username()) is None


def test_key_status_and_delete_accept_repeated_env_vars(
    memory_keyring: MemoryKeyring,
    capsys: pytest.CaptureFixture[str],
) -> None:
    second = "DEMO_TOKEN"
    second_key = "sk-stdio-SECOND-UNIQUE-TOKEN-9aa1"
    policy = ToolPermissionPolicy(
        allow_read=True,
        allow_write=False,
        tools={"lookup_item": True, "remove_item": False, "mystery_action": False},
        known=("lookup_item", "remove_item", "mystery_action"),
    )
    _store(memory_keyring)
    memory_keyring.set_password(KEYRING_SERVICE, _username(env_var=second), second_key)
    memory_keyring.set_password(KEYRING_SERVICE, permissions_username(SERVICE), policy.to_json())
    code = main(
        ["key", "status", "--env-var", ENV_VAR, "--env-var", second, "--service", SERVICE],
    )
    captured = capsys.readouterr()
    assert code == 0
    assert f"API key stored for {SERVICE} ({ENV_VAR})." in captured.out
    assert f"API key stored for {SERVICE} ({second})." in captured.out
    assert "1 of 3 tools allowed (lookup_item)" in captured.out
    assert API_KEY not in captured.out
    assert second_key not in captured.out
    deleted = main(
        ["key", "delete", "--env-var", ENV_VAR, "--env-var", second, "--service", SERVICE],
    )
    captured = capsys.readouterr()
    assert deleted == 0
    assert memory_keyring.get_password(KEYRING_SERVICE, _username()) is None
    assert memory_keyring.get_password(KEYRING_SERVICE, _username(env_var=second)) is None
    assert memory_keyring.get_password(KEYRING_SERVICE, permissions_username(SERVICE)) is None
    assert "Deleted tool permission policy" in captured.out
    assert API_KEY not in captured.out


def test_prompt_update_keeps_the_key_and_prechecks_saved_permissions(memory_keyring: MemoryKeyring) -> None:
    _store(memory_keyring)
    _store_policy(memory_keyring, lookup=False, remove=True)
    saved = _run_update_form(
        memory_keyring,
        step_key={"csrf_token": None, "keep_api_key": "yes", "api_key": ""},
        enabled=["remove_item"],
        allow_keep=True,
    )
    assert saved["kept"] == API_KEY
    policy = ToolPermissionPolicy.from_json(memory_keyring.get_password(KEYRING_SERVICE, permissions_username(SERVICE)))
    assert policy is not None
    assert not policy.allows("lookup_item")
    assert policy.allows("remove_item")
    assert API_KEY not in saved["pages"]
    assert "Keep stored API key" in saved["pages"]
    assert _input_checked(saved["permissions_html"], "remove_item")
    assert not _input_checked(saved["permissions_html"], "lookup_item")


def test_prompt_update_replaces_the_key_and_permissions(memory_keyring: MemoryKeyring) -> None:
    _store(memory_keyring)
    _store_policy(memory_keyring, lookup=True, remove=False)
    saved = _run_update_form(
        memory_keyring,
        step_key={"keep_api_key": "yes", "api_key": NEW_KEY},
        enabled=["lookup_item", "remove_item"],
        allow_keep=True,
    )
    assert memory_keyring.get_password(KEYRING_SERVICE, _username()) == NEW_KEY
    policy = ToolPermissionPolicy.from_json(memory_keyring.get_password(KEYRING_SERVICE, permissions_username(SERVICE)))
    assert policy is not None
    assert policy.allows("lookup_item")
    assert policy.allows("remove_item")
    assert NEW_KEY not in saved["pages"]
    assert API_KEY not in saved["pages"]


def test_permissions_only_skips_the_key_form(memory_keyring: MemoryKeyring) -> None:
    _store(memory_keyring)
    _store_policy(memory_keyring, lookup=True, remove=False)
    saved = _run_update_form(
        memory_keyring,
        step_key=None,
        enabled=["lookup_item", "mystery_action"],
        allow_keep=False,
        permissions_only=True,
    )
    assert 'type="password"' not in saved["first_html"]
    assert "Choose tool permissions" in saved["first_html"]
    assert _input_checked(saved["first_html"], "lookup_item")
    assert not _input_checked(saved["first_html"], "remove_item")
    assert memory_keyring.get_password(KEYRING_SERVICE, _username()) == API_KEY
    policy = ToolPermissionPolicy.from_json(memory_keyring.get_password(KEYRING_SERVICE, permissions_username(SERVICE)))
    assert policy is not None
    assert policy.allows("mystery_action")
    assert not policy.allows("remove_item")


def test_permissions_only_errors_when_the_key_is_missing(
    memory_keyring: MemoryKeyring,
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = main(
        [
            "key",
            "update",
            "--permissions-only",
            "--env-var",
            ENV_VAR,
            "--service",
            SERVICE,
            "--no-browser",
            "--",
            *_fake_mcp_command(),
        ]
    )
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    assert "No API key stored" in captured.err
    assert memory_keyring.get_password(KEYRING_SERVICE, _username()) is None


def test_update_probe_failure_keeps_the_stored_key(memory_keyring: MemoryKeyring) -> None:
    _store(memory_keyring)
    _store_policy(memory_keyring, lookup=True, remove=False)
    stderr_lines: list[str] = []

    class _Stderr:
        def write(self, text: str) -> int:
            stderr_lines.append(text)
            return len(text)

        def flush(self) -> None:
            return None

    ready = threading.Event()
    errors: list[BaseException] = []

    def run() -> None:
        try:
            from fastmcp_apikey_oauth.stdio import prompt_for_stdio_connect

            prompt_for_stdio_connect(
                service_name=SERVICE,
                env_var=ENV_VAR,
                command=[
                    sys.executable,
                    "-c",
                    "import os,sys; sys.stderr.write(os.environ.get('DEMO_API_KEY','')); raise SystemExit(3)",
                ],
                timeout=3,
                open_browser=False,
                stderr=_Stderr(),  # type: ignore[arg-type]
                on_listen=lambda _port: ready.set(),
                existing_secrets={ENV_VAR: API_KEY},
                allow_keep=True,
            )
        except BaseException as exc:
            errors.append(exc)

    thread = threading.Thread(target=run)
    thread.start()
    assert ready.wait(5)
    url = _opening_connect_url("".join(stderr_lines))
    with httpx.Client(timeout=5) as client:
        page = client.get(url)
        csrf = page.cookies["apikey_oauth_csrf"]
        failed = client.post(
            url,
            data={"csrf_token": csrf, "step": "key", "api_key": NEW_KEY, "keep_api_key": "yes"},
        )
        assert failed.status_code == 400
        assert PROBE_FAILED in failed.text
        assert NEW_KEY not in failed.text
        assert API_KEY not in failed.text
    thread.join(6)
    assert errors
    assert memory_keyring.get_password(KEYRING_SERVICE, _username()) == API_KEY
    leaked = "".join(stderr_lines)
    assert API_KEY not in leaked
    assert NEW_KEY not in leaked


def test_reset_prechecks_the_saved_permission_policy(memory_keyring: MemoryKeyring) -> None:
    _store(memory_keyring)
    _store_policy(memory_keyring, lookup=False, remove=True)
    saved = _run_update_form(
        memory_keyring,
        step_key={"api_key": NEW_KEY},
        enabled=["remove_item"],
        allow_keep=False,
        existing_policy=True,
    )
    assert _input_checked(saved["permissions_html"], "remove_item")
    assert not _input_checked(saved["permissions_html"], "lookup_item")
    assert "Your saved choices are already checked" in saved["permissions_html"]
    assert memory_keyring.get_password(KEYRING_SERVICE, _username()) == NEW_KEY
    assert NEW_KEY not in saved["pages"]


def test_key_update_cli_exits_without_running_the_server(tmp_path: Path) -> None:
    keyring_file = tmp_path / "keyring.json"
    _seed_file_keyring(keyring_file, API_KEY)
    policy = ToolPermissionPolicy(
        allow_read=True,
        allow_write=False,
        tools={"lookup_item": True, "remove_item": False, "mystery_action": False},
        known=("lookup_item", "remove_item", "mystery_action"),
    )
    stored = json.loads(keyring_file.read_text(encoding="utf-8"))
    stored[f"{KEYRING_SERVICE}\0{permissions_username(SERVICE)}"] = policy.to_json()
    keyring_file.write_text(json.dumps(stored), encoding="utf-8")
    process = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "fastmcp_apikey_oauth.cli",
            "key",
            "update",
            "--env-var",
            ENV_VAR,
            "--env-var",
            "DEMO_TOKEN",
            "--service",
            SERVICE,
            "--no-browser",
            "--timeout",
            "15",
            "--",
            *_fake_mcp_command(),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_subprocess_env(keyring_file),
    )
    url = _wait_for_connect_url(process)
    with httpx.Client(timeout=5) as client:
        page = client.get(url)
        assert "Update an API key" in page.text
        assert "Keep stored API key" in page.text
        assert API_KEY not in page.text
        csrf = page.cookies["apikey_oauth_csrf"]
        probed = client.post(
            url,
            data={
                "csrf_token": csrf,
                "step": "key",
                "api_key": NEW_KEY,
                "api_key__DEMO_TOKEN": "second-token-value",
            },
        )
        assert probed.status_code == 200
        assert _input_checked(probed.text, "lookup_item")
        assert not _input_checked(probed.text, "remove_item")
        assert NEW_KEY not in probed.text
        saved = client.post(
            url,
            data={"csrf_token": csrf, "step": "permissions", "tool": ["lookup_item", "remove_item"]},
        )
        assert saved.status_code == 200
        assert STDIO_CONNECTED in saved.text
    stdout, stderr = process.communicate(timeout=15)
    assert process.returncode == 0
    assert stdout == b""
    text = stderr.decode()
    assert API_KEY not in text
    assert NEW_KEY not in text
    assert "second-token-value" not in text
    stored = json.loads(keyring_file.read_text(encoding="utf-8"))
    assert stored[f"{KEYRING_SERVICE}\0{_username()}"] == NEW_KEY
    assert stored[f"{KEYRING_SERVICE}\0{_username(env_var='DEMO_TOKEN')}"] == "second-token-value"
    assert "remove_item" in stored[f"{KEYRING_SERVICE}\0{permissions_username(SERVICE)}"]


def _store_policy(backend: MemoryKeyring, *, lookup: bool, remove: bool) -> None:
    policy = ToolPermissionPolicy(
        allow_read=lookup,
        allow_write=remove,
        tools={"lookup_item": lookup, "remove_item": remove, "mystery_action": False},
        known=("lookup_item", "remove_item", "mystery_action"),
    )
    backend.set_password(KEYRING_SERVICE, permissions_username(SERVICE), policy.to_json())


def _input_checked(html: str, name: str) -> bool:
    return "checked" in html.split(f'value="{name}"', 1)[1].split(">", 1)[0]


def _run_update_form(
    backend: MemoryKeyring,
    *,
    step_key: dict[str, str] | None,
    enabled: list[str],
    allow_keep: bool,
    permissions_only: bool = False,
    existing_policy: bool = True,
) -> dict[str, str]:
    from fastmcp_apikey_oauth.stdio import prompt_for_stdio_connect

    ready = threading.Event()
    errors: list[BaseException] = []
    captured = _StderrCapture()
    policy = ToolPermissionPolicy.from_json(backend.get_password(KEYRING_SERVICE, permissions_username(SERVICE)))
    stored = backend.get_password(KEYRING_SERVICE, _username())

    def run() -> None:
        try:
            prompt_for_stdio_connect(
                service_name=SERVICE,
                env_var=ENV_VAR,
                command=_fake_mcp_command(),
                timeout=10,
                open_browser=False,
                stderr=captured,  # type: ignore[arg-type]
                on_listen=lambda _port: ready.set(),
                existing_secrets={ENV_VAR: stored} if stored else None,
                existing_policy=policy if existing_policy else None,
                permissions_only=permissions_only,
                allow_keep=allow_keep,
            )
        except BaseException as exc:
            errors.append(exc)

    thread = threading.Thread(target=run)
    thread.start()
    assert ready.wait(5)
    url = _opening_connect_url(captured.text())
    pages: list[str] = []
    permissions_html = ""
    first_html = ""
    with httpx.Client(timeout=5) as client:
        page = client.get(url)
        first_html = page.text
        pages.append(page.text)
        csrf = page.cookies["apikey_oauth_csrf"]
        if step_key is not None:
            payload = {"csrf_token": csrf, "step": "key"}
            payload.update({key: value for key, value in step_key.items() if value is not None})
            probed = client.post(url, data=payload)
            assert probed.status_code == 200, probed.text
            pages.append(probed.text)
            permissions_html = probed.text
        else:
            permissions_html = page.text
        saved = client.post(url, data={"csrf_token": csrf, "step": "permissions", "tool": enabled})
        assert saved.status_code == 200, saved.text
        pages.append(saved.text)
    thread.join(5)
    assert not errors, errors
    assert not thread.is_alive()
    return {
        "pages": "\n".join(pages),
        "permissions_html": permissions_html,
        "first_html": first_html,
        "kept": backend.get_password(KEYRING_SERVICE, _username()) or "",
    }


def test_probe_and_proxy_round_trip() -> None:
    command = _fake_mcp_command()
    tools = probe_stdio_tools(command, {ENV_VAR: API_KEY}, timeout=5)
    assert [tool.name for tool in tools] == ["lookup_item", "remove_item", "mystery_action"]
    assert [tool.category for tool in tools] == ["read", "write", "write"]
    try:
        probe_stdio_tools([sys.executable, "-c", "raise SystemExit(2)"], {ENV_VAR: API_KEY}, timeout=3)
    except StdioProbeError:
        pass
    else:
        raise AssertionError("probe should fail when the child exits")
    policy = ToolPermissionPolicy(
        allow_read=True,
        allow_write=False,
        tools={"lookup_item": True, "remove_item": False, "mystery_action": False},
        known=("lookup_item", "remove_item", "mystery_action"),
    )
    stdout = BytesIO()
    code = run_permission_proxy(
        command,
        {ENV_VAR: API_KEY, "DEMO_TOKEN": "second-secret"},
        policy,
        client_stdin=BytesIO(_proxy_session(call_remove=True)),
        client_stdout=stdout,
    )
    assert code == 0
    text = stdout.getvalue().decode()
    assert "called:lookup_item:key=" in text
    assert f"key={len(API_KEY)}" in text
    assert "called:remove_item:" not in text
    assert "not permitted" in text
    assert API_KEY not in text
    assert "second-secret" not in text


def _handshake_cli(process: subprocess.Popen[bytes]) -> None:
    _send_cli(
        process,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "0"},
            },
        },
    )
    reply = _read_until_cli_id(process, 1, timeout=5)
    assert "result" in reply
    _send_cli(process, {"jsonrpc": "2.0", "method": "notifications/initialized"})


def _send_cli(process: subprocess.Popen[bytes], message: dict[str, object]) -> None:
    assert process.stdin is not None
    process.stdin.write(json.dumps(message).encode() + b"\n")
    process.stdin.flush()


def _read_cli(process: subprocess.Popen[bytes], timeout: float) -> dict[str, object]:
    assert process.stdout is not None
    box: dict[str, bytes] = {}

    def _reader() -> None:
        line = process.stdout.readline() if process.stdout is not None else b""
        box["line"] = line

    thread = threading.Thread(target=_reader, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise AssertionError("timed out waiting for a JSON-RPC frame")
    line = box.get("line", b"")
    if not line:
        stderr = b"" if process.stderr is None else process.stderr.read()
        raise AssertionError(f"stdio closed stdout: {stderr.decode()}")
    loaded = json.loads(line.decode())
    assert isinstance(loaded, dict)
    return loaded


def _read_until_cli_id(process: subprocess.Popen[bytes], msg_id: int, timeout: float) -> dict[str, object]:
    deadline = time.time() + timeout
    while time.time() < deadline:
        message = _read_cli(process, timeout=max(0.1, deadline - time.time()))
        if message.get("id") == msg_id:
            return message
    raise AssertionError(f"did not receive JSON-RPC id {msg_id}")


def _stop_cli(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    if process.stdin is not None:
        try:
            process.stdin.close()
        except Exception:
            pass
        process.stdin = None
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)
