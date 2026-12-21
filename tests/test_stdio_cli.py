from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path

import httpx
import keyring
import pytest
from keyring.backend import KeyringBackend
from keyring.backends.fail import Keyring as FailKeyring
from keyring.errors import PasswordDeleteError

from fastmcp_apikey_oauth.cli import main
from fastmcp_apikey_oauth.form import STDIO_CONNECTED, STDIO_KEYCHAIN_NOTICE
from fastmcp_apikey_oauth.keychain import KEYRING_SERVICE, credential_username
from fastmcp_apikey_oauth.stdio import command_slug, prompt_for_api_key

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


def _child_env_printer(exit_code: int = 0) -> list[str]:
    code = f"import os,sys;sys.stdout.write(os.environ[{ENV_VAR!r}]);sys.stdout.flush();raise SystemExit({exit_code})"
    return [sys.executable, "-c", code]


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
    port_box: dict[str, int] = {}
    ready = threading.Event()
    outcome: dict[str, str] = {}

    def on_listen(port: int) -> None:
        port_box["port"] = port
        ready.set()

    def run_prompt() -> None:
        outcome["key"] = prompt_for_api_key(
            service_name=SERVICE,
            env_var=ENV_VAR,
            command=["npx", "-y", "firecrawl-mcp"],
            timeout=10,
            open_browser=False,
            on_listen=on_listen,
        )

    thread = threading.Thread(target=run_prompt)
    thread.start()
    assert ready.wait(5)
    port = port_box["port"]
    base = f"http://127.0.0.1:{port}"
    with httpx.Client(base_url=base, timeout=5) as client:
        page = client.get("/connect")
        assert page.status_code == 200
        assert page.headers["cache-control"] == "no-store"
        assert 'method="post"' in page.text
        assert 'type="password"' in page.text
        assert "Service: demo" in page.text
        assert "Command: npx -y firecrawl-mcp" in page.text
        assert f"Environment variable: {ENV_VAR}" in page.text
        assert STDIO_KEYCHAIN_NOTICE in page.text
        assert API_KEY not in page.text
        csrf = page.cookies["apikey_oauth_csrf"]
        rejected = client.post(
            "/connect",
            data={"csrf_token": "wrong-token", "api_key": API_KEY},
        )
        assert rejected.status_code == 400
        assert memory_keyring.get_password(KEYRING_SERVICE, _username()) is None
        empty = client.post("/connect", data={"csrf_token": csrf, "api_key": "   "})
        assert empty.status_code == 400
        saved = client.post("/connect", data={"csrf_token": csrf, "api_key": API_KEY})
        assert saved.status_code == 200
        assert STDIO_CONNECTED in saved.text
        assert API_KEY not in saved.text
    thread.join(5)
    assert not thread.is_alive()
    assert outcome["key"] == API_KEY
    assert memory_keyring.get_password(KEYRING_SERVICE, _username()) == API_KEY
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
            sys.executable,
            "-c",
            "import os,sys; sys.stdout.write(os.environ['DEMO_API_KEY']); raise SystemExit(0)",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
        cwd=Path.cwd(),
    )
    url = _wait_for_connect_url(process)
    with httpx.Client(timeout=5) as client:
        page = client.get(url)
        csrf = page.cookies["apikey_oauth_csrf"]
        saved = client.post(url, data={"csrf_token": csrf, "api_key": NEW_KEY})
        assert saved.status_code == 200
    stdout, stderr = process.communicate(timeout=10)
    assert process.returncode == 0
    assert stdout == NEW_KEY.encode()
    stored = json.loads(keyring_file.read_text(encoding="utf-8"))
    assert stored[f"{KEYRING_SERVICE}\0{_username()}"] == NEW_KEY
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
    child = [
        sys.executable,
        "-c",
        (
            "import os,sys;"
            f"sys.stdout.write(os.environ[{ENV_VAR!r}] + '|' + os.environ[{second_var!r}]);"
            "raise SystemExit(0)"
        ),
    ]
    completed = subprocess.run(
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
            *child,
        ],
        check=False,
        capture_output=True,
        env=_subprocess_env(keyring_file),
        cwd=Path.cwd(),
    )
    assert completed.returncode == 0
    assert completed.stdout == f"{API_KEY}|{second_key}".encode()
    stderr = completed.stderr.decode()
    assert API_KEY not in stderr
    assert second_key not in stderr


def test_subprocess_injects_env_and_keeps_stdout_clean(tmp_path: Path) -> None:
    keyring_file = tmp_path / "keyring.json"
    _seed_file_keyring(keyring_file, API_KEY)
    child = _child_env_printer(7)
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
            *child,
        ],
        check=False,
        capture_output=True,
        env=_subprocess_env(keyring_file),
        cwd=Path.cwd(),
    )
    assert completed.returncode == 7
    assert completed.stdout == API_KEY.encode()
    stderr = completed.stderr.decode()
    assert API_KEY not in stderr
    assert b"Opening" not in completed.stdout
    wrapper_markers = (b"Opening", b"API key stored", b"fastmcp-apikey-oauth")
    for marker in wrapper_markers:
        assert marker not in completed.stdout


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
            sys.executable,
            "-c",
            "import os,sys; sys.stdout.write(os.environ['DEMO_API_KEY']); raise SystemExit(0)",
        ],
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
        saved = client.post(url, data={"csrf_token": csrf, "api_key": API_KEY})
        assert saved.status_code == 200
        assert STDIO_CONNECTED in saved.text
    stdout, stderr = process.communicate(timeout=10)
    assert process.returncode == 0
    assert stdout == API_KEY.encode()
    stored = json.loads(keyring_file.read_text(encoding="utf-8"))
    assert stored[f"{KEYRING_SERVICE}\0{_username()}"] == API_KEY
    assert API_KEY not in stderr.decode()
