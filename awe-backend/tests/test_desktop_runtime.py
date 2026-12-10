import json
import os
from pathlib import Path
import socket
import subprocess
import sys

from pydantic import ValidationError
import pytest

from awe_backend.config import Settings
from awe_backend.desktop_runtime import desktop_listener, DesktopPortUnavailable
from awe_backend.mcp import cli


def test_desktop_listener_keeps_its_configured_port_across_restarts():
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
    for _ in range(2):
        with desktop_listener(port) as listener:
            assert listener.getsockname() == ('127.0.0.1', port)
            listener.listen()
            with socket.create_connection(('127.0.0.1', port), timeout=2) as client:
                connection, _ = listener.accept()
                with connection:
                    connection.sendall(b'ready')
                assert client.recv(5) == b'ready'
                assert client.recv(1) == b''


def test_occupied_port_fails_without_fallback_and_reports_startup_error(tmp_path):
    with socket.socket() as blocker:
        blocker.bind(('127.0.0.1', 0))
        blocker.listen()
        port = blocker.getsockname()[1]
        with pytest.raises(DesktopPortUnavailable, match=f'127.0.0.1:{port}'):
            with desktop_listener(port):
                pytest.fail('An occupied port must not select an alternative')
        root = Path(__file__).resolve().parents[2]
        result = subprocess.run(
            [sys.executable, '-m', 'awe_backend.desktop_runtime'],
            env={**os.environ, 'AWE_DESKTOP_PORT': str(port), 'AWE_WORKSPACE_DIR': str(tmp_path),
                 'PYTHONPATH': os.pathsep.join([str(root / 'awe-backend'), str(root / 'src')])},
            capture_output=True, text=True, timeout=20,
        )
        assert result.returncode == 1
        event = json.loads(result.stdout)
        assert event['event'] == 'startup_error'
        assert f'127.0.0.1:{port}' in event['message']
        assert 'AWE_DESKTOP_PORT' in event['message']
        assert 'will not switch ports automatically' in event['message']
        # Startup did not take over the occupied socket or start any services.
        assert not list(tmp_path.iterdir())
        with socket.create_connection(('127.0.0.1', port), timeout=2):
            pass


def test_desktop_port_configuration_rejects_dynamic_or_invalid_ports(monkeypatch):
    monkeypatch.delenv('AWE_DESKTOP_PORT', raising=False)
    assert Settings().desktop_port == 33153
    monkeypatch.setenv('AWE_DESKTOP_PORT', '33154')
    assert Settings().desktop_port == 33154
    for port in (0, -1, 65536):
        with pytest.raises(ValidationError):
            Settings(desktop_port=port)


@pytest.mark.parametrize('configured_url', [None, 'http://127.0.0.1:33154/api/v1/mcp'])
def test_stdio_cli_targets_stable_default_or_explicit_endpoint(monkeypatch, configured_url):
    monkeypatch.delenv('AWE_MCP_URL', raising=False)
    if configured_url:
        monkeypatch.setenv('AWE_MCP_URL', configured_url)
    monkeypatch.setattr(sys, 'argv', ['awe-mcp', 'stdio'])
    captured = []

    async def capture(args):
        captured.append(args.url)

    monkeypatch.setattr(cli, 'run', capture)
    cli.main()
    assert captured == [configured_url or 'http://127.0.0.1:33153/api/v1/mcp']
