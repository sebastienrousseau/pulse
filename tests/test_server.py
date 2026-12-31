"""The dashboard server answers this computer and no other."""

from __future__ import annotations

import os
import re
import signal
import socket
import subprocess
import sys
import urllib.request
from collections.abc import Iterator
from pathlib import Path

import pytest

# Runs the real command. Only the scan and the browser are replaced, so no
# request leaves the computer.
PROGRAM = """
import signal, sys, webbrowser
from unittest.mock import AsyncMock, patch
from pulse.cli import app
from pulse.models import EcosystemSummary

signal.signal(signal.SIGINT, signal.default_int_handler)
with patch("pulse.cli.EcosystemMonitor") as monitor, patch.object(webbrowser, "open"):
    entered = monitor.return_value.__aenter__ = AsyncMock()
    monitor.return_value.__aexit__ = AsyncMock(return_value=None)
    entered.return_value.scan_all = AsyncMock(return_value=EcosystemSummary(organization="example"))
    app(["dashboard", "--serve", "--output", sys.argv[1], "--port", sys.argv[2]])
"""


def _start(folder: Path, port: int) -> subprocess.Popen[str]:
    return subprocess.Popen(
        [sys.executable, "-c", PROGRAM, str(folder), str(port)],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env={**os.environ, "PYTHONUNBUFFERED": "1", "COLUMNS": "200", "HOME": str(folder)},
    )


@pytest.fixture
def served(tmp_path: Path) -> Iterator[tuple[subprocess.Popen[str], int]]:
    """The running command and the port it took."""
    process = _start(tmp_path, 0)
    assert process.stdout is not None
    port = 0
    for line in process.stdout:
        found = re.search(r"http://[\w.]+:(\d+)", line)
        if found:
            port = int(found[1])
        if "Ctrl+C" in line:
            break
    yield process, port
    process.kill()
    process.wait()
    process.stdout.close()


def _listening_addresses(port: int) -> set[str]:
    """The addresses on which this port listens, as the kernel lists them."""
    found = set()
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        for row in Path(table).read_text(encoding="ascii").splitlines()[1:]:
            local, state = row.split()[1], row.split()[3]
            address, number = local.split(":")
            if state == "0A" and int(number, 16) == port:
                found.add(address)
    return found


@pytest.mark.skipif(not Path("/proc/net/tcp").exists(), reason="the socket table is Linux's")
def test_the_kernel_lists_only_the_loopback_address(
    served: tuple[subprocess.Popen[str], int],
) -> None:
    loopback = f"{int.from_bytes(socket.inet_aton('127.0.0.1'), sys.byteorder):08X}"
    assert _listening_addresses(served[1]) == {loopback}


def test_the_served_page_is_the_dashboard(served: tuple[subprocess.Popen[str], int]) -> None:
    with urllib.request.urlopen(f"http://127.0.0.1:{served[1]}/", timeout=10) as answer:
        assert b"Pulse - Ecosystem Health Dashboard" in answer.read()


def test_one_ctrl_c_stops_the_server(served: tuple[subprocess.Popen[str], int]) -> None:
    process, _ = served
    process.send_signal(signal.SIGINT)
    assert process.wait(timeout=10) == 0
    assert process.stdout is not None
    assert "Server stopped" in process.stdout.read()


def test_a_taken_port_is_named_in_one_sentence(tmp_path: Path) -> None:
    with socket.create_server(("127.0.0.1", 0)) as other:
        port = other.getsockname()[1]
        process = _start(tmp_path, port)
        said, _ = process.communicate(timeout=30)
    assert process.returncode == 1
    assert f"Cannot use port {port}" in said
    assert "Traceback" not in said
