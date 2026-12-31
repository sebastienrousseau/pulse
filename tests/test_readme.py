"""The README must not send people to a stranger's package."""

from __future__ import annotations

import re
from pathlib import Path

README = Path(__file__).resolve().parents[1] / "README.md"


def test_no_code_block_installs_pulse_from_pypi() -> None:
    blocks = re.findall(r"^```\w*\n(.*?)^```", README.read_text(encoding="utf-8"), re.M | re.S)
    installs = [line for block in blocks for line in block.splitlines() if "pip install" in line]
    assert installs, "the README says how to install pulse"
    assert [line for line in installs if re.search(r"install\s+[\"']?pulse\b", line)] == []
