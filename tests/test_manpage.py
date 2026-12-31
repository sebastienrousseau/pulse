"""The manual page is written by hand; it must say what ``pulse --help`` says."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from typer.testing import CliRunner

from pulse import __version__
from pulse.cli import app

PAGE = Path(__file__).resolve().parents[1] / "man" / "pulse.1"
OPTION = re.compile(r"(?<![\w-])--?[a-z][a-z-]*")
SECTIONS = [
    "NAME",
    "SYNOPSIS",
    "DESCRIPTION",
    "OPTIONS",
    "COMMANDS",
    "EXIT STATUS",
    "ENVIRONMENT",
    "FILES",
    "EXAMPLES",
    "REPORTING BUGS",
    "SEE ALSO",
]


def _help(*args: str) -> str:
    """What ``--help`` prints, without colours."""
    result = CliRunner().invoke(app, [*args, "--help"], env={"COLUMNS": "200"})
    assert result.exit_code == 0
    return re.sub(r"\x1b\[[0-9;]*m", "", result.stdout)


def _options(usage: str) -> set[str]:
    """The options of a help text: the first words of each line of the table."""
    found: set[str] = set()
    for row in re.findall(r"^│ +(-.*)$", usage, re.MULTILINE):
        names = re.match(r"(?:--?[a-z][a-z-]*\s+)+", row)
        assert names is not None, row
        found |= set(OPTION.findall(names[0]))
    return found


def _offered() -> dict[str, set[str]]:
    """Command -> its options, as the program lists them ("" is pulse itself)."""
    usage = _help()
    commands = re.findall(r"^│ ([a-z][a-z-]*) ", usage, re.MULTILINE)
    return {"": _options(usage), **{name: _options(_help(name)) for name in commands}}


def _documented() -> dict[str, set[str]]:
    """Command -> its options, as the page lists them."""
    text = PAGE.read_text(encoding="utf-8").replace("\\-", "-")
    sections = dict(re.findall(r"^\.SH (.+)\n((?:(?!\.SH ).*\n)*)", text, re.MULTILINE))
    parts = {"": sections["OPTIONS"]}
    for block in sections["COMMANDS"].split(".SS pulse ")[1:]:
        parts[re.split(r"\s", block)[0]] = block
    found = {}
    for name, body in parts.items():
        entries = " ".join(re.findall(r"^\.TP\n(.*)$", body, re.MULTILINE))
        found[name] = set(OPTION.findall(re.sub(r"\\f[BIR]", " ", entries)))
    return found


def test_the_page_and_the_help_have_the_same_commands_and_options() -> None:
    offered = _offered()
    assert set(offered) == {"", "scan", "repo", "dashboard", "init", "status"}
    assert {"-m", "--markdown", "--help"} <= offered["scan"]
    assert _documented() == offered


def test_the_page_has_every_section_in_order() -> None:
    found = re.findall(r"^\.SH (.+)$", PAGE.read_text(encoding="utf-8"), re.MULTILINE)
    assert [name for name in found if name in SECTIONS] == SECTIONS


def test_the_page_names_the_version() -> None:
    title = re.search(r"^\.TH .*$", PAGE.read_text(encoding="utf-8"), re.MULTILINE)
    assert title is not None
    assert f'"pulse {__version__}"' in title[0]


@pytest.mark.parametrize("option", ["--version", "--help"])
def test_version_and_help_print_to_stdout_and_end_well(option: str) -> None:
    result = CliRunner().invoke(app, [option])
    assert (result.exit_code, result.stderr) == (0, "")
    assert result.stdout.strip()
