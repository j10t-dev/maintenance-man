"""Subprocess results and missing-tool responses for command tests."""

import os
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

from maintenance_man.process import ToolNotFoundError


def completed(
    argv: str | list[str] | tuple[str, ...] = (),
    *,
    stdout: str = "",
    stderr: str = "",
    returncode: int = 0,
) -> subprocess.CompletedProcess[str]:
    """Build a subprocess result without executing a command."""
    return subprocess.CompletedProcess(argv, returncode, stdout, stderr)


def missing_tool(tool: str) -> Callable[[str, str], Path]:
    """Return a tool lookup that fails only for the named executable."""

    def require(name: str, hint: str) -> Path:
        if name == tool:
            msg = f"{name} is not installed or not on PATH. {hint}"
            raise ToolNotFoundError(msg)
        return Path("/usr/bin") / name

    return require


def install_fake_blood(directory: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Put a `blood` on PATH that logs its selected release and arguments, and moves
    package.lock to that release on `pkg update`. Returns the log."""
    directory.mkdir()
    log = directory / "calls.txt"
    log.touch()
    blood = directory / "blood"
    blood.write_text(
        "#!/bin/sh\n"
        f'echo "${{BLOOD_TOOLCHAIN:-installed}}: $*" >> "{log}"\n'
        'if [ "$*" = "pkg update" ]; then\n'
        '  sed -i "s#refs/tags/v[0-9.]*#refs/tags/v$BLOOD_TOOLCHAIN#" package.lock\n'
        "fi\n",
        encoding="utf-8",
    )
    blood.chmod(0o755)
    monkeypatch.setenv("PATH", f"{directory}:{os.environ['PATH']}")
    return log


def refuse_new_processes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail the test when anything other than jj starts a process; scanning,
    discovery, native preparation and build_command all need one."""
    start = subprocess.Popen

    def refuse(args, *popen_args, **kwargs):
        if not (isinstance(args, list | tuple) and args and args[0] == "jj"):
            msg = f"unexpected process: {args!r}"
            raise AssertionError(msg)
        return start(args, *popen_args, **kwargs)

    monkeypatch.setattr(subprocess, "Popen", refuse)
