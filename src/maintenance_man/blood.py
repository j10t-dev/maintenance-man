"""Blood projects: the release a project is locked to, what Blood has published since,
and the installed compiler. One release covers the compiler and Blood's packages."""

import http.client
import re
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, NamedTuple

from packaging.version import Version
from pydantic import BaseModel, StringConstraints, TypeAdapter, ValidationError

from maintenance_man.models.config import ProjectConfig
from maintenance_man.models.scan import UpdateFinding, classify_semver
from maintenance_man.process import run_captured

type Fetch = Callable[[str], bytes]


class BloodError(Exception):
    """A Blood lock, published release or compiler could not be read or updated."""


class BloodReport(NamedTuple):
    updates: list[UpdateFinding]
    notes: list[str]


def scan_blood(project_path: Path, fetch: Fetch | None = None) -> BloodReport:
    """Compare the project's locked release with Blood's latest, and say whether Blood
    has published security advisories. Raises BloodError when the lock is unsupported
    or a lookup fails."""
    fetch = fetch or _fetch
    locked = locked_release(project_path)
    latest = _latest_release(fetch)
    updates: list[UpdateFinding] = []
    notes: list[str] = []
    if Version(latest) > Version(locked):
        updates.append(
            UpdateFinding(
                pkg_name="blood",
                installed_version=locked,
                latest_version=latest,
                semver_tier=classify_semver(locked, latest),
            )
        )
        notes.append(
            f"Blood {latest} release notes: {_REPOSITORY}/releases/tag/v{latest}"
        )
    if _has_advisories(fetch):
        notes.append(
            f"Blood has published security advisories; check whether any affect "
            f"{locked}: {_REPOSITORY}/security/advisories"
        )
    else:
        notes.append("Blood has published no security advisories")
    return BloodReport(updates, notes)


def locked_release(project_path: Path) -> str:
    """The release every package in package.lock comes from, as X.Y.Z. Raises
    BloodError when the file is unreadable, locks a package from outside Blood's own
    repository, or does not hold exactly one tagged release at one commit."""
    lock = project_path / "package.lock"
    try:
        text = lock.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        msg = f"Cannot read {lock}: {exc}"
        raise BloodError(msg) from exc
    if foreign := _locked_values("url", text) - {f"{_REPOSITORY}.git"}:
        msg = (
            f"{lock} locks packages from {', '.join(sorted(foreign))}; "
            "mm supports only Blood's own packages"
        )
        raise BloodError(msg)
    refs = _locked_values("ref", text)
    match = _RELEASE_REF.fullmatch(refs.pop()) if len(refs) == 1 else None
    if match is None or len(_locked_values("commit", text)) != 1:
        msg = f"{lock} does not lock Blood packages from exactly one Blood release"
        raise BloodError(msg)
    return match["release"]


def unreached_release_reason(project_path: Path, release: str) -> str | None:
    """Why package.lock is not at *release* or a newer one, or None when it is."""
    try:
        locked = locked_release(project_path)
    except BloodError as exc:
        return str(exc)
    if Version(locked) >= Version(release):
        return None
    return (
        f"package.lock is at Blood {locked}, not {release}. Run "
        f"BLOOD_TOOLCHAIN={release} blood pkg update"
    )


def command_env(
    project: ProjectConfig, *, error: type[Exception] = BloodError
) -> dict[str, str]:
    """The variables that make a project's own commands run with the Blood release in
    its lock; empty for other managers. Raises *error* when the lock is unsupported."""
    if project.package_manager != "blood":
        return {}
    try:
        return {"BLOOD_TOOLCHAIN": locked_release(project.path)}
    except BloodError as exc:
        raise error(str(exc)) from exc


def update_installed_compiler(project_path: Path) -> None:
    """Install the latest Blood and make it the default. Raises BloodError."""
    run_captured(
        ["blood", "update"],
        project_path,
        timeout=300,
        label="blood update",
        error=BloodError,
    )


def _locked_values(field: str, lock_text: str) -> set[str]:
    return set(re.findall(rf'^\s*{field}: "([^"]*)"$', lock_text, re.MULTILINE))


def _latest_release(fetch: Fetch) -> str:
    try:
        return _Feed.model_validate_json(fetch(_RELEASE_FEED)).release.version
    except ValidationError as exc:
        msg = f"Unexpected response from {_RELEASE_FEED}: {exc}"
        raise BloodError(msg) from exc


def _has_advisories(fetch: Fetch) -> bool:
    try:
        return bool(_ADVISORIES.validate_json(fetch(_ADVISORY_API)))
    except ValidationError as exc:
        msg = f"Unexpected response from {_ADVISORY_API}: {exc}"
        raise BloodError(msg) from exc


def _fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "maintenance-man"})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.read()
    except (OSError, http.client.HTTPException) as exc:
        msg = f"Cannot read {url}: {exc}"
        raise BloodError(msg) from exc


class _Release(BaseModel):
    version: Annotated[str, StringConstraints(pattern=r"^\d+\.\d+\.\d+$")]


class _Feed(BaseModel):
    release: _Release


_ADVISORIES = TypeAdapter(list[dict[str, object]])
_REPOSITORY = "https://github.com/anomalyco/blood"
_RELEASE_FEED = "https://anoma.ly/release/blood/cli/stable.json"
_ADVISORY_API = "https://api.github.com/repos/anomalyco/blood/security-advisories"
_RELEASE_REF = re.compile(r"refs/tags/v(?P<release>\d+\.\d+\.\d+)")
