import json
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from maintenance_man.blood import BloodError, locked_release, scan_blood
from maintenance_man.models.scan import SemverTier, UpdateFinding
from tests.support.projects import blood_lock

_NO_ADVISORIES = "Blood has published no security advisories"
_LOCK = blood_lock("0.0.22")


def _published(release: str, advisories: list[dict[str, str]]):
    def fetch(url: str) -> bytes:
        if url.startswith("https://api.github.com/"):
            return json.dumps(advisories).encode()
        return json.dumps({"schema": 1, "release": {"version": release}}).encode()

    return fetch


def _write_lock(project: Path, text: str) -> None:
    (project / "package.lock").write_text(text, encoding="utf-8")


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        pytest.param(None, "No such file", id="missing"),
        pytest.param("Lock {\n  deps: []\n}\n", "one Blood release", id="empty"),
        pytest.param(
            _LOCK.replace("refs/tags/v0.0.22", "refs/heads/dev"),
            "one Blood release",
            id="branch",
        ),
        pytest.param(
            _LOCK + 'ref: "refs/heads/dev"\n', "one Blood release", id="mixed-refs"
        ),
        pytest.param(
            _LOCK + 'commit: "abc"\n', "one Blood release", id="mixed-commits"
        ),
        pytest.param(
            _LOCK.replace("anomalyco/blood.git", "someone/lib.git", 1),
            "https://github.com/someone/lib.git",
            id="other-repository",
        ),
    ],
)
def test_given_unsupported_lock_when_release_read_then_refused_with_reason(
    tmp_path: Path, text: str | None, reason: str
) -> None:
    if text is not None:
        _write_lock(tmp_path, text)

    with pytest.raises(BloodError, match=reason):
        locked_release(tmp_path)


@pytest.mark.parametrize(
    ("latest", "updates", "notes"),
    [
        pytest.param("0.0.22", [], [_NO_ADVISORIES], id="current"),
        pytest.param("0.0.9", [], [_NO_ADVISORIES], id="ahead"),
        pytest.param(
            "0.0.100",
            [
                UpdateFinding(
                    pkg_name="blood",
                    installed_version="0.0.22",
                    latest_version="0.0.100",
                    semver_tier=SemverTier.PATCH,
                )
            ],
            [
                "Blood 0.0.100 release notes: "
                "https://github.com/anomalyco/blood/releases/tag/v0.0.100",
                _NO_ADVISORIES,
            ],
            id="behind",
        ),
    ],
)
def test_given_latest_release_when_scanned_then_update_and_notes_match(
    tmp_path: Path, latest: str, updates: list[UpdateFinding], notes: list[str]
) -> None:
    _write_lock(tmp_path, _LOCK)

    report = scan_blood(tmp_path, _published(latest, []))

    assert (report.updates, report.notes) == (updates, notes)


def test_given_published_advisory_when_scanned_then_note_links_to_advisories(
    tmp_path: Path,
) -> None:
    _write_lock(tmp_path, _LOCK)

    report = scan_blood(tmp_path, _published("0.0.22", [{"ghsa_id": "GHSA-1"}]))

    assert report.notes == [
        "Blood has published security advisories; check whether any affect 0.0.22: "
        "https://github.com/anomalyco/blood/security/advisories"
    ]


@pytest.mark.parametrize(
    "body",
    [
        pytest.param(b"<html>", id="not-json"),
        pytest.param(b"{}", id="missing-release"),
        pytest.param(b'{"release": {"version": "1; rm"}}', id="not-a-version"),
        pytest.param(b'{"release": {"version": "0.0.22"}}', id="not-advisories"),
    ],
)
def test_given_malformed_response_when_scanned_then_error(
    tmp_path: Path, body: bytes
) -> None:
    _write_lock(tmp_path, _LOCK)

    with pytest.raises(BloodError):
        scan_blood(tmp_path, lambda _url: body)


def test_given_no_network_when_scanned_then_error_names_the_address(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unreachable(*_: object, **__: object) -> None:
        msg = "no route"
        raise urllib.error.URLError(msg)

    monkeypatch.setattr(urllib.request, "urlopen", unreachable)
    _write_lock(tmp_path, _LOCK)

    with pytest.raises(BloodError, match=r"anoma\.ly.*no route"):
        scan_blood(tmp_path)
