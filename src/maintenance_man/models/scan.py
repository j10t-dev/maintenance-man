from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum, auto
from typing import Annotated, Literal

from packaging.version import InvalidVersion, Version
from pydantic import BaseModel, ConfigDict, Field

from maintenance_man.models.config import PackageManager


class Severity(StrEnum):
    """Declared from least to most severe."""

    UNKNOWN = "UNKNOWN"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        """Higher is more severe; UNKNOWN ranks lowest."""
        return list(Severity).index(self)


class SemverTier(StrEnum):
    PATCH = auto()
    MINOR = auto()
    MAJOR = auto()
    UNKNOWN = auto()


def classify_semver(installed: str, latest: str) -> SemverTier:
    """Compare two version strings and return the semver tier of the change."""
    try:
        old = Version(installed)
        new = Version(latest)
    except InvalidVersion:
        return SemverTier.UNKNOWN

    if old == new:
        return SemverTier.UNKNOWN

    match (old.major != new.major, old.minor != new.minor):
        case (True, _):
            return SemverTier.MAJOR
        case (_, True):
            return SemverTier.MINOR
        case _:
            return SemverTier.PATCH


class Workflow(StrEnum):
    UPDATE = "update"
    RESOLVE = "resolve"


WORKFLOW_BOOKMARKS: Mapping[Workflow, str] = {
    Workflow.UPDATE: "mm/update-dependencies",
    Workflow.RESOLVE: "mm/resolve-dependencies",
}


type GradleKind = Literal["library", "plugin"]
type GradleBlockKind = Literal["age", "mapping", "conflict", "stale"]
type UpdateKind = Literal["vuln", "update"]


@dataclass(slots=True)
class UpdateResult:
    """Outcome of one dependency update attempt."""

    pkg_name: str
    kind: UpdateKind
    passed: bool
    failed_phase: str | None = None


def normalise_alias(name: str) -> str:
    """Gradle treats '-', '_' and '.' as equivalent alias separators."""
    return name.replace("_", "-").replace(".", "-")


def group_key_for(kind: str, alias: str, version_ref: str | None) -> str:
    """Stable identity of the catalogue version a finding edits: the version
    reference when one exists, else the entry itself.
    """
    if version_ref is not None:
        return f"ref:{normalise_alias(version_ref)}"
    return f"{kind}:{normalise_alias(alias)}"


class GradleMember(BaseModel):
    """One catalogue alias changed by a Gradle update target."""

    kind: GradleKind
    alias: str
    coordinate: str
    installed_version: str


class GradleUpdateTarget(BaseModel):
    """An editable catalogue version and every alias that shares it."""

    version_ref: str | None = None
    members: list[GradleMember]
    target_version: str

    @property
    def group_key(self) -> str:
        """Stable identity used to group findings into one update attempt."""
        member = self.members[0]
        return group_key_for(member.kind, member.alias, self.version_ref)

    @property
    def display_name(self) -> str:
        return self.version_ref or self.members[0].coordinate


class Ready(BaseModel):
    """The flow applied and tested the change; it awaits promotion to main."""

    lifecycle: Literal["ready"] = "ready"
    flow: Workflow


class Failed(BaseModel):
    """The flow's change failed in *phase* and awaits a retry."""

    lifecycle: Literal["failed"] = "failed"
    flow: Workflow
    phase: str


class GradleBlock(BaseModel):
    """Policy state that withholds an automatic change. Not a failure."""

    lifecycle: Literal["blocked"] = "blocked"
    kind: GradleBlockKind
    reason: str


type FindingState = Annotated[
    Ready | Failed | GradleBlock, Field(discriminator="lifecycle")
]


class _FindingBase(BaseModel):
    """Fields shared by vulnerability and update findings; a pending finding has
    no state."""

    model_config = ConfigDict(extra="forbid")

    pkg_name: str
    installed_version: str
    published_date: datetime | None = None
    state: FindingState | None = None
    gradle_target: GradleUpdateTarget | None = None


class VulnFinding(_FindingBase):
    vuln_id: str
    fixed_version: str | None = None
    severity: Severity
    title: str
    description: str
    status: str
    primary_url: str | None = None
    gradle_scopes: tuple[str, ...] = ()

    @property
    def actionable(self) -> bool:
        return self.fixed_version is not None

    @property
    def target_version(self) -> str:
        """The version this finding is fixed by: the advisory fix, or the saved
        catalogue target.
        """
        if self.fixed_version is not None:
            return self.fixed_version
        if self.gradle_target is not None:
            return self.gradle_target.target_version
        msg = "No fixed version available"
        raise ValueError(msg)

    @property
    def detail(self) -> str:
        return self.vuln_id


class SecretFinding(BaseModel):
    file: str
    rule_id: str
    title: str
    severity: Severity


class PackageStatus(StrEnum):
    """Index-assigned warnings about a whole package (PEP 792)."""

    ARCHIVED = auto()
    DEPRECATED = auto()
    QUARANTINED = auto()


class PackageStatusFinding(BaseModel):
    """A dependency whose package index marks it unmaintained or unsafe."""

    pkg_name: str
    status: PackageStatus
    reason: str | None = None


class UpdateFinding(_FindingBase):
    latest_version: str
    semver_tier: SemverTier

    @property
    def target_version(self) -> str:
        return self.latest_version

    @property
    def detail(self) -> str:
        return self.semver_tier.value


class ScanResult(BaseModel):
    """The last explicit scan's findings and their pending lifecycle;
    resolve_repair_base holds the resolve tip a committed repair sits on until
    that repair is saved as Ready. notes are facts to show with the findings."""

    model_config = ConfigDict(extra="forbid")

    project_name: str
    package_manager: PackageManager
    scanned_at: datetime
    vulnerabilities: list[VulnFinding] = []
    secrets: list[SecretFinding] = []
    updates: list[UpdateFinding] = []
    package_statuses: list[PackageStatusFinding] = []
    notes: list[str] = []
    resolve_repair_base: str | None = None

    @property
    def has_actionable_vulns(self) -> bool:
        return any(v.actionable for v in self.vulnerabilities)

    @property
    def is_vulnerable(self) -> bool:
        """Whether a scan reports the project as vulnerable: it has a fixable
        vulnerability or a quarantined package.
        """
        return self.has_actionable_vulns or any(
            finding.status is PackageStatus.QUARANTINED
            for finding in self.package_statuses
        )

    @property
    def has_findings(self) -> bool:
        return bool(self.findings or self.secrets or self.package_statuses)

    @property
    def findings(self) -> tuple[VulnFinding | UpdateFinding, ...]:
        return (*self.vulnerabilities, *self.updates)

    @property
    def blocked_findings(self) -> list[VulnFinding | UpdateFinding]:
        """Findings withheld by current policy."""
        return [f for f in self.findings if isinstance(f.state, GradleBlock)]


def _fix_version_key(v: VulnFinding) -> Version:
    """Parse *fixed_version* for sorting; unparsable values sort last."""
    try:
        return Version(v.fixed_version or "0")
    except InvalidVersion:
        return Version("0")


def sort_vulns_by_severity(vulns: list[VulnFinding]) -> list[VulnFinding]:
    """Sort by package (grouped), with groups ordered by worst severity.

    Within each package group, vulns are sorted by severity (critical first),
    then fix version descending.  This keeps all vulns for a package together
    so the "fix" marker is easy to follow.
    """
    worst: dict[str, int] = {}
    for v in vulns:
        worst[v.pkg_name] = min(worst.get(v.pkg_name, 0), -v.severity.rank)

    def _key(v: VulnFinding) -> tuple[int, str, int]:
        return (
            worst[v.pkg_name],
            v.pkg_name,
            -v.severity.rank,
        )

    by_version = sorted(vulns, key=_fix_version_key, reverse=True)
    return sorted(by_version, key=_key)
