# Gradle projects

`package_manager = "gradle"` targets projects that use a Gradle wrapper (`./gradlew`) and a version catalogue at `gradle/libs.versions.toml`. `mm` does not install plugins or modify build scripts.

## Required project setup

Apply these two plugins at their pinned versions in the root build script. `mm` sets the CycloneDX output locations itself:

```kotlin
plugins {
    id("nl.littlerobots.version-catalog-update") version "1.1.1"
    id("org.cyclonedx.bom") version "3.4.1"
}
```

Additional project requirements:

- Ignore generated build and cache outputs in VCS; `mm` commits every tracked change remaining after tests pass.
- Set `gradle_repository_routing = "standard-public"` in the project config if public repositories use no credentials or custom/exclusive routing. Without this, every Gradle target is blocked from automatic publication-age checks.
- Export `ANDROID_HOME` or `ANDROID_SDK_ROOT` before running `mm update` on Android projects. `mm update` runs in a throwaway `jj` workspace under `~/.mm/workspaces/` where untracked `local.properties` files are absent (`mm scan` and `mm resolve` run in the project directory).

Because `mm update` uses a fresh workspace each run, builds are cold with no reused daemon or build cache. Gradle commands time out at 900 seconds; each configured test phase times out at 600 seconds.

## Commands `mm` runs

| Purpose | Command |
| --- | --- |
| Discovery | `./gradlew versionCatalogUpdate --interactive --no-daemon --console=plain` |
| Application | `./gradlew versionCatalogApplyUpdates --no-daemon --console=plain` |
| Inventory + resolution | `./gradlew mmGradleReport --init-script <packaged script> -Pmm.reportDirectory=<dir> --no-daemon --console=plain --rerun-tasks --no-build-cache` |
| Vulnerabilities | `trivy sbom --format json --scanners vuln <dir>/bom.json` |

`mmGradleReport` is injected via a packaged init script (not a project plugin), depends on `cyclonedxBom`, and records resolved modules, variants and edges. `mm` strips `VIRTUAL_ENV`, owns the temporary `gradle/libs.versions.updates.toml` file (removed before tests/commits), and writes reports to a temporary directory under `~/.mm` without touching project `build` directories.

## Catalogue updates and advisories

- Aliases sharing a `version.ref` update as one group (including mixed library/plugin groups); independently versioned aliases update separately. Each group tries one chosen candidate per invocation.
- Only simple literal versions and simple `version.ref` declarations are updated. Rich/ambiguous declarations stay blocked; BOM/platform-managed entries stay unversioned. SDK, `compileSdk`/`targetSdk`, wrapper, override and hard-coded script versions require manual updates.
- Direct security fixes require an exact advisory fix version (or an unambiguous version on the installed major/minor branch) plus native Gradle validation. Transitive parent, BOM and plugin updates require an independently discovered catalogue proposal and unambiguous ownership. Advisories without a published fix stay blocked.

## Release-age policy

Gradle publication-age checks are fail-closed: a target is eligible only when every member's exact POM proves it is at least `min_version_age_days` old (even when set to `0`). Dates are fetched from Maven Central, Google Maven and the Gradle Plugin Portal and cached under `~/.mm/publications` for 24 hours. Unknown dates, failed lookups, unresolved properties, mismatched coordinates or non-UTF-8 POMs leave the target blocked.

`mm scan` prepares each Gradle target once (owner selection, native validation, publication age). `mm update` and `mm resolve` only apply saved targets and run tests; they never rescan, build or push.

## Inventory coverage and known limitations

- Generated CycloneDX JSON must be version 1.5+ with non-empty components and at least one Maven PURL. Default CycloneDX coverage includes resolvable configurations (including test/tooling), not buildscript or plugin implementation dependencies unless explicitly configured.
- Verified against Gradle 9.6.1 and JDK 21. Version Catalogue Update 1.1.1 uses an API deprecated for Gradle 10; Gradle 10 is not supported.
- When Version Catalogue Update 1.1.1 omits an update report, `mm` detects the no-update case from that release's exact log line.
- CycloneDX and Trivy emit configuration-resolution and unsupported-hash warnings on this stack; inspect the generated inventory rather than treating warnings alone as missing coordinates.
- Only `gradle/libs.versions.toml` is supported.
