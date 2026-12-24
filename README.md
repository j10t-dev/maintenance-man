# Maintenance Man (`mm`)

Config-driven CLI for routine maintenance of personal projects. Status: active.

## What it does

`mm` scans local projects (`uv`, `bun`, `mvn`, `gradle`, `blood`) for vulnerabilities, dependency updates and exposed secrets, applies passing updates in isolated `jj` workspaces after running each project's test suite, builds deploy artefacts, and deploys with optional healthcheck validation.

Projects are expected to be colocated `jj`/Git repos with an `origin` remote and `main` bookmark. `mm update` works on `mm/update-dependencies` and promotes passing updates to local `main` (publish with `mm sync`); `mm resolve` checks out `mm/resolve-dependencies` in place to repair failed updates.

## Setup

Install globally in editable mode and initialise `~/.mm/config.toml` (override the state/config directory with `MM_HOME`):

```sh
uv tool install -e .
mm init
```

Configure defaults and projects in `~/.mm/config.toml`:

```toml
[defaults]
min_version_age_days = 7
healthcheck_url = "http://healthchecker:8080"

[projects.example]
path = "/home/myuser/dev/example"
package_manager = "uv"                              # uv | bun | mvn | gradle | blood
test_unit = "uv run pytest"
test_integration = "uv run pytest -m integration"
test_component = "uv run pytest -m docker"
build_command = ""
deploy_command = "scripts/deploy.sh"
scan_skip_dirs = ["tests/fixtures"]
```

Test, build and deploy commands run via `/bin/bash` in the project directory. Automatic updates require at least one configured test phase.

## Usage

```sh
$ mm list
example  uv  0 vulns  2 updates  0 secrets  scanned 2m ago
```

Common update flows:

```sh
mm update                 # batch update all configured projects
mm update api             # interactive update flow for one project
mm update api worker      # batch update named projects
mm update -n api worker   # batch update all except named projects
```

Commands (run `mm --help` for full flags; pass `--verbose` to stream subprocess logs live; pipe stdout for headerless TSV):

- `mm init` — initialise `MM_HOME` (default `~/.mm`) and skeleton config
- `mm list` (`status`, `st`) — list configured projects and scan summaries (`--detail` for findings)
- `mm scan [PROJECT]` — scan one project, or all when omitted, for vulnerabilities, outdated packages and secrets; `uv` projects also list dependencies their index marks archived, deprecated or quarantined
- `mm update [PROJECT...]` — apply updates from saved scan results and promote passing changes to local `main`
- `mm resolve PROJECT [--continue]` — step through failed findings in place and resume after manual fixes
- `mm sync [PROJECT...]` — fetch and push the `main` bookmark
- `mm test PROJECT` — run configured test phases
- `mm build PROJECT` — run `build_command`
- `mm deploy PROJECT` — run `deploy_command` and verify healthcheck
- `mm todo [PROJECT...]` — show `TODO.md` items

## Blood projects

A `blood` project has `package.blood` and `package.lock` at the top of its repository, and depends on at least one of Blood's own packages and no others.

- `mm scan` reports a newer Blood release with a link to its release notes. The minimum release age does not apply, because only the latest release gets fixes. No vulnerability database covers Blood, so `mm scan` says whether Blood has published any security advisories instead of matching them.
- `mm update` runs `blood pkg update` and your tests with the new release. If they pass, it promotes the change and runs `blood update` to install the latest compiler. If they fail, the installed compiler is unchanged.
- `mm test`, `mm build`, `mm deploy` and the tests in `mm update` and `mm resolve` run with the release in `package.lock`, through `BLOOD_TOOLCHAIN`. Nothing is pinned in `package.blood`.
- To repair a failed update by hand after `mm resolve`, set `BLOOD_TOOLCHAIN` to the new release for your own `blood` commands.

## Build and test

```sh
uv run pytest -q
uv run ruff check .
uv run ruff format --check .
uv run ty check
uv run lint-imports
```

## Further docs

- [AGENTS.md](AGENTS.md) — prerequisites, lint constraints and verification skill
- [docs/gradle.md](docs/gradle.md) — Gradle plugin pins, release-age policy and limitations
