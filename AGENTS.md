# Maintenance Man (`mm`)

## Verification

For driving and proving Maintenance Man end to end, read and apply [.agents/skills/verify-mm/SKILL.md](.agents/skills/verify-mm/SKILL.md).

## Prerequisites

- Python 3.14 and `uv`
- `jj` and `git` on `PATH` (default test suite runs against real `jj` repositories; needs no network)
- `trivy` (required for scanning, except `uv` and `blood` projects with `scan_secrets = false`)
- JDK 21 and a project Gradle wrapper for `gradle` projects
- `blood` on `PATH` for updating `blood` projects

## Development checks and constraints

Run before submitting changes:

```sh
uv run pytest -q
uv run ruff check .
uv run ruff format --check .
uv run ty check
uv run lint-imports
```

Optional real-Gradle producer test (requires JDK 21, network access to the Gradle Plugin Portal, and an executable `gradlew` alongside `gradle/wrapper`):

```sh
MM_GRADLE_WRAPPER=/path/to/project/gradlew uv run pytest tests/test_gradle_package.py -m integration -q
```

Code constraints:

- Repository functions are limited to McCabe complexity 10, 6 returns, 12 branches and 50 statements.
- Process launches must go through `maintenance_man.process` (only that adapter module and tests are exempt from the direct-process import ban).
- `PLR0913` stays disabled to preserve explicit dependency injection. `TRY003`, `TRY004`, `TRY300` and `TRY301` stay disabled to preserve established exception boundaries and message contracts. Ruff preview rules are disabled. Deptry is deferred until dependency ownership policy is designed.
