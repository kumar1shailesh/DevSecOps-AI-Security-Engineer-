# CI integration

## GitHub Actions

Drop [ci-templates/github-actions.yml](../ci-templates/github-actions.yml)
into `.github/workflows/devsec.yml`. The job:

1. Installs the scanner from PyPI.
2. Runs `devsec scan . --output sarif --out-file devsec.sarif --fail-on high`.
3. Uploads the SARIF to the Security tab via `github/codeql-action/upload-sarif`.
4. On PRs, writes a Markdown report and sticks it as a PR comment.
5. Enforces the `pre_merge` gate from `policies/default.yaml`.

## GitLab CI

[ci-templates/gitlab-ci.yml](../ci-templates/gitlab-ci.yml) emits SARIF and
CycloneDX so GitLab's built-in `Security & Compliance` dashboard picks them
up natively — no extra plugin required.

## Pre-commit

[ci-templates/pre-commit-config.yaml](../ci-templates/pre-commit-config.yaml)
runs `secrets` and `ai_security` only — both are fast (regex + YAML parse)
and catch the issues most likely to leak into a commit.

```powershell
pip install pre-commit
pre-commit install
```

## Choosing the right `--fail-on`

| Pipeline stage | Recommended `--fail-on` |
| --- | --- |
| Developer pre-commit | `critical` |
| Pull request CI | `high` |
| Pre-release / nightly | `medium` |
| Compliance audit | `low` |

Pair with the named gates in `policies/default.yaml` for explicit
per-severity caps rather than a single threshold.
