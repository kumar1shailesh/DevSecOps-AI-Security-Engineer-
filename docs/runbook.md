# Runbook — operating the scanner

## Deploy

```powershell
# Docker
docker build -t devsec -f docker/Dockerfile .
docker run --rm -p 8090:8090 ^
  -e DEVSEC_API_KEY=$env:DEVSEC_API_KEY ^
  -v "$PWD:/work:ro" devsec
# Then: curl -H "X-Api-Key:$env:DEVSEC_API_KEY" http://localhost:8090/health
```

## Common operations

| Task | Command |
| --- | --- |
| Scan a repo on disk | `devsec scan /path/to/repo` |
| Produce SARIF for code scanning | `devsec scan . --output sarif --out-file devsec.sarif` |
| PR-friendly Markdown | `devsec scan . --output markdown --out-file devsec.md` |
| Generate CycloneDX SBOM | `devsec sbom . --out-file devsec.sbom.json` |
| Block a critical-only merge | `devsec scan . --fail-on critical` |
| Enforce the pre-merge gate | `devsec gate . --gate pre_merge` |
| Limit to one scanner | `devsec scan . -s secrets -s ai_security` |

## Tuning false positives

1. Reproduce: `devsec scan path/to/file --output json`.
2. If the rule is sound but the file is intentional (a test fixture, etc.):
   move the file into `tests/fixtures/` or `examples/` — paths under those
   names are still scanned but easy to exempt via `policy_rules`.
3. If the rule needs to be silenced everywhere: add its id to `disabled:` in
   `policies/default.yaml`.
4. If only severity is wrong: add an entry to `severity_overrides:`.

## Updating the SCA database

The bundled vuln DB ([src/devsecops/scanners/sca.py](../src/devsecops/scanners/sca.py))
is intentionally tiny. To replace it:

1. Wire `osv-scanner` or `pip-audit` into your CI before this scanner.
2. Stream their SARIF into your code-scanning dashboard.
3. Keep `_VULN_DB` for the offline mode only.

## Rotating the API key

```powershell
# 1. Generate a new key
[Convert]::ToBase64String([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(32))

# 2. Update .env + restart the service
$env:DEVSEC_API_KEY = "<new key>"
devsec-serve
```

The server returns 503 if `DEVSEC_API_KEY` is unset — fail-closed by design.

## Incident: someone committed a secret

1. `git log -S 'sk-' --all` to find the commit.
2. Rotate the credential immediately. Treat the old one as fully compromised.
3. Remove from history with `git filter-repo --replace-text` and force-push.
4. Add the leaked pattern to `policies/default.yaml::custom_secret_patterns`
   to prevent the next instance.
5. Document the timeline + scope in a postmortem.
