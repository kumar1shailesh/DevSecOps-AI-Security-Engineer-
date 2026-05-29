# Threat model — STRIDE

Threat model for the scanning platform itself (the meta-question every
DevSecOps engineer should be ready to answer about their own tooling).

## Assets

| Asset | Why it matters |
| --- | --- |
| Source code passed in via `/scan/upload` | Often contains pre-merge IP and secrets |
| API key (`DEVSEC_API_KEY`) | Bearer; whoever holds it can scan arbitrary paths |
| Policy bundle | Determines what fails the build — tampering disables gates |
| Scan results | Reveal vulnerabilities; useful to an attacker before patching |

## STRIDE walk-through

| Threat | Mitigation in this repo |
| --- | --- |
| **S**poofing | `X-Api-Key` HMAC-compared; no other auth in dev — production must put this behind an authenticated proxy / mTLS |
| **T**ampering | Policy bundle loaded once at startup; runtime mutation requires restart. Rule files are part of the image — any change is reviewable. |
| **R**epudiation | All findings include `file_path`, `line`, `rule_id`, and `evidence`. Reports are deterministic for a given commit. |
| **I**nformation disclosure | `/scan/upload` size-capped (`MAX_FILE_SIZE_BYTES`); upload contents not persisted. SARIF reports include only short evidence snippets. |
| **D**enial of service | File walk skips `.venv`, `node_modules`, etc. Regex patterns benchmarked < 1ms/line. Container scanner caps per-file size. |
| **E**levation of privilege | Docker image runs as UID 10001; `Dockerfile` sets non-root `USER`. Policy `evaluator` uses a restricted `eval` namespace (`__builtins__` stripped) — policies are treated as trusted operator input only. |

## Trust boundaries

```
   developer  ──HTTPS──▶  reverse proxy  ──TLS/mTLS──▶  devsec API  ──read-only──▶  scan target FS
                                                       │
                                                       └── policy bundle (signed, mounted RO)
```

## Known limitations

- The bundled SCA DB is offline and tiny. Production deployments must pair
  this with `pip-audit`, `osv-scanner`, or a paid SBOM scanner.
- IaC scanning is regex/YAML-heuristic, not a full HCL parser. Pair with
  `tfsec` / `checkov` for depth.
- AI scanning catches obvious prompt-injection bait; runtime guardrails do
  the rest. Sophisticated multi-turn jailbreaks require LLM-in-the-loop
  evaluation harnesses (out of scope here).
