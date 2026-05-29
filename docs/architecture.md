# Architecture

## Component map

```
       +-------------------+      +-----------------+
       |  policies/*.yaml  |----->|  config loader  |
       +-------------------+      +--------+--------+
                                           |
        +----------+   +----------+        v
        |  CLI     |   |  API     |   +---------+
        |  devsec  |-->|  FastAPI |-->| engine  |
        +----------+   +----------+   +----+----+
                                           |
            +----+----+----+----+----+-----+
            |    |    |    |    |    |
            v    v    v    v    v    v
          SAST  SCA  IaC Cont Sec  AI
```

## Engine flow

1. `devsec scan <path>` invokes `devsecops.engine.scan_path`.
2. The engine resolves the active scanner list, honoring per-scanner toggles
   from the policy bundle.
3. Each scanner walks the tree (skipping `node_modules`, `.venv`, `.git`,
   `__pycache__`, etc.) and emits `Finding` objects.
4. Findings are sorted by severity, then by category, then by file/line, then
   passed through the policy evaluator which appends violations.
5. A `ScanResult` (summary + findings + violations) is returned to the
   reporter selected by the caller — JSON, SARIF, Markdown, or table.

## Scanner contract

```python
class BaseScanner(ABC):
    name: str
    category: ScanCategory

    def scan_path(self, root: Path) -> list[Finding]: ...
    def scan_content(self, content: str, filename: str) -> list[Finding]: ...
    def make_finding(...) -> Finding | None  # honors disable + override
```

Implementing a new scanner requires:

1. Subclass `BaseScanner`.
2. Register the class in `devsecops.scanners.__init__:ALL_SCANNERS`.
3. Add per-scanner toggles to `policies/default.yaml` under `scanner_config:`.
4. (Optional) Add CWE/OWASP mappings via the `Compliance` model.

## Reporter contract

Reporters are pure functions taking a `ScanResult`. New reporters can be
added without touching scanners — register them in
`devsecops.reporters.__init__` and surface them through the CLI / API.

## Why a single tool?

A typical org runs Bandit + Semgrep + Trivy + Checkov + tfsec + Snyk +
detect-secrets + custom AI checks. The cost is six SARIF feeds, six rule
languages, six ways to suppress findings, and six places where the next
junior dev forgets to wire the same gate.

This platform's job is **not** to replace those tools — it is to demonstrate
the shape of a *unified* shift-left fabric: one policy file, one CLI, one
SARIF, one gate. Plug in semgrep / trivy / grype underneath if you need more
depth.
