# Standards mappings

Every `Finding` carries optional `compliance.cwe`, `compliance.owasp`,
`compliance.owasp_llm`, and `compliance.cis` tags. Reports surface them in
SARIF (`properties`) and Markdown (`Mappings:` line).

## OWASP Top 10 (2021) — common coverage

| OWASP | Where covered |
| --- | --- |
| A01 Broken access control | TF002, TF003, TF006, K8S002, K8S003 |
| A02 Cryptographic failures | PY007, PY008, JV003, JS006, GO003 |
| A03 Injection | PY001, PY002, PY003, PY004, JS001, JS002, JV001, GO001 |
| A05 Security misconfiguration | PY009, PY010, CONT001-008, K8S001-007 |
| A06 Vulnerable + outdated components | All SCA CVE findings |
| A07 Identification / auth failures | JS006 (`alg: none`), JV004 (hardcoded pw) |
| A08 Software / data integrity | PY005, JV002, GO002, CONT005, CONT006 |
| A09 Logging / monitoring | (Not covered — wire your own audit log alerts) |
| A10 SSRF | (Out of static scope — pair with DAST) |

## OWASP LLM Top 10

| LLM | Where covered |
| --- | --- |
| LLM01 Prompt injection | AI001-AI005, runtime guardrails (`check_input`) |
| LLM02 Sensitive info disclosure | AI105, output guardrails (`check_output`) |
| LLM03 Supply chain | AI104, SCA findings on `transformers`, `langchain`, etc. |
| LLM06 Excessive agency | AI101-AI103, AI201-AI203, K8S policies for agent workloads |
| LLM07 System prompt leakage | AI004, output guardrails |
| LLM10 Unbounded consumption | AI103 |

## CIS Benchmarks

| Benchmark | Covered by |
| --- | --- |
| CIS AWS 2.1.1 (S3 SSE) | TF005 |
| CIS AWS 2.1.5 (S3 ACL) | TF001 |
| CIS AWS 2.2.1 (EBS encryption) | TF004 |
| CIS AWS 5.2   (SG ingress)     | TF002 |
| CIS Docker 4.1 (non-root USER) | CONT003, CONT004 |
| CIS K8s 5.2.1 (privileged)     | K8S002 |
| CIS K8s 5.2.4 (hostNetwork)    | K8S003 |
| CIS K8s 5.2.5 (priv escalation)| K8S006 |
| CIS K8s 5.2.6 (runAsNonRoot)   | K8S001 |

## How to extend

1. Edit the relevant `rules/*.py` module to add new findings.
2. Pass mappings into `Compliance(cwe=[...], owasp=[...], cis=[...])` when
   the scanner constructs the `Finding`.
3. The SARIF reporter picks up the new mappings automatically — no schema
   change required for downstream consumers (GitHub code scanning, GitLab
   security dashboard).
