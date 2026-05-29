"""Static IaC rules — heuristics over parsed Terraform and Kubernetes YAML."""
from __future__ import annotations

from devsecops.models import Severity

# Terraform rules are evaluated against parsed resource dicts.
TERRAFORM_RULES = [
    {
        "id": "TF001",
        "title": "S3 bucket is public",
        "severity": Severity.CRITICAL,
        "resource": "aws_s3_bucket",
        "check": "acl in {'public-read', 'public-read-write'}",
        "cwe": "CWE-732",
        "cis": "CIS AWS 2.1.5",
    },
    {
        "id": "TF002",
        "title": "Security group allows 0.0.0.0/0 ingress",
        "severity": Severity.HIGH,
        "resource": "aws_security_group",
        "check": "open_to_world",
        "cwe": "CWE-284",
        "cis": "CIS AWS 5.2",
    },
    {
        "id": "TF003",
        "title": "RDS instance is publicly accessible",
        "severity": Severity.CRITICAL,
        "resource": "aws_db_instance",
        "check": "publicly_accessible == True",
        "cwe": "CWE-284",
    },
    {
        "id": "TF004",
        "title": "EBS volume encryption disabled",
        "severity": Severity.HIGH,
        "resource": "aws_ebs_volume",
        "check": "encrypted == False",
        "cis": "CIS AWS 2.2.1",
    },
    {
        "id": "TF005",
        "title": "S3 bucket lacks server-side encryption",
        "severity": Severity.HIGH,
        "resource": "aws_s3_bucket",
        "check": "no_sse",
        "cis": "CIS AWS 2.1.1",
    },
    {
        "id": "TF006",
        "title": "IAM policy allows '*' action",
        "severity": Severity.HIGH,
        "resource": "aws_iam_policy",
        "check": "wildcard_action",
        "cwe": "CWE-732",
    },
]


# Kubernetes manifest rules — checked field-by-field against parsed YAML docs.
KUBERNETES_RULES = [
    {
        "id": "K8S001",
        "title": "Container runs as root (no runAsNonRoot)",
        "severity": Severity.HIGH,
        "kinds": ["Pod", "Deployment", "StatefulSet", "DaemonSet", "Job"],
        "check": "runs_as_root",
        "cis": "CIS K8s 5.2.6",
    },
    {
        "id": "K8S002",
        "title": "Privileged container",
        "severity": Severity.CRITICAL,
        "kinds": ["Pod", "Deployment", "StatefulSet", "DaemonSet"],
        "check": "privileged",
        "cis": "CIS K8s 5.2.1",
    },
    {
        "id": "K8S003",
        "title": "hostNetwork enabled",
        "severity": Severity.HIGH,
        "kinds": ["Pod", "Deployment", "StatefulSet", "DaemonSet"],
        "check": "host_network",
        "cis": "CIS K8s 5.2.4",
    },
    {
        "id": "K8S004",
        "title": "No resource limits set",
        "severity": Severity.MEDIUM,
        "kinds": ["Pod", "Deployment", "StatefulSet", "DaemonSet"],
        "check": "no_limits",
    },
    {
        "id": "K8S005",
        "title": "Image uses 'latest' tag (or no tag)",
        "severity": Severity.MEDIUM,
        "kinds": ["Pod", "Deployment", "StatefulSet", "DaemonSet"],
        "check": "latest_tag",
    },
    {
        "id": "K8S006",
        "title": "allowPrivilegeEscalation not set to false",
        "severity": Severity.HIGH,
        "kinds": ["Pod", "Deployment", "StatefulSet", "DaemonSet"],
        "check": "allow_priv_escalation",
        "cis": "CIS K8s 5.2.5",
    },
    {
        "id": "K8S007",
        "title": "Secret value mounted directly in env",
        "severity": Severity.MEDIUM,
        "kinds": ["Pod", "Deployment"],
        "check": "plain_env_secret",
    },
]
