from devsecops.scanners.ai_security import AISecurityScanner
from devsecops.scanners.base import BaseScanner
from devsecops.scanners.container import ContainerScanner
from devsecops.scanners.iac import IaCScanner
from devsecops.scanners.sast import SASTScanner
from devsecops.scanners.sca import SCAScanner
from devsecops.scanners.secrets import SecretsScanner

ALL_SCANNERS: dict[str, type[BaseScanner]] = {
    "sast": SASTScanner,
    "sca": SCAScanner,
    "iac": IaCScanner,
    "container": ContainerScanner,
    "secrets": SecretsScanner,
    "ai_security": AISecurityScanner,
}

__all__ = [
    "ALL_SCANNERS",
    "BaseScanner",
    "SASTScanner",
    "SCAScanner",
    "IaCScanner",
    "ContainerScanner",
    "SecretsScanner",
    "AISecurityScanner",
]
