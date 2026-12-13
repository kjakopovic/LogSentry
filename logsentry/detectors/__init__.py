from logsentry.detectors.base import BaseDetector
from logsentry.detectors.engine import Engine
from logsentry.detectors.fingerprint import ErrorGroup, fingerprint, mask, template

# Detektori koji javljaju alerte, s kratkim opisom za ispis.
DETECTORS = {
    "new_error": "nova greška",
    "spike": "skok grešaka",
    "restart": "restart petlja",
    "silence": "tišina",
    "bruteforce": "brute-force",
    "scan": "skeniranje",
}

__all__ = ["DETECTORS", "BaseDetector", "Engine", "ErrorGroup", "fingerprint", "mask", "template"]
