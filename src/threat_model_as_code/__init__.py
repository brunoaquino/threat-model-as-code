"""STRIDE threat model as code. High threats without a named response fail CI."""

from threat_model_as_code.check import check_file, check_model, violations
from threat_model_as_code.load import load_model
from threat_model_as_code.model import Finding, ThreatModel

__all__ = [
    "Finding",
    "ThreatModel",
    "check_file",
    "check_model",
    "load_model",
    "violations",
]
