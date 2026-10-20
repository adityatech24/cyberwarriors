"""
EvidenceShield AI - Findings Engine
"""
from typing import List
from app.models import ForensicFinding

SEVERITY_RANK = {
    "High": 4,
    "Medium": 3,
    "Low": 2,
    "Informational": 1,
    None: 0,
}

OVERALL_MAP = {
    4: "high",
    3: "medium",
    2: "low",
    1: "informational",
    0: "none",
}


def compute_overall_severity(findings: List[ForensicFinding]) -> str:
    """Return the highest severity across all findings as a lowercase string."""
    if not findings:
        return "none"
    max_rank = max(SEVERITY_RANK.get(f.severity, 0) for f in findings)
    return OVERALL_MAP.get(max_rank, "none")


def severity_badge_class(severity: str) -> str:
    """Return Bootstrap badge class for a severity level."""
    return {
        "High": "danger",
        "Medium": "warning",
        "Low": "info",
        "Informational": "secondary",
    }.get(severity, "secondary")


def result_type_label(result_type: str) -> str:
    return {
        "verified_mismatch": "Integrity Mismatch",
        "suspicious": "Suspicious Indicator",
        "no_anomaly": "No Anomaly",
        "inconclusive": "Inconclusive",
        "unavailable": "Analysis Unavailable",
    }.get(result_type, result_type)
