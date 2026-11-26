from collections.abc import Mapping, Sequence

_SEVERITY_WEIGHTS = {
    "critical": 5.0,
    "high": 3.0,
    "medium": 2.0,
    "low": 1.0,
}


def score_findings(findings: Sequence[Mapping[str, object]]) -> float:
    """Return a deterministic 0-10 risk score by summing finding severity weights."""
    score = sum(
        _SEVERITY_WEIGHTS.get(str(item.get("severity", "")).lower(), 0.0) for item in findings
    )
    return min(10.0, round(score, 2))
