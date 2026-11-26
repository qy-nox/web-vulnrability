from math import inf
from statistics import mean, pstdev


def score(values: list[float]) -> float:
    """Return the latest observation's absolute z-score in historical std-dev units."""
    if len(values) < 3:
        return 0.0
    baseline = values[:-1]
    deviation = pstdev(baseline)
    if deviation == 0:
        return 0.0 if values[-1] == mean(baseline) else inf
    return round(abs(values[-1] - mean(baseline)) / deviation, 4)
