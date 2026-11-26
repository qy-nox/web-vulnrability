import math
from dataclasses import dataclass
from decimal import Decimal, ROUND_CEILING


_ATTACK_VECTOR = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_ATTACK_COMPLEXITY = {"L": 0.77, "H": 0.44}
_PRIVILEGES_REQUIRED = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.50},
}
_USER_INTERACTION = {"N": 0.85, "R": 0.62}
_IMPACT = {"N": 0.0, "L": 0.22, "H": 0.56}


@dataclass(frozen=True)
class CVSSVector:
    attack_vector: str = "N"
    attack_complexity: str = "L"
    privileges_required: str = "N"
    user_interaction: str = "N"
    scope: str = "U"
    confidentiality: str = "H"
    integrity: str = "H"
    availability: str = "H"

    @classmethod
    def parse(cls, vector: str) -> "CVSSVector":
        parts = vector.strip().split("/")
        if parts[0] != "CVSS:3.1":
            raise ValueError("Only CVSS v3.1 vector strings are supported")
        values: dict[str, str] = {}
        for item in parts[1:]:
            key, separator, value = item.partition(":")
            if not separator or key in values:
                raise ValueError("Malformed CVSS vector component")
            values[key] = value
        metric_names = {
            "AV": "attack_vector",
            "AC": "attack_complexity",
            "PR": "privileges_required",
            "UI": "user_interaction",
            "S": "scope",
            "C": "confidentiality",
            "I": "integrity",
            "A": "availability",
        }
        if set(values) != set(metric_names):
            raise ValueError("CVSS vector must contain all eight base metrics")
        return cls(**{metric_names[key]: value for key, value in values.items()})

    def to_vector_string(self) -> str:
        return (
            "CVSS:3.1"
            f"/AV:{self.attack_vector}"
            f"/AC:{self.attack_complexity}"
            f"/PR:{self.privileges_required}"
            f"/UI:{self.user_interaction}"
            f"/S:{self.scope}"
            f"/C:{self.confidentiality}"
            f"/I:{self.integrity}"
            f"/A:{self.availability}"
        )


class CVSSCalculator:
    def calculate_base_score(self, vector: CVSSVector | str | None = None) -> float:
        metrics = CVSSVector.parse(vector) if isinstance(vector, str) else vector or CVSSVector()
        self._validate(metrics)
        confidentiality = _IMPACT[metrics.confidentiality]
        integrity = _IMPACT[metrics.integrity]
        availability = _IMPACT[metrics.availability]
        impact_subscore = 1 - (
            (1 - confidentiality) * (1 - integrity) * (1 - availability)
        )
        if metrics.scope == "U":
            impact = 6.42 * impact_subscore
        else:
            impact = (
                7.52 * (impact_subscore - 0.029)
                - 3.25 * math.pow(impact_subscore - 0.02, 15)
            )
        if impact <= 0:
            return 0.0
        exploitability = (
            8.22
            * _ATTACK_VECTOR[metrics.attack_vector]
            * _ATTACK_COMPLEXITY[metrics.attack_complexity]
            * _PRIVILEGES_REQUIRED[metrics.scope][metrics.privileges_required]
            * _USER_INTERACTION[metrics.user_interaction]
        )
        if metrics.scope == "U":
            base_score = min(impact + exploitability, 10.0)
        else:
            base_score = min(1.08 * (impact + exploitability), 10.0)
        return self.round_up(base_score)

    @staticmethod
    def round_up(value: float) -> float:
        return float(Decimal(str(value)).quantize(Decimal("0.1"), rounding=ROUND_CEILING))

    @staticmethod
    def _validate(vector: CVSSVector) -> None:
        if vector.scope not in _PRIVILEGES_REQUIRED:
            raise ValueError("Invalid Scope metric")
        if vector.attack_vector not in _ATTACK_VECTOR:
            raise ValueError("Invalid Attack Vector metric")
        if vector.attack_complexity not in _ATTACK_COMPLEXITY:
            raise ValueError("Invalid Attack Complexity metric")
        if vector.privileges_required not in _PRIVILEGES_REQUIRED[vector.scope]:
            raise ValueError("Invalid Privileges Required metric")
        if vector.user_interaction not in _USER_INTERACTION:
            raise ValueError("Invalid User Interaction metric")
        if any(
            metric not in _IMPACT
            for metric in (vector.confidentiality, vector.integrity, vector.availability)
        ):
            raise ValueError("Invalid impact metric")
