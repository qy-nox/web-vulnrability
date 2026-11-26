import pytest
from src.core.cvss_calculator import CVSSCalculator, CVSSVector


def test_cvss_v31_known_base_vectors() -> None:
    calculator = CVSSCalculator()
    assert calculator.calculate_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert calculator.calculate_base_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H") == 8.8
    assert calculator.calculate_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0


def test_cvss_vector_parser_and_formatter_round_trip() -> None:
    text = "CVSS:3.1/AV:A/AC:H/PR:L/UI:R/S:C/C:L/I:N/A:H"
    assert CVSSVector.parse(text).to_vector_string() == text


def test_cvss_scope_and_zero_impact_calculation() -> None:
    calculator = CVSSCalculator()
    assert (
        calculator.calculate_base_score(
            CVSSVector(
                attack_vector="N",
                attack_complexity="L",
                privileges_required="N",
                user_interaction="N",
                scope="U",
                confidentiality="N",
                integrity="N",
                availability="N",
            )
        )
        == 0.0
    )
    assert calculator.round_up(4.31) == 4.4
    assert calculator.round_up(4.3) == 4.3


@pytest.mark.parametrize(
    "vector",
    [
        "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
    ],
)
def test_cvss_rejects_unsupported_or_incomplete_vectors(vector: str) -> None:
    with pytest.raises(ValueError):
        CVSSCalculator().calculate_base_score(vector)
