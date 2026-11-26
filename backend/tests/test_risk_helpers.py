from datetime import datetime, timedelta
from math import isinf

import pytest

from src.risk_helpers.anomaly_detection import score
from src.risk_helpers.vulnerability_prediction import predict_risk


def test_anomaly_score_uses_only_prior_values_as_baseline() -> None:
    assert score([1.0, 2.0, 3.0, 7.0]) == 6.1237


def test_anomaly_score_handles_short_and_constant_baselines() -> None:
    assert score([]) == 0.0
    assert score([4.0, 9.0]) == 0.0
    assert score([2.0, 2.0, 2.0]) == 0.0
    assert isinf(score([2.0, 2.0, 3.0]))


def test_risk_projection_accounts_for_irregular_timestamps() -> None:
    start = datetime(2026, 1, 1)
    history = [1.0, 2.0, 4.0]
    timestamps = [start, start + timedelta(days=1), start + timedelta(days=3)]
    assert predict_risk(history, timestamps) == 6.0
    assert predict_risk([1.0, 2.0]) == 3.0


def test_risk_projection_clamps_to_zero_and_ten() -> None:
    assert predict_risk([0.0, 10.0]) == 10.0
    assert predict_risk([10.0, 0.0]) == 0.0


def test_risk_projection_validates_timestamps_and_step_count() -> None:
    with pytest.raises(ValueError, match="same length"):
        predict_risk([1.0, 2.0], [datetime(2026, 1, 1)])
    with pytest.raises(ValueError, match="strictly increasing"):
        predict_risk(
            [1.0, 2.0],
            [datetime(2026, 1, 1), datetime(2026, 1, 1)],
        )
    with pytest.raises(ValueError, match="steps_ahead"):
        predict_risk([1.0, 2.0], steps_ahead=-1)
