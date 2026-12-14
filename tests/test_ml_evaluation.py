from __future__ import annotations

from scam_guard.core.detection.evaluate_ml import evaluate_model


def test_ml_evaluation_reports_per_sign_metrics() -> None:
    report = evaluate_model()
    assert set(report["per_sign"]) == {
        "false_urgency",
        "code_or_password_request",
        "suspicious_link",
        "unrealistic_reward",
        "authority_impersonation",
        "friend_in_trouble",
        "payment_or_card_request",
        "secrecy_pressure",
        "emotional_manipulation",
        "personal_data_harvesting",
        "channel_switch",
        "too_good_job_or_task",
    }
    assert 0.0 <= report["macro_f1"] <= 1.0
    for metrics in report["per_sign"].values():
        assert 0.0 <= metrics["precision"] <= 1.0
        assert 0.0 <= metrics["recall"] <= 1.0
        assert 0.0 <= metrics["f1"] <= 1.0
