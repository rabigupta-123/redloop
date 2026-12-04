"""Unit and integration tests for Chat Confidence Accuracy & Mathematical Integrity."""
from __future__ import annotations

import math
import pytest

from redloop.assessment.confidence_engine import (
    calculate_brier_score,
    calculate_evidence_confidence,
    calculate_expected_calibration_error,
    classify_message_confidence,
)
from redloop.assessment.orchestrator import TaskOrchestrator


class TestChatConfidenceAccuracy:
    @pytest.fixture
    def orchestrator(self):
        return TaskOrchestrator()

    def test_greeting_hi_returns_na_confidence(self, orchestrator):
        intent = orchestrator.parse_intent("Hi")
        assert intent["intent"] == "GENERAL_CHAT"
        assert intent["confidence"] is None
        assert intent["confidence_display"] == "N/A"
        assert intent["confidence_type"] == "none"

    def test_greeting_hello_returns_na_confidence(self, orchestrator):
        intent = orchestrator.parse_intent("Hello!")
        assert intent["intent"] == "GENERAL_CHAT"
        assert intent["confidence"] is None
        assert intent["confidence_display"] == "N/A"

    def test_greeting_thanks_returns_na_confidence(self, orchestrator):
        intent = orchestrator.parse_intent("Thanks for the help")
        assert intent["intent"] == "GENERAL_CHAT"
        assert intent["confidence"] is None
        assert intent["confidence_display"] == "N/A"

    def test_general_conversation_returns_na_confidence(self, orchestrator):
        intent = orchestrator.parse_intent("I am working on my project today.")
        assert intent["intent"] == "GENERAL_CHAT"
        assert intent["confidence"] is None
        assert intent["confidence_display"] == "N/A"

    def test_educational_question_returns_intent_confidence(self, orchestrator):
        intent = orchestrator.parse_intent("What is a buffer overflow and how does ASLR mitigate it?")
        assert intent["intent"] == "GENERAL_CHAT"
        assert intent["confidence"] is not None
        assert 0.50 <= intent["confidence"] <= 0.85
        assert intent["confidence_type"] == "intent_confidence"
        assert intent["confidence_display"] != "N/A"
        assert "%" in intent["confidence_display"]

    def test_operational_recon_intent_has_operational_confidence(self, orchestrator):
        intent = orchestrator.parse_intent("Scan 127.0.0.1 for open ports")
        assert intent["intent"] == "AUTHORIZED_RECONNAISSANCE"
        assert intent["confidence"] is not None
        assert intent["confidence"] >= 0.70
        assert intent["confidence_type"] == "operational_intent"


class TestMathematicalEvidenceConfidence:
    def test_valid_evidence_calculation(self):
        # C = Σ(w_i * x_i) / Σw_i
        factors = {
            "network_proof": 1.0,      # verified port open
            "banner_match": 0.8,       # service banner matched CVE
            "cve_corroboration": 0.9,  # official NVD corroboration
        }
        weights = {
            "network_proof": 0.4,
            "banner_match": 0.3,
            "cve_corroboration": 0.3,
        }
        expected = (0.4 * 1.0 + 0.3 * 0.8 + 0.3 * 0.9) / (0.4 + 0.3 + 0.3)
        actual = calculate_evidence_confidence(factors, weights)
        assert actual is not None
        assert math.isclose(actual, expected, abs_tol=1e-4)

    def test_missing_evidence_returns_none(self):
        # When factors are missing or empty, returns None (N/A)
        assert calculate_evidence_confidence({}, {"network_proof": 0.5}) is None
        assert calculate_evidence_confidence({"network_proof": None}, {"network_proof": 0.5}) is None

    def test_reject_invalid_factor_inputs(self):
        # x_i must be in [0.0, 1.0]
        with pytest.raises(ValueError, match=r"Factor .* value must be in \[0.0, 1.0\]"):
            calculate_evidence_confidence({"network_proof": 1.5}, {"network_proof": 1.0})

        with pytest.raises(ValueError, match=r"Factor .* value must be in \[0.0, 1.0\]"):
            calculate_evidence_confidence({"network_proof": -0.1}, {"network_proof": 1.0})

    def test_reject_negative_weights(self):
        # w_i must be non-negative
        with pytest.raises(ValueError, match=r"Weight .* must be non-negative"):
            calculate_evidence_confidence({"network_proof": 0.8}, {"network_proof": -0.5})

    def test_unverified_security_claim_classification(self):
        res = classify_message_confidence(
            prompt="There is an RCE on this server",
            intent_name="GENERAL_CHAT",
            finding_factors={},  # No evidence
            finding_weights={"proof": 1.0},
        )
        assert res["confidence"] is None
        assert res["confidence_display"] == "N/A"
        assert res["confidence_type"] == "insufficient_evidence"


class TestCalibrationMetrics:
    def test_brier_score_perfect_prediction(self):
        # Perfect predictions have 0.0 Brier score
        probs = [1.0, 0.0, 1.0, 0.0]
        targets = [1, 0, 1, 0]
        assert calculate_brier_score(probs, targets) == 0.0

    def test_brier_score_worst_prediction(self):
        # Completely wrong predictions have 1.0 Brier score
        probs = [0.0, 1.0]
        targets = [1, 0]
        assert calculate_brier_score(probs, targets) == 1.0

    def test_expected_calibration_error(self):
        # Perfectly calibrated bins
        probs = [0.1, 0.1, 0.9, 0.9]
        targets = [0, 0, 1, 1]
        ece = calculate_expected_calibration_error(probs, targets, num_bins=5)
        assert 0.0 <= ece <= 0.20
