"""Mathematical Confidence Engine for REDLOOP.

Distinguishes:
1. Intent classification confidence (from ML/NLP classifier)
2. LLM/provider metadata confidence (if genuinely provided by model)
3. Security finding confidence (evidence-based weighted score C = Σ(w_i * x_i) / Σw_i)
4. Evidence completeness
5. Risk score

Implements strict rules:
- Conversational greetings (Hi, Hello, Thanks) receive N/A confidence.
- Educational security questions receive intent classification confidence only.
- Vulnerability findings require verifiable evidence factors.
- Unverified security claims are clearly marked UNVERIFIED.
"""
from __future__ import annotations

import math
import re
from typing import Any, Dict, List, Optional, Tuple


GREETING_PATTERN = re.compile(
    r"^(?:hi|hello|hey|greetings|good\s+(?:morning|afternoon|evening|day)|thanks|thank\s+you|howdy|sup|yo)[!.\s]*$",
    re.IGNORECASE,
)

COMMON_CONVERSATIONAL_PATTERN = re.compile(
    r"^(?:ok|okay|cool|got\s+it|understood|sure|yes|no|yep|nope|bye|goodbye|see\s+ya)[!.\s]*$",
    re.IGNORECASE,
)


def calculate_evidence_confidence(
    factors: Dict[str, float],
    weights: Dict[str, float],
    min_evidence_count: int = 1,
) -> Optional[float]:
    """Calculate evidence-based confidence score C = Σ(w_i * x_i) / Σw_i.

    Requirements:
    - 0 <= x_i <= 1
    - w_i >= 0
    - Rejects invalid inputs with ValueError
    - If factors is empty or valid evidence factors count < min_evidence_count, returns None (N/A)
    """
    if not factors or not weights:
        return None

    total_weighted = 0.0
    total_weight = 0.0
    valid_factor_count = 0

    for key, weight in weights.items():
        if weight < 0:
            raise ValueError(f"Weight for '{key}' must be non-negative: {weight}")
        if key in factors and factors[key] is not None:
            x = float(factors[key])
            if not (0.0 <= x <= 1.0):
                raise ValueError(f"Factor '{key}' value must be in [0.0, 1.0]: {x}")
            if weight > 0:
                total_weighted += weight * x
                total_weight += weight
                if x > 0:
                    valid_factor_count += 1

    if total_weight <= 0.0 or valid_factor_count < min_evidence_count:
        return None

    return round(total_weighted / total_weight, 4)


def classify_message_confidence(
    prompt: str,
    intent_name: str,
    is_explanation: bool = False,
    classifier_score: Optional[float] = None,
    finding_factors: Optional[Dict[str, float]] = None,
    finding_weights: Optional[Dict[str, float]] = None,
    is_verified_finding: bool = False,
) -> Dict[str, Any]:
    """Classify and return the appropriate confidence metadata for a message.

    Expected behavior:
    | Message type                        | Expected confidence display |
    |-------------------------------------|-----------------------------|
    | Hi / Hello                          | N/A                         |
    | General conversation                | N/A                         |
    | Educational cybersecurity question  | Intent confidence only      |
    | Vulnerability finding               | Evidence-based confidence   |
    | Unverified security claim           | UNVERIFIED                  |
    | Verified security finding           | Evidence-backed confidence  |
    """
    p_strip = prompt.strip()

    # 1. Greetings and common conversational acknowledgements
    if GREETING_PATTERN.match(p_strip) or COMMON_CONVERSATIONAL_PATTERN.match(p_strip):
        return {
            "confidence": None,
            "confidence_display": "N/A",
            "confidence_type": "none",
            "rationale": "Conversational greeting or acknowledgement carries no operational or security finding confidence.",
        }

    # 2. Security Findings & Claims with explicit evidence weighting
    if finding_weights is not None:
        if finding_factors:
            ev_conf = calculate_evidence_confidence(finding_factors, finding_weights)
            if ev_conf is not None:
                return {
                    "confidence": ev_conf,
                    "confidence_display": f"{int(round(ev_conf * 100))}%",
                    "confidence_type": "evidence_backed_finding",
                    "rationale": "Weighted mathematical evidence confidence score.",
                }
        return {
            "confidence": None,
            "confidence_display": "N/A",
            "confidence_type": "insufficient_evidence",
            "rationale": "Insufficient empirical evidence factors to compute finding confidence.",
        }

    # 3. General conversation (non-technical, non-operational)
    if intent_name == "GENERAL_CHAT" and not is_explanation:
        return {
            "confidence": None,
            "confidence_display": "N/A",
            "confidence_type": "none",
            "rationale": "General conversation statement carries no security finding confidence.",
        }

    # 4. Educational cybersecurity questions
    if intent_name == "GENERAL_CHAT" and is_explanation:
        conf = classifier_score if classifier_score is not None else 0.75
        conf = max(0.0, min(1.0, conf))
        return {
            "confidence": round(conf, 2),
            "confidence_display": f"{int(round(conf * 100))}%",
            "confidence_type": "intent_confidence",
            "rationale": "Intent classification confidence for educational conceptual query.",
        }

    if is_verified_finding:
        return {
            "confidence": 0.90,
            "confidence_display": "90%",
            "confidence_type": "verified_finding",
            "rationale": "Confirmed security finding backed by verified technical evidence.",
        }

    # 5. Operational Intent or Unverified claim
    if classifier_score is not None and 0.0 <= classifier_score <= 1.0:
        return {
            "confidence": round(classifier_score, 2),
            "confidence_display": f"{int(round(classifier_score * 100))}%",
            "confidence_type": "operational_intent",
            "rationale": "Operational intent classification confidence.",
        }

    return {
        "confidence": None,
        "confidence_display": "UNVERIFIED",
        "confidence_type": "unverified_claim",
        "rationale": "Security claim lacks supporting empirical evidence.",
    }


def calculate_brier_score(probabilities: List[float], outcomes: List[int]) -> float:
    """Calculate Brier Score = (1/N) * Σ(p_i - y_i)^2."""
    if not probabilities or not outcomes or len(probabilities) != len(outcomes):
        raise ValueError("Probabilities and outcomes must be non-empty and of equal length.")
    n = len(probabilities)
    sq_err = sum((float(p) - float(y)) ** 2 for p, y in zip(probabilities, outcomes))
    return round(sq_err / n, 6)


def calculate_expected_calibration_error(
    probabilities: List[float],
    outcomes: List[int],
    num_bins: int = 10,
) -> float:
    """Calculate Expected Calibration Error (ECE) across M equal-width probability bins."""
    if not probabilities or not outcomes or len(probabilities) != len(outcomes):
        raise ValueError("Probabilities and outcomes must be non-empty and of equal length.")
    if num_bins < 1:
        raise ValueError("num_bins must be >= 1.")

    n = len(probabilities)
    bin_boundaries = [i / num_bins for i in range(num_bins + 1)]
    ece = 0.0

    for i in range(num_bins):
        low = bin_boundaries[i]
        high = bin_boundaries[i + 1]
        bin_indices = [
            idx for idx, p in enumerate(probabilities)
            if (low <= p < high) or (i == num_bins - 1 and low <= p <= high)
        ]
        if not bin_indices:
            continue
        bin_size = len(bin_indices)
        bin_acc = sum(outcomes[idx] for idx in bin_indices) / bin_size
        bin_conf = sum(probabilities[idx] for idx in bin_indices) / bin_size
        ece += (bin_size / n) * abs(bin_acc - bin_conf)

    return round(ece, 6)
