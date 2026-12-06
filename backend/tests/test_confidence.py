import pytest
from app.engines.confidence import ConfidenceEngine

def test_nmap_high_confidence():
    engine = ConfidenceEngine()
    result = engine.calculate_confidence("nmap", None)

    assert result.final_confidence == 0.95  # scanner reliability only
    assert result.confidence_label == "confirmed"

def test_heuristic_low_confidence():
    engine = ConfidenceEngine()
    result = engine.calculate_confidence("heuristic", None)
    
    assert result.final_confidence == 0.50
    assert result.confidence_label == "possible"

def test_confidence_capped_at_1():
    engine = ConfidenceEngine()
    result = engine.calculate_confidence("nmap", {"attack_patterns": []})  # 0.95 + 0.10

    assert result.final_confidence == 1.0

def test_kb_match_boosts_confidence():
    engine = ConfidenceEngine()
    result_no_kb = engine.calculate_confidence("manual", None)
    result_with_kb = engine.calculate_confidence("manual", {"attack_patterns": []})
    
    assert result_with_kb.final_confidence > result_no_kb.final_confidence
    assert result_with_kb.kb_match_score == 0.10
