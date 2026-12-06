from dataclasses import dataclass
from typing import Optional, Dict, Any

@dataclass
class ConfidenceResult:
    scanner_reliability: float
    kb_match_score: float
    final_confidence: float
    confidence_label: str

class ConfidenceEngine:
    def _get_confidence_label(self, score: float) -> str:
        if score >= 0.85: return "confirmed"
        if score >= 0.70: return "likely"
        if score >= 0.50: return "possible"
        return "uncertain"

    def calculate_confidence(self, source: str, intelligence_entry: Optional[dict]) -> ConfidenceResult:
        source = source.lower()
        rel_map = {
            "nmap": 0.95,
            "nuclei": 0.90,
            "httpx": 0.85,
            "subfinder": 0.80,
            "manual": 0.70,
            "heuristic": 0.50
        }
        scanner_reliability = rel_map.get(source, 0.60)

        # Confidence is the scanner's reliability plus 0.10 when the finding
        # matched an intelligence-library entry. Evidence inputs (corroboration,
        # banner/version confirmation, probes, attack pattern) were removed
        # (audit CL-3): no scanner produced them.
        kb_match_score = 0.10 if intelligence_entry is not None else 0.0

        final_confidence = scanner_reliability + kb_match_score
        final_confidence = max(0.0, min(1.0, final_confidence))

        return ConfidenceResult(
            scanner_reliability=scanner_reliability,
            kb_match_score=kb_match_score,
            final_confidence=final_confidence,
            confidence_label=self._get_confidence_label(final_confidence)
        )
