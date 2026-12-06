from pydantic import BaseModel, UUID4, field_validator
from typing import Optional, List, Dict, Any
from datetime import datetime

class FindingBase(BaseModel):
    type: str
    title: str
    raw_data: Optional[Dict[str, Any]] = None
    severity: str
    confidence: float
    risk_score: float
    technical_impact: Optional[str] = None
    business_impact: Optional[str] = None
    attack_patterns: Optional[List[str]] = None
    recommended_actions: Optional[List[str]] = None
    learning_resources: Optional[List[str]] = None
    related_findings: Optional[List[str]] = None
    audience_guidance: Optional[Dict[str, Any]] = None
    reasoning_breakdown: Optional[List[Dict[str, Any]]] = None
    correlation_modifier: float = 0.0
    final_risk_score: float

    @field_validator("correlation_modifier", mode="before")
    @classmethod
    def _null_means_none(cls, v):
        # The column is nullable and has no server default, so rows written
        # before scoring set it hold NULL; that must read as "no modifier".
        return 0.0 if v is None else v

class FindingCreate(FindingBase):
    pass

class FindingRead(FindingBase):
    id: UUID4
    scan_id: UUID4
    created_at: datetime

    class Config:
        from_attributes = True
