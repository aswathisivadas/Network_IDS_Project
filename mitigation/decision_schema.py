
from enum import Enum
from pydantic import BaseModel, Field, model_validator


class MitigationAction(str, Enum):
    MONITOR = "monitor"
    ALERT = "alert"
    BLOCK_SOURCE = "block_source"
    RATE_LIMIT = "rate_limit"
    ISOLATE_HOST = "isolate_host"
    MANUAL_REVIEW = "manual_review"


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class MitigationDecision(BaseModel):
    action: MitigationAction

    risk_level: RiskLevel

    target_ip: str | None = None

    duration_seconds: int = Field(
        default=0,
        ge=0,
        le=3600
    )

    reasoning: str = Field(
        min_length=1,
        max_length=2000
    )

    evidence_used: list[str] = Field(
        default_factory=list
    )

    requires_manual_review: bool = True

    @model_validator(mode="after")
    def validate_action(self):
        restricted_actions = {
            MitigationAction.BLOCK_SOURCE,
            MitigationAction.RATE_LIMIT,
            MitigationAction.ISOLATE_HOST,
        }

        if self.action in restricted_actions:
            if not self.target_ip:
                raise ValueError("Target IP is required")

            if self.duration_seconds <= 0:
                raise ValueError("Positive duration is required")

        return self
