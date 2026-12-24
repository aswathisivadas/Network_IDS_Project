
import json
import pyodbc
import config


class DecisionRepository:

    def __init__(self):
        self.connection_string = config.connection_string()

    def connect(self):
        return pyodbc.connect(
            self.connection_string,
            timeout=config.DB_TIMEOUT
        )

    def save_decision(self, context, result):

        decision = result["decision"]

        conn = None
        cursor = None

        try:
            conn = self.connect()
            cursor = conn.cursor()

            cursor.execute(
                """
                INSERT INTO dbo.AIMitigationDecisions
                (
                    IncidentID,
                    AttackType,
                    Action,
                    RiskLevel,
                    TargetIP,
                    DurationSeconds,
                    Reasoning,
                    EvidenceUsed,
                    RequiresManualReview,
                    DecisionSource,
                    ModelName,
                    LatencySeconds
                )
                OUTPUT INSERTED.DecisionID
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                context["incident_id"],
                context["incident"]["attack_type"],
                decision["action"],
                decision["risk_level"],
                decision.get("target_ip"),
                decision["duration_seconds"],
                decision["reasoning"],
                json.dumps(decision.get("evidence_used", [])),
                decision["requires_manual_review"],
                result["decision_source"],
                result.get("model"),
                result.get("latency_seconds")
            )

            decision_id = cursor.fetchone()[0]

            conn.commit()

            print(
                f"[AI DATABASE] Decision {decision_id} "
                f"saved successfully"
            )

            return decision_id

        except Exception as error:

            if conn is not None:
                conn.rollback()

            print(
                "[AI DATABASE] Storage failed:",
                type(error).__name__
            )

            return None

        finally:

            if cursor is not None:
                cursor.close()

            if conn is not None:
                conn.close()
