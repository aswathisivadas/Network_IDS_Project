
import math
import re
from datetime import datetime, timezone


def safe_number(value):
    """Convert numeric values into JSON-safe numbers."""
    try:
        number = float(value)
        return number if math.isfinite(number) else None
    except (TypeError, ValueError, OverflowError):
        return None



class ContextBuilder:

    @staticmethod
    def format_behavioural_evidence(evidence):

        patterns = {
            "unique_destination_ports":
                r"(\d+) unique ports contacted within behavioural window",

            "targets_contacted":
                r"Targets contacted: (\d+)",

            "packet_rate":
                r"Packet rate: (\d+(?:\.\d+)?) packets/s",

            "packets_in_current_flow":
                r"Packets in current flow: (\d+)",

            "active_connections":
                r"Active connections: (\d+)",

            "unique_sources":
                r"Unique sources: (\d+)",

            "aggregate_packets":
                r"Aggregate packets: (\d+)",

            "syn_only_flows":
                r"SYN-only flows in window: (\d+)",

            "destination_port":
                r"Destination port: (\d+)",

            "service_port":
                r"Service port: (\d+)",

            "connection_attempts":
                r"Connection attempts: (\d+)",

            "syn_attempts":
                r"SYN attempts: (\d+)",

            "rst_attempts":
                r"RST attempts: (\d+)",

            "web_flows":
                r"Web flows: (\d+)",

            "outbound_flows":
                r"Outbound flows: (\d+)",

            "unique_external_destinations":
                r"Unique external destinations: (\d+)",

            "internal_flows":
                r"Internal flows: (\d+)",

            "internal_destination_ports":
                r"Internal destination ports: (\d+)",

            "syn_activity":
                r"SYN activity: (\d+)",

            "rst_activity":
                r"RST activity: (\d+)"
        }

        structured = {}

        for item in evidence or []:

            text = str(item).strip()

            for key, pattern in patterns.items():

                match = re.fullmatch(pattern, text)

                if match:

                    value = safe_number(match.group(1))

                    if value is not None:

                        structured[key] = (
                            int(value)
                            if value.is_integer()
                            else value
                        )

                    break

        return structured

    @staticmethod
    def format_shap(xai_result):

        if not isinstance(xai_result, dict):
            return None

        contributions = []

        for item in xai_result.get("contributions", [])[:5]:
            contributions.append({
                "feature": str(item.get("feature", "")),
                "shap_value": safe_number(
                    item.get("shap_value")
                )
            })

        return {
            "reported_prediction": xai_result.get("prediction"),
            "top_contributions": contributions,
            "note": (
                "SHAP explains model feature contributions. "
                "It may not explain the behavioural override."
            )
        }

    @staticmethod
    def format_memory(memory_rows):
        if memory_rows is None:
            return None

        records = []

        for row in list(memory_rows)[:5]:
            records.append({
                "attack_type": str(row[0]),
                "severity": str(row[1]),
                "confidence": safe_number(row[2]),
                "occurrence_count": safe_number(row[6])
            })

        return {
            "related_records": records,
            "record_count": len(records),
            "note": (
                "Records match the attack category and may "
                "include the current incident. Occurrence "
                "counts are not necessarily source-specific."
            )
        }

    @staticmethod
    def format_digital_twin(result):
        if not isinstance(result, dict):
            return None

        nodes = result.get("affected_nodes") or []
        path = result.get("impact_path") or []

        return {
            "impact_score": safe_number(
                result.get("impact_score")
            ),
            "impact_level": result.get("impact_level"),
            "affected_node_count": len(nodes),
            "impact_path_length": len(path),
            "top_affected_nodes": [
                {
                    "impact_score": safe_number(
                        node.get("impact_score")
                    ),
                    "connectivity": safe_number(
                        node.get("connectivity")
                    ),
                    "packet_count": safe_number(
                        node.get("packet_count")
                    )
                }
                for node in nodes[:5]
            ],
            "note": (
                "Impact score is a relative simulation "
                "score, not an attack probability."
            )
        }

    def build(
        self,
        incident_id,
        attack_type,
        source_ip,
        destination_ip,
        source_port,
        destination_port,
        ml_prediction,
        ml_confidence,
        behavioural_evidence=None,
        xai_result=None,
        memory_rows=None,
        simulation_result=None
    ):

        return {
            "incident_id": incident_id,

            "timestamp": datetime.now(
                timezone.utc
            ).isoformat(),

            "incident": {
                "attack_type": str(attack_type),
                "source_ip": str(source_ip),
                "destination_ip": str(destination_ip),
                "source_port": source_port,
                "destination_port": destination_port
            },

            "detection": {
                "ml_prediction": str(ml_prediction),
                "ml_confidence": safe_number(ml_confidence),
                "final_prediction": str(attack_type),
                "behavioural_override": (
                    ml_prediction != attack_type
                ),
                "behavioural_evidence": (
                    self.format_behavioural_evidence(
                        behavioural_evidence
                    )
                ),
                "confidence_note": (
                    "ML confidence refers to the ML prediction, "
                    "not necessarily the final attack category."
                )
            },

            "explainability": self.format_shap(
                xai_result
            ),

            "collective_memory": self.format_memory(
                memory_rows
            ),

            "digital_twin": self.format_digital_twin(
                simulation_result
            )
        }
