
import uuid
from datetime import datetime


def generate_alerts(rule_matches):
    """Convert rule matches into structured security alerts."""

    alerts = []

    for match in rule_matches:
        detected_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        affected_entity = match["entity"]

        evidence_timestamps = [
            timestamp.strftime("%Y-%m-%d %H:%M:%S")
            if hasattr(timestamp, "strftime")
            else str(timestamp)
            for timestamp in match.get("evidence_timestamps", [])
        ]

        alert = {
            "alert_id": str(uuid.uuid4()),
            "detected_at": detected_at,
            "rule_id": match["rule_id"],
            "rule_name": match["rule_name"],
            "severity": match["severity"],
            "affected_entity": affected_entity,
            "evidence_timestamps": "; ".join(evidence_timestamps),
            "reason": match["reason"],

            # Backward compatibility for existing dashboard
            "timestamp": detected_at,
            "entity": affected_entity
        }

        alerts.append(alert)

    return alerts
