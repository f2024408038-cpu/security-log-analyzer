import uuid
from datetime import datetime

def generate_alerts(rule_matches):
    """Converts raw rule matches into structured security alerts."""
    alerts = []
    
    for match in rule_matches:
        alert = {
            "alert_id": str(uuid.uuid4())[:8], # Generates a short unique ID
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "rule_id": match["rule_id"],
            "rule_name": match["rule_name"],
            "severity": match["severity"],
            "entity": match["entity"],
            "reason": match["reason"]
        }
        alerts.append(alert)
        
    return alerts