from datetime import timedelta

def rule_r1_repeated_failures(events, threshold=5, window_minutes=10):
    """R1: Detects N or more failed logins by the same user/IP within a time window."""
    matches = []
    # Dictionary to store failure timestamps per entity (username, source_ip)
    failures = {}
    
    for event in events:
        if event["event_type"] == "LOGIN_FAIL":
            key = (event["username"], event["source_ip"])
            if key not in failures:
                failures[key] = []
            failures[key].append(event["timestamp"])
            
    for (username, source_ip), timestamps in failures.items():
        timestamps.sort()
        # Slide a time window across timestamps
        for i in range(len(timestamps)):
            window_start = timestamps[i]
            window_end = window_start + timedelta(minutes=window_minutes)
            
            # Count how many failures fall within this window
            window_timestamps = [t for t in timestamps if window_start <= t <= window_end]
            
            if len(window_timestamps) >= threshold:
                matches.append({
                    "rule_id": "R1",
                    "rule_name": "Repeated failed logins",
                    "severity": "HIGH" if len(window_timestamps) >= threshold * 2 else "MEDIUM",
                    "entity": f"{username}@{source_ip}",
                    "evidence_timestamps": window_timestamps,
                    "reason": f"{len(window_timestamps)} failed logins within {window_minutes} minutes (threshold {threshold})"
                })
                break  # Avoid duplicate alerts for the same burst
                
    return matches

def run_all_rules(events):
    """Runs all detection rules against the normalized events."""
    all_matches = []
    
    # Run Rule 1 (Repeated failed logins)
    r1_matches = rule_r1_repeated_failures(events, threshold=5, window_minutes=10)
    all_matches.extend(r1_matches)
    
    return all_matches