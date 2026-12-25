
from datetime import timedelta
from src.config import RULE_CONFIG


# R1: Repeated failed logins
def rule_r1_repeated_failures(events, threshold=5, window_minutes=10):
    matches = []
    failures = {}

    for event in events:
        if event["event_type"] == "LOGIN_FAIL":
            key = (event["username"], event["source_ip"])
            failures.setdefault(key, []).append(event["timestamp"])

    for (username, source_ip), timestamps in failures.items():
        timestamps.sort()

        for i in range(len(timestamps)):
            window_start = timestamps[i]
            window_end = window_start + timedelta(minutes=window_minutes)

            window_timestamps = [
                t for t in timestamps
                if window_start <= t <= window_end
            ]

            if len(window_timestamps) >= threshold:
                matches.append({
                    "rule_id": "R1",
                    "rule_name": "Repeated failed logins",
                    "severity": (
                        "HIGH"
                        if len(window_timestamps) >= threshold * 2
                        else "MEDIUM"
                    ),
                    "entity": f"{username}@{source_ip}",
                    "evidence_timestamps": window_timestamps,
                    "reason": (
                        f"{len(window_timestamps)} failed logins "
                        f"within {window_minutes} minutes"
                    )
                })
                break

    return matches


# R2: Successful login after repeated failures
def rule_r2_success_after_failures(events, threshold=5, window_minutes=10):
    matches = []

    for event in events:
        if event["event_type"] == "LOGIN_SUCCESS":
            username = event["username"]
            source_ip = event["source_ip"]
            success_time = event["timestamp"]

            failures = [
                e["timestamp"] for e in events
                if e["event_type"] == "LOGIN_FAIL"
                and e["username"] == username
                and e["source_ip"] == source_ip
                and success_time - timedelta(minutes=window_minutes)
                    <= e["timestamp"] < success_time
            ]

            if len(failures) >= threshold:
                matches.append({
                    "rule_id": "R2",
                    "rule_name": "Successful login after failures",
                    "severity": "HIGH",
                    "entity": f"{username}@{source_ip}",
                    "evidence_timestamps": failures + [success_time],
                    "reason": (
                        f"Successful login after {len(failures)} "
                        "failed attempts"
                    )
                })

    return matches


# R3: Privileged account changes
def rule_r3_privileged_changes(events):
    matches = []

    for event in events:
        if event["event_type"] in (
            "ACCOUNT_CREATED",
            "PRIVILEGE_CHANGE"
        ):
            matches.append({
                "rule_id": "R3",
                "rule_name": "Privileged account changes",
                "severity": "HIGH",
                "entity": f"{event['username']}@{event['source_ip']}",
                "evidence_timestamps": [event["timestamp"]],
                "reason": (
                    f"Sensitive event detected: {event['event_type']}"
                )
            })

    return matches


# R4: Unusual event volume
def rule_r4_unusual_event_volume(events, threshold=20, window_minutes=10):
    matches = []
    alerted_ips = set()

    for event in events:
        ip = event["source_ip"]

        if ip in alerted_ips:
            continue

        current_time = event["timestamp"]

        recent_events = [
            e for e in events
            if e["source_ip"] == ip
            and current_time - timedelta(minutes=window_minutes)
                <= e["timestamp"] <= current_time
        ]

        if len(recent_events) >= threshold:
            matches.append({
                "rule_id": "R4",
                "rule_name": "Unusual event volume",
                "severity": "MEDIUM",
                "entity": ip,
                "evidence_timestamps": [
                    e["timestamp"] for e in recent_events
                ],
                "reason": (
                    f"{len(recent_events)} events from one IP "
                    f"within {window_minutes} minutes"
                )
            })

            alerted_ips.add(ip)

    return matches


# Run all rules using configurable thresholds
def run_all_rules(events, config=None):
    if config is None:
        config = RULE_CONFIG

    all_matches = []

    r1_config = config["R1"]
    r2_config = config["R2"]
    r4_config = config["R4"]

    all_matches.extend(
        rule_r1_repeated_failures(
            events,
            threshold=r1_config["threshold"],
            window_minutes=r1_config["window_minutes"]
        )
    )

    all_matches.extend(
        rule_r2_success_after_failures(
            events,
            threshold=r2_config["threshold"],
            window_minutes=r2_config["window_minutes"]
        )
    )

    all_matches.extend(rule_r3_privileged_changes(events))

    all_matches.extend(
        rule_r4_unusual_event_volume(
            events,
            threshold=r4_config["threshold"],
            window_minutes=r4_config["window_minutes"]
        )
    )

    return all_matches
