
from datetime import datetime, timedelta

from src.rules import (
    rule_r1_repeated_failures,
    rule_r2_success_after_failures,
    rule_r3_privileged_changes,
    rule_r4_unusual_event_volume
)


def make_event(event_type, time, username="alice",
               source_ip="192.168.1.10"):

    return {
        "timestamp": time,
        "event_type": event_type,
        "username": username,
        "source_ip": source_ip,
        "message": "Test event"
    }


def test_r1_detects_repeated_failures():
    start = datetime(2024, 1, 15, 10, 0, 0)

    events = [
        make_event("LOGIN_FAIL", start + timedelta(minutes=i))
        for i in range(5)
    ]

    result = rule_r1_repeated_failures(events)

    assert len(result) == 1
    assert result[0]["rule_id"] == "R1"


def test_r1_no_alert_below_threshold():
    start = datetime(2024, 1, 15, 10, 0, 0)

    events = [
        make_event("LOGIN_FAIL", start + timedelta(minutes=i))
        for i in range(3)
    ]

    result = rule_r1_repeated_failures(events)

    assert len(result) == 0


def test_r2_detects_success_after_failures():
    start = datetime(2024, 1, 15, 10, 0, 0)

    events = [
        make_event("LOGIN_FAIL", start + timedelta(minutes=i))
        for i in range(5)
    ]

    events.append(
        make_event("LOGIN_SUCCESS", start + timedelta(minutes=6))
    )

    result = rule_r2_success_after_failures(events)

    assert len(result) == 1
    assert result[0]["rule_id"] == "R2"


def test_r3_detects_privileged_changes():
    event = make_event(
        "PRIVILEGE_CHANGE",
        datetime(2024, 1, 15, 10, 0, 0)
    )

    result = rule_r3_privileged_changes([event])

    assert len(result) == 1
    assert result[0]["rule_id"] == "R3"


def test_r4_detects_unusual_event_volume():
    start = datetime(2024, 1, 15, 10, 0, 0)

    events = [
        make_event("LOGIN_FAIL", start + timedelta(seconds=i))
        for i in range(20)
    ]

    result = rule_r4_unusual_event_volume(events)

    assert len(result) == 1
    assert result[0]["rule_id"] == "R4"
