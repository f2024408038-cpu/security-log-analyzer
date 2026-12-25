
import csv
from datetime import datetime, timedelta

from src.parser import parse_file
from src.normalizer import normalize_all
from src.rules import (
    rule_r1_repeated_failures,
    rule_r2_success_after_failures,
    rule_r3_privileged_changes,
    rule_r4_unusual_event_volume,
    run_all_rules,
)
from src.alerts import generate_alerts
from src.storage import save_alerts_to_csv


def make_event(event_type, minute, username="testuser",
               source_ip="192.168.1.10"):
    return {
        "timestamp": datetime(2026, 1, 1, 10, 0, 0)
        + timedelta(minutes=minute),
        "event_type": event_type,
        "username": username,
        "source_ip": source_ip,
        "message": "Test event",
    }


# 1. Boundary testing: below, at and above threshold
def test_r1_boundary_below_threshold():
    events = [make_event("LOGIN_FAIL", i) for i in range(4)]
    assert rule_r1_repeated_failures(events, 5, 10) == []


def test_r1_boundary_at_threshold():
    events = [make_event("LOGIN_FAIL", i) for i in range(5)]
    assert len(rule_r1_repeated_failures(events, 5, 10)) == 1


def test_r1_boundary_above_threshold():
    events = [make_event("LOGIN_FAIL", i) for i in range(6)]
    assert len(rule_r1_repeated_failures(events, 5, 10)) == 1


# 2. Negative testing
def test_r2_no_success_after_failures():
    events = [make_event("LOGIN_FAIL", i) for i in range(4)]
    assert rule_r2_success_after_failures(events) == []


def test_r3_no_privileged_change():
    events = [make_event("LOGIN_SUCCESS", 0)]
    assert rule_r3_privileged_changes(events) == []


def test_r4_below_event_volume_threshold():
    events = [make_event("LOGIN_SUCCESS", i) for i in range(19)]
    assert rule_r4_unusual_event_volume(events, 20, 10) == []


# 3. Integration testing
def test_complete_pipeline_and_saved_alerts(tmp_path):
    log_file = tmp_path / "logs.csv"
    output_file = tmp_path / "alerts.csv"

    rows = [
        ["timestamp", "event_type", "username", "source_ip", "message"]
    ]

    for i in range(5):
        rows.append([
            f"2026-01-01 10:0{i}:00",
            "LOGIN_FAIL",
            "testuser",
            "192.168.1.10",
            "Failed login",
        ])

    with log_file.open("w", newline="", encoding="utf-8") as file:
        csv.writer(file).writerows(rows)

    valid_records, bad_records = parse_file(log_file)
    assert len(valid_records) == 5
    assert len(bad_records) == 0

    events = normalize_all(valid_records)
    assert len(events) == 5

    matches = run_all_rules(events)
    alerts = generate_alerts(matches)

    assert len(alerts) == 1

    save_alerts_to_csv(alerts, str(output_file))

    with output_file.open(
        "r", newline="", encoding="utf-8"
    ) as file:
        saved_alerts = list(csv.DictReader(file))

    assert len(saved_alerts) == len(alerts)


# 4. Repeatability testing
def test_rule_results_are_repeatable():
    events = [make_event("LOGIN_FAIL", i) for i in range(5)]

    first_result = run_all_rules(events)
    second_result = run_all_rules(events)

    assert first_result == second_result
