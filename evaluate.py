
import csv
import os
from datetime import datetime, timedelta

from src.rules import run_all_rules


def make_event(event_type, minute, second=0):
    return {
        "timestamp": datetime(2026, 1, 1, 10, 0, 0)
        + timedelta(minutes=minute, seconds=second),
        "event_type": event_type,
        "username": "testuser",
        "source_ip": "192.168.1.10",
        "message": "Evaluation test event"
    }


def create_scenarios():
    return {
        "Normal_Login": [
            make_event("LOGIN_SUCCESS", 0)
        ],

        "Repeated_Failed_Logins": [
            make_event("LOGIN_FAIL", i) for i in range(5)
        ],

        "Success_After_Failures": [
            *[make_event("LOGIN_FAIL", i) for i in range(5)],
            make_event("LOGIN_SUCCESS", 5)
        ],

        "Privilege_Change": [
            make_event("PRIVILEGE_CHANGE", 0)
        ],

        "High_Event_Volume": [
            make_event("SYSTEM_EVENT", 0, i)
            for i in range(20)
        ],

        "Below_Threshold_Failures": [
            make_event("LOGIN_FAIL", i) for i in range(4)
        ]
    }


def calculate_metric(numerator, denominator):
    if denominator == 0:
        return "N/A"
    return round(numerator / denominator, 4)


def main():
    expected_file = "data/expected_results.csv"
    output_file = "output/evaluation_results.csv"

    scenarios = create_scenarios()
    results = []

    tp = fp = tn = fn = 0

    with open(expected_file, "r", encoding="utf-8-sig") as file:
        expected_rows = list(csv.DictReader(file))

    for row in expected_rows:
        test_case = row["test_case"]
        expected = row["expected_alert"]

        events = scenarios[test_case]
        matches = run_all_rules(events)

        actual = "YES" if matches else "NO"

        expected_rule = row["expected_rule"]
        expected_severity = row["expected_severity"]

        matching_rule = next(
            (match for match in matches
             if match["rule_id"] == expected_rule),
            None
        )

        if expected == "YES" and actual == "YES":
            tp += 1
        elif expected == "NO" and actual == "YES":
            fp += 1
        elif expected == "NO" and actual == "NO":
            tn += 1
        elif expected == "YES" and actual == "NO":
            fn += 1

        rule_check = (
            "PASS"
            if expected == "NO" and actual == "NO"
            else "PASS"
            if matching_rule is not None
            and matching_rule["severity"] == expected_severity
            else "FAIL"
        )

        results.append({
            "test_case": test_case,
            "expected_alert": expected,
            "actual_alert": actual,
            "expected_rule": expected_rule,
            "actual_rules": ";".join(
                match["rule_id"] for match in matches
            ) or "NONE",
            "expected_severity": expected_severity,
            "actual_severity": (
                matching_rule["severity"]
                if matching_rule else "NONE"
            ),
            "rule_check": rule_check
        })

    precision = calculate_metric(tp, tp + fp)
    recall = calculate_metric(tp, tp + fn)
    f1 = (
        "N/A"
        if precision == "N/A" or recall == "N/A"
        or precision + recall == 0
        else round(2 * precision * recall / (precision + recall), 4)
    )
    fpr = calculate_metric(fp, fp + tn)

    os.makedirs("output", exist_ok=True)

    with open(output_file, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=results[0].keys())
        writer.writeheader()
        writer.writerows(results)

    print("\n===== EXPECTED VS ACTUAL RESULTS =====")

    for result in results:
        print(
            f"{result['test_case']}: "
            f"Expected={result['expected_alert']}, "
            f"Actual={result['actual_alert']}, "
            f"Rule Check={result['rule_check']}"
        )

    print("\n===== CONFUSION MATRIX =====")
    print(f"True Positives (TP): {tp}")
    print(f"False Positives (FP): {fp}")
    print(f"True Negatives (TN): {tn}")
    print(f"False Negatives (FN): {fn}")

    print("\n===== EVALUATION METRICS =====")
    print(f"Precision: {precision}")
    print(f"Recall: {recall}")
    print(f"F1 Score: {f1}")
    print(f"False Positive Rate: {fpr}")

    print(f"\nResults saved to: {output_file}")


if __name__ == "__main__":
    main()
