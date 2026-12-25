
import csv
import os


def save_alerts_to_csv(alerts, output_path="output/alerts.csv"):
    """Save structured security alerts to CSV."""

    fieldnames = [
        "alert_id",
        "detected_at",
        "rule_id",
        "rule_name",
        "severity",
        "affected_entity",
        "evidence_timestamps",
        "reason",
        "timestamp",
        "entity"
    ]

    try:
        folder = os.path.dirname(output_path)
        if folder:
            os.makedirs(folder, exist_ok=True)

        with open(
            output_path,
            mode="w",
            newline="",
            encoding="utf-8"
        ) as file:
            writer = csv.DictWriter(
                file,
                fieldnames=fieldnames,
                extrasaction="ignore"
            )
            writer.writeheader()

            for alert in alerts:
                writer.writerow(alert)

        print(
            f"[+] Successfully saved {len(alerts)} "
            f"alerts to {output_path}"
        )

    except Exception as e:
        print(f"[-] Error saving alerts: {e}")


def save_bad_records(bad_records, output_path="output/bad_records.csv"):
    """Save malformed or unparsed log records."""

    fieldnames = ["line", "raw", "reason"]

    try:
        folder = os.path.dirname(output_path)
        if folder:
            os.makedirs(folder, exist_ok=True)

        with open(
            output_path,
            mode="w",
            newline="",
            encoding="utf-8"
        ) as file:
            writer = csv.DictWriter(file, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(bad_records)

        print(
            f"[+] Saved {len(bad_records)} bad records "
            f"to {output_path}"
        )

    except Exception as e:
        print(f"[-] Error saving bad records: {e}")
