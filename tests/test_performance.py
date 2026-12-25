
import csv
import time
from datetime import datetime, timedelta

from src.parser import parse_file
from src.normalizer import normalize_all
from src.rules import run_all_rules


def test_process_10000_records(tmp_path):
    log_file = tmp_path / "performance_logs.csv"

    start_time = datetime(2026, 1, 1, 10, 0, 0)

    with log_file.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow([
            "timestamp",
            "event_type",
            "username",
            "source_ip",
            "message"
        ])

        for i in range(10000):
            timestamp = start_time + timedelta(seconds=i)

            writer.writerow([
                timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                "SYSTEM_EVENT",
                "performance_user",
                "192.168.1.10",
                "Performance test record"
            ])

    begin = time.perf_counter()

    valid_records, bad_records = parse_file(log_file)
    events = normalize_all(valid_records)
    matches = run_all_rules(events)

    elapsed = time.perf_counter() - begin

    print(f"\nTotal records processed: {len(events)}")
    print(f"Invalid records: {len(bad_records)}")
    print(f"Detection matches: {len(matches)}")
    print(f"Processing time: {elapsed:.4f} seconds")

    assert len(events) == 10000
    assert len(bad_records) == 0
