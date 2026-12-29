
import csv
from datetime import datetime 


def is_valid_timestamp(timestamp_str):
    """Check valid datetime format."""
    try:
        datetime.strptime(
            timestamp_str.strip(),
            "%Y-%m-%d %H:%M:%S"
        )
        return True
    except ValueError:
        return False


def parse_file(file_path):
    """Read log file and separate valid and bad records."""

    valid_records = []
    bad_records = []

    try:
        with open(file_path, mode="r", encoding="utf-8-sig", newline="") as file:

            reader = csv.reader(file)

            header = None
            header_line = 0

            # Skip blank lines and find the actual header
            for line_num, row in enumerate(reader, start=1):
                if row and any(field.strip() for field in row):
                    header = row
                    header_line = line_num
                    break

            if not header:
                return valid_records, [{
                    "line": 1,
                    "reason": "Empty file or missing header"
                }]

            # Read records after the header
            for line_num, row in enumerate(
                reader,
                start=header_line + 1
            ):

                # Skip blank lines
                if not row or not any(field.strip() for field in row):
                    continue

                if len(row) != 5:
                    bad_records.append({
                        "line": line_num,
                        "raw": ",".join(row),
                        "reason": f"Expected 5 fields, got {len(row)}"
                    })
                    continue

                timestamp, event_type, username, source_ip, message = [
                    field.strip() for field in row
                ]

                if not is_valid_timestamp(timestamp):
                    bad_records.append({
                        "line": line_num,
                        "raw": ",".join(row),
                        "reason": f"Invalid timestamp format: {timestamp}"
                    })
                    continue

                valid_records.append((
                    timestamp,
                    event_type,
                    username,
                    source_ip,
                    message
                ))

    except FileNotFoundError:
        bad_records.append({
            "line": 0,
            "reason": f"File not found: {file_path}"
        })

    return valid_records, bad_records
