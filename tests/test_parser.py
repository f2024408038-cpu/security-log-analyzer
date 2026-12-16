import csv
from datetime import datetime

def is_valid_timestamp(timestamp_str):
    """Check if the string is a valid datetime format: YYYY-MM-DD HH:MM:SS"""
    try:
        datetime.strptime(timestamp_str.strip(), "%Y-%m-%d %H:%M:%S")
        return True
    except ValueError:
        return False

def parse_file(file_path):
    """Reads the log file, separates valid records from malformed ones."""
    valid_records = []
    bad_records = []
    
    try:
        with open(file_path, mode='r', encoding='utf-8') as file:
            reader = csv.reader(file)
            header = next(reader, None) # Skip header
            
            if not header:
                return valid_records, [{"line": 1, "reason": "Empty file or missing header"}]
            
            line_num = 1
            for row in reader:
                line_num += 1
                
                # Check if row has exactly 5 fields
                if len(row) != 5:
                    bad_records.append({
                        "line": line_num,
                        "raw": ",".join(row),
                        "reason": f"Expected 5 fields, got {len(row)}"
                    })
                    continue
                
                timestamp, event_type, username, source_ip, message = [field.strip() for field in row]
                
                # Check if timestamp is valid
                if not is_valid_timestamp(timestamp):
                    bad_records.append({
                        "line": line_num,
                        "raw": ",".join(row),
                        "reason": f"Invalid timestamp format: {timestamp}"
                    })
                    continue
                
                # If everything is okay, add to valid records
                valid_records.append((timestamp, event_type, username, source_ip, message))
                
    except FileNotFoundError:
        bad_records.append({"line": 0, "reason": f"File not found: {file_path}"})
        
    return valid_records, bad_records