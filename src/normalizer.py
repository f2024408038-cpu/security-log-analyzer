from datetime import datetime

def normalize(raw_record):
    """Converts a raw tuple into a standardized event dictionary."""
    timestamp_str, event_type, username, source_ip, message = raw_record
    
    # Convert string timestamp to Python datetime object
    dt_obj = datetime.strptime(timestamp_str.strip(), "%Y-%m-%d %H:%M:%S")
    
    event = {
        "timestamp": dt_obj,
        "event_type": event_type.strip().upper(),
        "username": username.strip().lower(),
        "source_ip": source_ip.strip(),
        "message": message.strip(),
        "raw": raw_record
    }
    return event

def normalize_all(raw_records):
    """Normalizes a list of raw records into standard events."""
    events = []
    for record in raw_records:
        try:
            events.append(normalize(record))
        except Exception:
            pass  # Skip if any unexpected format issue occurs
    return events