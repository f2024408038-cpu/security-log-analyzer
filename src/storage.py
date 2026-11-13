import csv
import os

def save_alerts_to_csv(alerts, output_path="output/alerts.csv"):
    """Saves the generated alerts to a CSV file."""
    # Ensure output directory exists
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    
    fieldnames = ["alert_id", "timestamp", "rule_id", "rule_name", "severity", "entity", "reason"]
    
    try:
        with open(output_path, mode='w', newline='', encoding='utf-8') as file:
            writer = csv.DictWriter(file, fieldnames=fieldnames)
            writer.writeheader()
            for alert in alerts:
                writer.writerow(alert)
        print(f"[+] Successfully saved {len(alerts)} alerts to {output_path}")
    except Exception as e:
        print(f"[-] Error saving alerts: {e}")

def save_bad_records(bad_records, output_path="output/bad_records.csv"):
    """Saves malformed or unparsed log rows to a CSV file."""
    if not bad_records:
        return
        
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    fieldnames = ["line", "raw", "reason"]
    
    try:
        with open(output_path, mode='w', newline='', encoding='utf-8') as file:
            writer = csv.DictWriter(file, fieldnames=fieldnames)
            writer.writeheader()
            for record in bad_records:
                writer.writerow(record)
        print(f"[+] Saved {len(bad_records)} bad records to {output_path}")
    except Exception as e:
        print(f"[-] Error saving bad records: {e}")