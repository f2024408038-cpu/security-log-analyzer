from src.parser import parse_file
from src.normalizer import normalize_all
from src.rules import run_all_rules
from src.alerts import generate_alerts
from src.storage import save_alerts_to_csv, save_bad_records

def main():
    print("[*] Starting Security Log Analyzer...")
    
    # 1. Parse log file
    log_file = "data/sample_logs.csv"
    valid_records, bad_records = parse_file(log_file)
    print(f"[+] Parsed {len(valid_records)} valid records, found {len(bad_records)} bad records.")
    
    # 2. Save bad records if any
    if bad_records:
        save_bad_records(bad_records)
        
    # 3. Normalize valid records
    events = normalize_all(valid_records)
    print(f"[+] Normalized {len(events)} events.")
    
    # 4. Run detection rules
    rule_matches = run_all_rules(events)
    print(f"[+] Rule evaluation complete. Found {len(rule_matches)} matches.")
    
    # 5. Generate security alerts
    alerts = generate_alerts(rule_matches)
    
    # 6. Save alerts to storage
    if alerts:
        save_alerts_to_csv(alerts)
    else:
        print("[*] No security alerts generated.")
        
    print("[*] Analysis complete!")

if __name__ == "__main__":
    main()