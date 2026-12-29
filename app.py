
from flask import Flask, render_template_string
from src.parser import parse_file
from src.normalizer import normalize_all
from src.rules import run_all_rules
from src.alerts import generate_alerts
from src.storage import save_alerts_to_csv, save_bad_records

app = Flask(__name__)


def analyze_logs():
    log_file = "data/sample_logs.csv"

    valid_records, bad_records = parse_file(log_file)

    if bad_records:
        save_bad_records(bad_records)

    events = normalize_all(valid_records)
    rule_matches = run_all_rules(events)
    alerts = generate_alerts(rule_matches)

    if alerts:
        save_alerts_to_csv(alerts)

    return valid_records, bad_records, events, alerts


HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>Security Log Analyzer</title>

    <style>
        body {
            background: #101010;
            color: white;
            font-family: Arial, sans-serif;
            margin: 0;
            padding: 30px;
        }

        .welcome {
            background: linear-gradient(135deg, #351717, #171717);
            border: 1px solid #713333;
            border-left: 5px solid #d71920;
            border-radius: 10px;
            padding: 25px;
            margin-bottom: 30px;
        }

        .welcome h1 {
            color: #ffffff;
            font-size: 27px;
            margin: 0 0 10px 0;
        }

        .welcome p {
            color: #e6aaaa;
            font-size: 15px;
            margin: 0;
        }

        .welcome-label {
            color: #ff7777;
            font-size: 11px;
            letter-spacing: 3px;
            margin-top: 15px;
        }

        .subtitle {
            color: #aaa;
        }

        .cards {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 15px;
            margin: 25px 0;
        }

        .card {
            background: #202020;
            padding: 22px;
            border-left: 4px solid #e32636;
            border-radius: 8px;
        }

        .number {
            font-size: 30px;
            font-weight: bold;
        }

        h2 {
            color: #ff4545;
            margin-top: 35px;
        }

        table {
            width: 100%;
            border-collapse: collapse;
            background: #202020;
        }

        th, td {
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #383838;
        }

        th {
            background: #351717;
            color: #ff7777;
        }

        .high {
            color: #ff4444;
            font-weight: bold;
        }

        .medium {
            color: orange;
            font-weight: bold;
        }

        .button {
            background: #d71920;
            color: white;
            padding: 12px 20px;
            border: none;
            border-radius: 5px;
            cursor: pointer;
            font-size: 15px;
        }

        .button:hover {
            background: #a51219;
        }

        @media(max-width: 750px) {
            .cards {
                grid-template-columns: repeat(2, 1fr);
            }
        }
    </style>
</head>

<body>

    <div class="welcome">
        <h1>Security Log Analyzer</h1>
        <p>Intelligent Log Monitoring &amp; Threat Detection</p>
        <div class="welcome-label">
            SECURITY MONITORING DASHBOARD
        </div>
    </div>

    <h1>SECURITY LOG ANALYZER</h1>
    <p class="subtitle">Real-Time Security Monitoring Dashboard</p>

    <form method="get">
        <button class="button">Run Log Analysis</button>
    </form>

    <div class="cards">

        <div class="card">
            <p>Total Records</p>
            <div class="number">{{ total_records }}</div>
        </div>

        <div class="card">
            <p>Valid Records</p>
            <div class="number">{{ valid }}</div>
        </div>

        <div class="card">
            <p>Bad Records</p>
            <div class="number">{{ bad }}</div>
        </div>

        <div class="card">
            <p>Normalized Events</p>
            <div class="number">{{ total_events }}</div>
        </div>

        <div class="card">
            <p>Security Alerts</p>
            <div class="number">{{ total_alerts }}</div>
        </div>

    </div>

    <h2>Detection Rules Status</h2>

    <div class="cards">
        <div class="card">
            <p>R1 - Repeated Failed Logins</p>
            <div class="number">{{ rule_counts['R1'] }}</div>
        </div>

        <div class="card">
            <p>R2 - Successful Login After Failures</p>
            <div class="number">{{ rule_counts['R2'] }}</div>
        </div>

        <div class="card">
            <p>R3 - Privileged Changes</p>
            <div class="number">{{ rule_counts['R3'] }}</div>
        </div>

        <div class="card">
            <p>R4 - Unusual Event Volume</p>
            <div class="number">{{ rule_counts['R4'] }}</div>
        </div>
    </div>

    <h2>Security Alerts</h2>

    <table>
        <tr>
            <th>Alert ID</th>
            <th>Rule</th>
            <th>Severity</th>
            <th>Entity</th>
            <th>Reason</th>
        </tr>

        {% for alert in alerts %}
        <tr>
            <td>{{ alert.alert_id }}</td>
            <td>{{ alert.rule_id }} - {{ alert.rule_name }}</td>
            <td class="{{ alert.severity.lower() }}">
                {{ alert.severity }}
            </td>
            <td>{{ alert.entity }}</td>
            <td>{{ alert.reason }}</td>
        </tr>

        {% else %}
        <tr>
            <td colspan="5">No security alerts found.</td>
        </tr>
        {% endfor %}
    </table>

    <h2>Bad Records</h2>

    <table>
        <tr>
            <th>Line</th>
            <th>Raw Record</th>
            <th>Reason</th>
        </tr>

        {% for record in bad_records %}
        <tr>
            <td>{{ record.get('line', '') }}</td>
            <td>{{ record.get('raw', '') }}</td>
            <td>{{ record.get('reason', '') }}</td>
        </tr>

        {% else %}
        <tr>
            <td colspan="3">No bad records found.</td>
        </tr>
        {% endfor %}
    </table>

</body>
</html>
"""


@app.route("/")
def dashboard():
    valid_records, bad_records, events, alerts = analyze_logs()

    rule_counts = {
        "R1": sum(1 for a in alerts if a["rule_id"] == "R1"),
        "R2": sum(1 for a in alerts if a["rule_id"] == "R2"),
        "R3": sum(1 for a in alerts if a["rule_id"] == "R3"),
        "R4": sum(1 for a in alerts if a["rule_id"] == "R4")
    }

    total_records = len(valid_records) + len(bad_records)

    return render_template_string(
        HTML,
        total_records=total_records,
        valid=len(valid_records),
        bad=len(bad_records),
        total_events=len(events),
        total_alerts=len(alerts),
        alerts=alerts,
        rule_counts=rule_counts,
        bad_records=bad_records
    )


if __name__ == "__main__":
    app.run(debug=True)
