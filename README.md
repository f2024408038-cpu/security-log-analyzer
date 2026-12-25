 

## Installation and Setup

### Requirements
- Python 3.14 or compatible Python version
- Flask 3.0 or higher
- Pytest 8.0 or higher

### Install Dependencies
Open the project folder in Visual Studio Code and run:

```bash
pip install -r requirements.txt
```

## How to Run the Project

### Run Security Log Analyzer
```bash
python main.py
```

### Run the Web Dashboard
```bash
python app.py
```

### Run Automated Tests
```bash
python -m pytest -v
```

### Run Evaluation
```bash
python evaluate.py
```

## Detection Rules and Configurable Thresholds

The system uses four detection rules:

| Rule | Suspicious Activity | Threshold | Severity |
|---|---|---|---|
| R1 | Repeated failed logins | 5 failures within 10 minutes | Medium / High |
| R2 | Successful login after repeated failures | 5 failures followed by success within 10 minutes | High |
| R3 | Privilege or account changes | Detects specified privileged events | High |
| R4 | Unusual event volume | 20 events within 10 minutes | Medium |

Threshold values for R1, R2, and R4 are maintained in `src/config.py`. This allows detection settings to be adjusted centrally.

## Output Files

The project generates the following CSV files:

- `output/alerts.csv` — Stores detected security alerts.
- `output/bad_records.csv` — Stores invalid or malformed log records.
- `output/evaluation_results.csv` — Stores expected and actual evaluation results.

Each alert contains an alert ID, detection timestamp, rule ID, rule name, severity, affected entity, evidence timestamps, and reason.

## Testing and Performance Evaluation

The project includes positive, negative, boundary, malformed input, integration, repeatability, and performance tests.

A performance test was conducted using 10,000 synthetic log records. The observed processing time was approximately 0.90 seconds in the local test environment.

## Evaluation Results

The evaluation used six synthetic test scenarios.

| Metric | Result |
|---|---:|
| True Positives (TP) | 4 |
| False Positives (FP) | 0 |
| True Negatives (TN) | 2 |
| False Negatives (FN) | 0 |
| Precision | 100% |
| Recall | 100% |
| F1 Score | 100% |
| False Positive Rate | 0% |

These results represent the six prepared synthetic scenarios and do not establish real-world detection accuracy.

## Limitations

- Evaluation is based on a limited synthetic dataset.
- Detection depends on predefined rules and thresholds.
- New attack patterns may require additional detection rules.
- Real-world performance may differ from synthetic test results.

## Project Environment

- Operating System: Windows
- Programming Language: Python
- Web Framework: Flask
- Testing Framework: Pytest
- Development Environment: Visual Studio Code
