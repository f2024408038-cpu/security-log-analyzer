
# Security Log Analyzer

## Project Introduction
Security Log Analyzer is a Python-based cybersecurity tool that analyzes security logs and detects suspicious activities.

## Project Objectives
- Analyze security log files.
- Detect suspicious login attempts.
- Identify privileged changes.
- Generate security alerts.
- Store alerts in CSV format.

## Problem Statement
Manually checking security logs is time-consuming and makes it difficult to identify suspicious activities.

## Proposed Solution
Our project automatically reads, processes, and analyzes security logs and generates alerts when suspicious activities are detected.

## Technologies Used
- Python
- Visual Studio Code
- GitHub
- CSV
- Pytest

## Main Features
1. Log parsing
2. Data normalization
3. Repeated failed login detection
4. Successful login after failures detection
5. Privilege change detection
6. Unusual event volume detection
7. CSV alert storage

## Project Structure
- data/
- output/
- src/
- tests/
- main.py
- README.md

## Testing
Automated parser and detection rule tests are implemented using Pytest.

## Future Improvements
- Add more detection rules.
- Improve alert reporting.
- Develop a graphical dashboard.
- Add more comprehensive security log datasets.

## Conclusion
Security Log Analyzer helps identify suspicious activities through automated security log analysis.
