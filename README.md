# Phishing Email Investigation & IOC Enrichment Lab

A practical Python-based Security Operations Center (SOC) investigation tool designed to support phishing email triage, Indicator of Compromise (IOC) extraction, VirusTotal threat intelligence enrichment, incident risk classification, and structured reporting.

## Project Overview

This project simulates a Tier 1 SOC analyst workflow for investigating suspicious email messages. It parses `.eml` files, extracts potential indicators, enriches available indicators through the VirusTotal API, assesses investigation findings, and generates a structured JSON report.

Built as a hands-on cybersecurity portfolio project to demonstrate defensive security skills and practical Python development.

## Key Features

- **Email Parsing:** Extracts sender, recipient, subject, reply-to address, date, and message information.
- **IOC Extraction:** Identifies URLs, IPv4 addresses, and domains from email content.
- **Threat Intelligence:** Queries VirusTotal for available IOC intelligence.
- **Incident Classification:** Assigns a risk level based on available investigation findings.
- **JSON Reporting:** Generates structured investigation reports with concise threat intelligence summaries.
- **Automated Testing:** Includes 13 automated tests covering email parsing, IOC extraction, incident classification, and report formatting.
- **Continuous Integration:** Uses GitHub Actions to automatically run tests on repository updates.

## Technologies Used

- Python 3.10+
- VirusTotal API
- Requests
- Python-dotenv
- Pytest
- Git and GitHub
- GitHub Actions

## Investigation Workflow

1. Load a suspicious `.eml` email file.
2. Parse email headers and message content.
3. Extract potential URLs, domains, and IP addresses.
4. Enrich extracted indicators using VirusTotal.
5. Classify the investigation based on available intelligence.
6. Format threat intelligence results.
7. Generate a JSON investigation report.

## Project Structure

```text
phishing-email-soc-investigation/
├── .github/
│   └── workflows/
│       └── python-tests.yml
├── samples/
│   └── sample_phishing.eml
├── src/
│   └── phishing_triage/
│       ├── __init__.py
│       ├── email_parser.py
│       ├── incident_classifier.py
│       ├── ioc_extractor.py
│       ├── main.py
│       ├── report_formatter.py
│       └── threat_intel.py
├── tests/
│   ├── test_email_parser.py
│   ├── test_incident_classifier.py
│   ├── test_ioc_extractor.py
│   └── test_report_formatter.py
├── .env.example
├── .gitignore
├── pyproject.toml
├── README.md
└── requirements.txt
```

## Installation and Usage

### 1. Clone the repository

```bash
git clone https://github.com/muhsinaden/phishing-email-soc-investigation.git
cd phishing-email-soc-investigation
```

### 2. Create and activate a virtual environment

```bash
python -m venv .venv
```

Windows:

```bash
.venv\Scripts\activate
```

### 3. Install the project

```bash
python -m pip install -e ".[test]" .
```

### 4. Configure VirusTotal API access

Copy `.env.example` to `.env` and add your own VirusTotal API key:

```env
VT_API_KEY=your_virustotal_api_key_here
```

Never commit your real API key to GitHub.

### 5. Run an investigation

```bash
phishing-triage samples/sample_phishing.eml
```

The tool generates a JSON report in:

```text
reports/investigation_report.json
```

## Automated Testing

Install the testing dependencies:

```bash
python -m pip install -e ".[test]"
```

Run the tests:

```bash
pytest -v
```

Test coverage includes:

- Email header and body parsing.
- Multipart email parsing.
- Handling missing email files.
- URL and domain extraction.
- Excluding domains found inside email addresses.
- Valid and invalid IPv4 address handling.
- Incident risk classification.
- Malicious and suspicious detection handling.
- Threat intelligence report formatting.
- Handling unavailable threat intelligence results.

**Latest verified result: 13 tests passed.**

GitHub Actions automatically executes the test suite when changes are pushed to the main branch or submitted through a pull request.

## Safety and Limitations

- Uses synthetic or sanitized email samples.
- Does not execute suspicious attachments.
- Does not directly open potentially malicious URLs.
- Uses VirusTotal for external threat intelligence lookup.
- A lack of malicious detections does not establish that an email or indicator is safe.
- Risk classifications depend on available investigation evidence and should be reviewed by an analyst.

## Project Status

Core email parsing, IOC extraction, VirusTotal integration, incident classification, JSON reporting, automated testing, and GitHub Actions CI are implemented.

Further improvements may expand investigation coverage, test coverage, and reporting capabilities.

## Author

**Muhsin Mohamed Aden**

Aspiring SOC Analyst | CompTIA Security+ | Blue Team Level 1 (BTL1)
