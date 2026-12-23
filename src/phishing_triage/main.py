import argparse
import json
from pathlib import Path

from phishing_triage.email_parser import parse_email
from phishing_triage.ioc_extractor import extract_iocs
from phishing_triage.threat_intel import enrich_iocs
from phishing_triage.incident_classifier import classify_incident
from phishing_triage.report_formatter import format_threat_intelligence


def investigate_email(file_path):
    """Run the complete phishing email investigation."""

    print("[1] Parsing email...")
    email_data = parse_email(file_path)

    print("[2] Extracting indicators...")

    email_text = "\n".join([
        email_data.get("subject", ""),
        email_data.get("from", ""),
        email_data.get("to", ""),
        email_data.get("reply_to", ""),
        email_data.get("body", ""),
    ])

    iocs = extract_iocs(email_text)

    print("[3] Enriching indicators with VirusTotal...")
    threat_results = enrich_iocs(iocs)

    print("[4] Classifying incident...")
    classification = classify_incident(iocs, threat_results)

    print("[5] Formatting threat intelligence report...")
    threat_summary = format_threat_intelligence(threat_results)

    return {
        "email": email_data,
        "indicators": iocs,
        "threat_intelligence": threat_summary,
        "classification": classification,
    }


def main():
    parser = argparse.ArgumentParser(
        description="SOC Phishing Email Investigation Tool"
    )

    parser.add_argument(
        "email",
        help="Path to the suspicious .eml file"
    )

    args = parser.parse_args()

    try:
        report = investigate_email(args.email)

        output_dir = Path("reports")
        output_dir.mkdir(exist_ok=True)

        output_file = output_dir / "investigation_report.json"

        output_file.write_text(
            json.dumps(report, indent=4),
            encoding="utf-8"
        )

        print("\nInvestigation completed.")
        print("Risk level:", report["classification"]["severity"])
        print("Report saved to:", output_file)

    except Exception as error:
        parser.exit(1, f"Investigation failed: {error}\n")


if __name__ == "__main__":
    main()
