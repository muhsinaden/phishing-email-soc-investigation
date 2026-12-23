import os
import time
import requests
from dotenv import load_dotenv

load_dotenv()

VIRUSTOTAL_API = "https://www.virustotal.com/api/v3"


def check_indicator(indicator):
    """Check an IOC against VirusTotal."""

    api_key = os.getenv("VT_API_KEY")

    if not api_key:
        return {"error": "VirusTotal API key not configured"}

    headers = {"x-apikey": api_key}

    try:
        response = requests.get(
            f"{VIRUSTOTAL_API}/search",
            headers=headers,
            params={"query": indicator},
            timeout=15
        )

        response.raise_for_status()
        return response.json()

    except requests.RequestException as error:
        return {"error": str(error)}


def enrich_iocs(iocs):
    """Enrich extracted IOCs using VirusTotal."""

    results = {}

    indicators = [
        (category, indicator)
        for category, values in iocs.items()
        for indicator in values
    ]

    for index, (category, indicator) in enumerate(indicators):

        results.setdefault(category, {})

        results[category][indicator] = check_indicator(indicator)

        if index < len(indicators) - 1:
            time.sleep(15)

    return results
