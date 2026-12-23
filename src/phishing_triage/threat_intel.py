import os
import time
import requests


VIRUSTOTAL_API = "https://www.virustotal.com/api/v3"


def check_indicator(indicator):
    """Check an IOC against VirusTotal."""

    api_key = os.getenv("VT_API_KEY")

    if not api_key:
        return {"error": "VirusTotal API key not configured"}

    headers = {
        "x-apikey": api_key
    }

    url = f"{VIRUSTOTAL_API}/search"

    params = {
        "query": indicator
    }

    try:
        response = requests.get(
            url,
            headers=headers,
            params=params,
            timeout=15
        )

        response.raise_for_status()

        data = response.json()

        return data

    except requests.RequestException as error:
        return {"error": str(error)}


def enrich_iocs(iocs):
    """Enrich extracted IOCs using VirusTotal."""

    results = {}

    for category, indicators in iocs.items():

        results[category] = {}

        for indicator in indicators:

            results[category][indicator] = check_indicator(
                indicator
            )

            time.sleep(15)

    return results
