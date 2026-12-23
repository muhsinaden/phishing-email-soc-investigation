def classify_incident(iocs, threat_intel_results):
    """Classify a suspicious email based on its indicators."""

    score = 0
    findings = []

    # Evaluate extracted URLs.
    for url in iocs.get("urls", []):
        findings.append(f"Suspicious URL identified: {url}")
        score += 2

    # Evaluate extracted IP addresses.
    for ip in iocs.get("ips", []):
        findings.append(f"IP address identified: {ip}")
        score += 1

    # Evaluate VirusTotal results.
    for category, indicators in threat_intel_results.items():

        for indicator, result in indicators.items():

            if "error" in result:
                findings.append(
                    f"Threat intelligence unavailable for {indicator}"
                )
                continue

            malicious = 0

            for item in result.get("data", []):
                stats = item.get("attributes", {}).get(
                    "last_analysis_stats", {}
                )

                malicious += stats.get("malicious", 0)

            if malicious >= 5:
                score += 5
                findings.append(
                    f"High-confidence malicious indicator: {indicator}"
                )

            elif malicious > 0:
                score += 3
                findings.append(
                    f"Potentially malicious indicator: {indicator}"
                )

    # Assign risk level.
    if score >= 10:
        severity = "CRITICAL"

    elif score >= 6:
        severity = "HIGH"

    elif score >= 3:
        severity = "MEDIUM"

    else:
        severity = "LOW"

    return {
        "severity": severity,
        "score": score,
        "findings": findings
    }
