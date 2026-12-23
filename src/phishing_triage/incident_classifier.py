def classify_incident(iocs, threat_intel_results):
    """Classify an email using extracted IOCs and threat intelligence."""

    score = 0
    findings = []

    # Record extracted indicators without automatically treating them as malicious.
    for url in iocs.get("urls", []):
        findings.append(f"URL extracted: {url}")

    for ip in iocs.get("ips", []):
        findings.append(f"IP address extracted: {ip}")

    for domain in iocs.get("domains", []):
        findings.append(f"Domain extracted: {domain}")

    # Evaluate VirusTotal results.
    for category, indicators in threat_intel_results.items():

        for indicator, result in indicators.items():

            if not isinstance(result, dict) or "error" in result:
                findings.append(
                    f"Threat intelligence unavailable for {indicator}"
                )
                continue

            malicious = 0
            suspicious = 0

            for item in result.get("data", []):
                stats = item.get("attributes", {}).get(
                    "last_analysis_stats", {}
                )

                malicious = max(malicious, stats.get("malicious", 0))
                suspicious = max(suspicious, stats.get("suspicious", 0))

            if malicious >= 5:
                score += 5
                findings.append(
                    f"Strong malicious detection: {indicator} "
                    f"({malicious} detections)"
                )

            elif malicious > 0:
                score += 3
                findings.append(
                    f"Malicious detection reported: {indicator} "
                    f"({malicious} detections)"
                )

            elif suspicious > 0:
                score += 1
                findings.append(
                    f"Suspicious activity reported: {indicator}"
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

    if score == 0:
        findings.append(
            "No malicious detections were returned by available "
            "threat intelligence results. This does not prove the email is safe."
        )

    return {
        "severity": severity,
        "score": score,
        "findings": findings
    }
