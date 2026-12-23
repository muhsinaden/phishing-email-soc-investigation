def format_threat_intelligence(threat_results):
    """Create a concise summary of VirusTotal results."""

    summary = []

    for category, indicators in threat_results.items():
        for indicator, result in indicators.items():

            if not isinstance(result, dict) or "error" in result:
                summary.append({
                    "category": category,
                    "indicator": indicator,
                    "status": "UNAVAILABLE",
                    "malicious": 0,
                    "suspicious": 0,
                })
                continue

            malicious = 0
            suspicious = 0
            total_engines = 0

            for item in result.get("data", []):
                stats = item.get("attributes", {}).get(
                    "last_analysis_stats", {}
                )

                malicious = max(
                    malicious, stats.get("malicious", 0)
                )
                suspicious = max(
                    suspicious, stats.get("suspicious", 0)
                )
                total_engines = max(
                    total_engines, sum(stats.values())
                )

            if malicious > 0:
                status = "MALICIOUS"
            elif suspicious > 0:
                status = "SUSPICIOUS"
            elif result.get("data"):
                status = "NO_DETECTIONS"
            else:
                status = "NO_RESULTS"

            summary.append({
                "category": category,
                "indicator": indicator,
                "status": status,
                "malicious": malicious,
                "suspicious": suspicious,
                "total_engines": total_engines,
            })

    return summary
