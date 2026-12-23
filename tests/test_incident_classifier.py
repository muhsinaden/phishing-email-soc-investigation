from phishing_triage.incident_classifier import classify_incident


def test_no_detections_returns_low_risk():
    result = classify_incident({})
    assert result["risk_level"] == "LOW"


def test_malicious_detection_increases_risk():
    results = {
        "https://malicious.example": {
            "data": [
                {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 5,
                            "suspicious": 0,
                        }
                    }
                }
            ]
        }
    }

    result = classify_incident(results)
    assert result["risk_level"] in ("MEDIUM", "HIGH")


def test_suspicious_detection_is_identified():
    results = {
        "example.test": {
            "data": [
                {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 0,
                            "suspicious": 3,
                        }
                    }
                }
            ]
        }
    }

    result = classify_incident(results)
    assert result["risk_level"] in ("MEDIUM", "HIGH")
