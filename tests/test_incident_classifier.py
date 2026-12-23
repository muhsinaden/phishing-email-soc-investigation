from phishing_triage.incident_classifier import classify_incident


def test_no_detections_returns_low_risk():
    result = classify_incident({}, {})

    assert result["severity"] == "LOW"
    assert result["score"] == 0


def test_malicious_detection_increases_risk():
    results = {
        "urls": {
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
    }

    result = classify_incident({}, results)

    assert result["severity"] == "MEDIUM"
    assert result["score"] == 5


def test_suspicious_detection_is_identified():
    results = {
        "domains": {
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
    }

    result = classify_incident({}, results)

    assert result["severity"] == "LOW"
    assert any(
        "Suspicious activity reported" in finding
        for finding in result["findings"]
    )
