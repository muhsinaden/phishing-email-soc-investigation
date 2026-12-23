from phishing_triage.ioc_extractor import extract_iocs


def test_extract_url_and_domain():
    text = "Visit https://secure-account.example.test/login"

    result = extract_iocs(text)

    assert result["urls"] == [
        "https://secure-account.example.test/login"
    ]
    assert "secure-account.example.test" in result["domains"]


def test_email_address_domain_is_not_extracted():
    text = "Contact analyst@example.com"

    result = extract_iocs(text)

    assert "example.com" not in result["domains"]


def test_extract_valid_ip():
    text = "Reference IP: 203.0.113.10"

    result = extract_iocs(text)

    assert "203.0.113.10" in result["ips"]


def test_invalid_ip_is_ignored():
    text = "Invalid IP: 999.999.999.999"

    result = extract_iocs(text)

    assert "999.999.999.999" not in result["ips"]
