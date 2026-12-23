from phishing_triage.email_parser import parse_email


def test_parse_email_headers_and_body(tmp_path):
    email_content = """From: sender@example.com
To: analyst@example.com
Subject: Suspicious Login
Reply-To: reply@example.test
Date: Tue, 22 Dec 2026 09:30:00 +0000
Message-ID: <test123@example.com>
Content-Type: text/plain; charset="utf-8"

Please verify your account immediately.
"""

    email_file = tmp_path / "sample.eml"
    email_file.write_text(email_content, encoding="utf-8")

    result = parse_email(email_file)

    assert result["subject"] == "Suspicious Login"
    assert result["from"] == "sender@example.com"
    assert result["to"] == "analyst@example.com"
    assert result["reply_to"] == "reply@example.test"
    assert "Please verify your account" in result["body"]
    assert result["message_id"] == "<test123@example.com>"


def test_parse_multipart_email(tmp_path):
    email_content = b"""From: sender@example.com
To: analyst@example.com
Subject: Multipart Test
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="boundary123"

--boundary123
Content-Type: text/plain; charset="utf-8"

This is the plain text email body.
--boundary123
Content-Type: text/html; charset="utf-8"

<p>This is the HTML body.</p>
--boundary123--
"""

    email_file = tmp_path / "multipart.eml"
    email_file.write_bytes(email_content)

    result = parse_email(email_file)

    assert result["subject"] == "Multipart Test"
    assert "This is the plain text email body." in result["body"]
    assert "This is the HTML body." not in result["body"]


def test_missing_email_file_raises_error(tmp_path):
    missing_file = tmp_path / "missing.eml"

    try:
        parse_email(missing_file)
        assert False, "Expected FileNotFoundError"
    except FileNotFoundError:
        pass
