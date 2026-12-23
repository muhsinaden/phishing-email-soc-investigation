from email import policy
from email.parser import BytesParser
from pathlib import Path


def parse_email(file_path):
    """Parse an email file and extract its information."""

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(f"Email file not found: {file_path}")

    with path.open("rb") as email_file:
        message = BytesParser(policy=policy.default).parse(email_file)

    body_parts = []

    if message.is_multipart():
        for part in message.walk():
            if part.get_content_type() == "text/plain":
                try:
                    body_parts.append(part.get_content())
                except Exception:
                    continue
    else:
        if message.get_content_type() == "text/plain":
            try:
                body_parts.append(message.get_content())
            except Exception:
                pass

    return {
        "subject": message.get("Subject", ""),
        "from": message.get("From", ""),
        "to": message.get("To", ""),
        "cc": message.get("Cc", ""),
        "date": message.get("Date", ""),
        "reply_to": message.get("Reply-To", ""),
        "return_path": message.get("Return-Path", ""),
        "message_id": message.get("Message-ID", ""),
        "body": "\n".join(body_parts),
    }
