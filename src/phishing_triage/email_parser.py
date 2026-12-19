from email import policy
from email.parser import BytesParser
from pathlib import Path


def parse_email(file_path):
    """Parse an email file and extract its basic information."""

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(f"Email file not found: {file_path}")

    with path.open("rb") as email_file:
        message = BytesParser(policy=policy.default).parse(email_file)

    return {
        "subject": message.get("Subject", ""),
        "from": message.get("From", ""),
        "to": message.get("To", ""),
        "date": message.get("Date", ""),
        "reply_to": message.get("Reply-To", ""),
    }
