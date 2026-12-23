import hashlib
import ipaddress
import re
from pathlib import Path
from urllib.parse import urlparse


URL_PATTERN = re.compile(
    r"""https?://[^\s<>"']+""",
    re.IGNORECASE
)

IP_PATTERN = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
)

DOMAIN_PATTERN = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}"
    r"[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\b"
)


def extract_iocs(text):
    """Extract potential URLs, IPv4 addresses and domains."""

    urls = set()
    ips = set()
    domains = set()

    # Extract URLs and remove trailing punctuation.
    for match in URL_PATTERN.findall(text):
        url = match.rstrip(".,;:!?)]}")
        urls.add(url)

        hostname = urlparse(url).hostname

        if hostname:
            try:
                ipaddress.IPv4Address(hostname)
                ips.add(hostname)
            except ValueError:
                domains.add(hostname.lower())

    # Extract and validate IPv4 addresses.
    for match in IP_PATTERN.findall(text):
        try:
            ipaddress.IPv4Address(match)
            ips.add(match)
        except ValueError:
            continue

    # Extract standalone domain names.
    for match in DOMAIN_PATTERN.findall(text):
        domains.add(match.lower())

    return {
        "urls": sorted(urls),
        "ips": sorted(ips),
        "domains": sorted(domains),
    }


def calculate_sha256(file_path):
    """Calculate a file's SHA-256 hash without executing it."""

    sha256 = hashlib.sha256()

    with Path(file_path).open("rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()
