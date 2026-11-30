
import os
import logging
from typing import Any

import requests

logger = logging.getLogger(__name__)

URLHAUS_API_URL = "https://urlhaus-api.abuse.ch/v1"


class URLhausService:
    """Fetch real URL threat intelligence from URLhaus."""

    def __init__(self):
        self.api_key = os.getenv("URLHAUS_AUTH_KEY", "").strip()

        if not self.api_key:
            raise RuntimeError(
                "URLHAUS_AUTH_KEY environment variable is not configured."
            )

        self.session = requests.Session()
        self.session.headers.update(
            {
                "Auth-Key": self.api_key,
                "User-Agent": "CyberTrace/0.1",
            }
        )

    def get_recent_urls(self, limit: int = 25) -> dict[str, Any]:
        """Retrieve recently reported malicious URLs."""

        if not 1 <= limit <= 100:
            raise ValueError("limit must be between 1 and 100")

        response = self.session.get(
            f"{URLHAUS_API_URL}/urls/recent/limit/{limit}/",
            timeout=20,
        )
        response.raise_for_status()

        data = response.json()

        if data.get("query_status") != "ok":
            raise RuntimeError(
                f"URLhaus returned an unsuccessful query status: "
                f"{data.get('query_status', 'unknown')}"
            )

        return data

    def check_url(self, url: str) -> dict[str, Any]:
        """Look up an exact URL in the URLhaus database."""

        if not url or not url.strip():
            raise ValueError("URL cannot be empty")

        response = self.session.post(
            f"{URLHAUS_API_URL}/url/",
            data={"url": url.strip()},
            timeout=20,
        )
        response.raise_for_status()

        return response.json()


def get_urlhaus_service() -> URLhausService:
    return URLhausService()
