"""Core's UI API as the sample data and the Schemathesis hooks use it."""

from __future__ import annotations

import requests

ORIGIN = "https://picket.home.arpa:8443"
PREFIX = "/api/ui/v1"


class Api:
    """One signed-in session. `ca` is the file that verifies Core's certificate."""

    def __init__(self, ca: str, cookie: str = "", headers: dict[str, str] | None = None):
        self.ca, self.cookie = ca, cookie
        # Every write needs these, once signed in.
        self.headers = headers or {"X-Picket-UI": "1"}
        self.http = requests.Session()

    def sign_in(self, password: str) -> None:
        answer = self.send("POST", "/session", {"user": "admin", "password": password})
        self.cookie = answer.headers["Set-Cookie"].split(";")[0]
        self.http.cookies.clear()
        self.headers["X-Picket-Dataset"] = self.call("GET", "/identity")["dataset"]

    def send(self, method: str, path: str, body: object = None) -> requests.Response:
        """Sends `body` as plain text if it is a string, or else as JSON."""
        headers = {**self.headers, "Cookie": self.cookie}
        content: dict = {"json": body}
        if isinstance(body, str):
            headers["Content-Type"] = "text/plain"
            content = {"data": body.encode()}
        answer = self.http.request(
            method, ORIGIN + PREFIX + path, headers=headers, verify=self.ca, timeout=60, **content)
        if answer.status_code >= 500:
            # Fails the run in a hook too, whose own requests Schemathesis doesn't check.
            raise RuntimeError(f"{method} {path}: {answer.status_code} {answer.text[:500]}")
        return answer

    def call(self, method: str, path: str, body: object = None):
        """The JSON answer to a request that must succeed."""
        answer = self.send(method, path, body)
        if not answer.ok:
            raise RuntimeError(f"{method} {path}: {answer.status_code} {answer.text[:500]}")
        return answer.json() if answer.content else None

    def get(self, path: str):
        """The JSON answer, or None if Core refuses: the object may be gone by now."""
        answer = self.send("GET", path)
        return answer.json() if answer.ok else None
