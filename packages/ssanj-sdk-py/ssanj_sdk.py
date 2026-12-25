"""Zero-dependency Python 3 stdlib client SDK for the SSANJ Code headless daemon (v3.5.0)."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Iterator, List, Optional


class SsanjApiError(Exception):
    """Raised when the SSANJ Code daemon returns a non-2xx HTTP response."""

    def __init__(self, status: int, code: str, message: str, body: Any = None) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.body = body


class SsanjClient:
    """HTTP and SSE client for the SSANJ Code daemon REST API.

    Uses only the Python 3 standard library (`urllib.request`).
    """

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:4319",
        timeout: float = 60.0,
        headers: Optional[Dict[str, str]] = None,
    ) -> None:
        """Initialize the client targeting `base_url`."""
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.headers: Dict[str, str] = dict(headers or {})

    def _build_url(self, route_path: str, query: Optional[Dict[str, Any]] = None) -> str:
        url = f"{self.base_url}{route_path}"
        if query:
            filtered = {k: str(v) for k, v in query.items() if v is not None}
            if filtered:
                url = f"{url}?{urllib.parse.urlencode(filtered)}"
        return url

    def _request(
        self,
        method: str,
        route_path: str,
        body: Optional[Dict[str, Any]] = None,
        query: Optional[Dict[str, Any]] = None,
    ) -> Any:
        url = self._build_url(route_path, query)
        req_headers: Dict[str, str] = {"Accept": "application/json", **self.headers}
        data: Optional[bytes] = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            req_headers["Content-Type"] = "application/json"

        request = urllib.request.Request(url, data=data, headers=req_headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read().decode("utf-8")
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as err:
            raw_err = err.read().decode("utf-8", errors="replace")
            parsed: Any = None
            try:
                parsed = json.loads(raw_err) if raw_err else None
            except json.JSONDecodeError:
                parsed = {"raw": raw_err}
            code = parsed.get("error", f"http_{err.code}") if isinstance(parsed, dict) else f"http_{err.code}"
            message = (
                parsed.get("message", f"HTTP {err.code}")
                if isinstance(parsed, dict)
                else f"HTTP {err.code}"
            )
            raise SsanjApiError(err.code, str(code), str(message), parsed) from err

    def health(self) -> Dict[str, Any]:
        """Call `GET /v1/health` and return daemon status and sandbox capabilities."""
        return self._request("GET", "/v1/health")

    def create_session(
        self,
        name: Optional[str] = None,
        repo_root: Optional[str] = None,
        allow_hosts: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Call `POST /v1/sessions` to create an isolated daemon session."""
        payload: Dict[str, Any] = {}
        if name is not None:
            payload["name"] = name
        if repo_root is not None:
            payload["repoRoot"] = repo_root
        if allow_hosts is not None:
            payload["allowHosts"] = list(allow_hosts)
        if metadata is not None:
            payload["metadata"] = metadata
        return self._request("POST", "/v1/sessions", body=payload)

    def get_session(self, session_id: str) -> Dict[str, Any]:
        """Call `GET /v1/sessions/:id` and return session details."""
        encoded = urllib.parse.quote(session_id, safe="")
        return self._request("GET", f"/v1/sessions/{encoded}")

    def dispatch_swarm(self, session_id: str, lanes: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Call `POST /v1/swarm` to run conflict-checked parallel lanes in shadow worktrees."""
        return self._request("POST", "/v1/swarm", body={"sessionId": session_id, "lanes": lanes})

    def get_session_events(self, session_id: str, since: Optional[int] = None) -> Dict[str, Any]:
        """Call `GET /v1/sessions/:id/events?format=json` and return the event snapshot."""
        encoded = urllib.parse.quote(session_id, safe="")
        return self._request(
            "GET",
            f"/v1/sessions/{encoded}/events",
            query={"format": "json", "since": since},
        )

    def iter_session_events(self, session_id: str, since: Optional[int] = None) -> Iterator[Dict[str, Any]]:
        """Stream Server-Sent Events from `GET /v1/sessions/:id/events`."""
        encoded = urllib.parse.quote(session_id, safe="")
        url = self._build_url(f"/v1/sessions/{encoded}/events", query={"since": since})
        req_headers: Dict[str, str] = {"Accept": "text/event-stream", **self.headers}
        request = urllib.request.Request(url, headers=req_headers, method="GET")

        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                data_lines: List[str] = []
                for raw_line in response:
                    line = raw_line.decode("utf-8").rstrip("\r\n")
                    if line == "":
                        if data_lines:
                            yield json.loads("\n".join(data_lines))
                            data_lines = []
                    elif line.startswith("data:"):
                        data_lines.append(line[5:].lstrip())
                if data_lines:
                    yield json.loads("\n".join(data_lines))
        except urllib.error.HTTPError as err:
            raw_err = err.read().decode("utf-8", errors="replace")
            raise SsanjApiError(err.code, f"http_{err.code}", raw_err or f"HTTP {err.code}") from err

    def approve_hunk(self, hunk_id: str, approved: bool, apply: bool = True) -> Dict[str, Any]:
        """Call `POST /v1/hunks/:id/approve` to approve or reject a pending review hunk."""
        encoded = urllib.parse.quote(hunk_id, safe="")
        return self._request(
            "POST",
            f"/v1/hunks/{encoded}/approve",
            body={"approved": approved, "apply": apply},
        )

    def ci_verify(
        self,
        repo_root: Optional[str] = None,
        diff_text: Optional[str] = None,
        diff_file: Optional[str] = None,
        allow_hosts: Optional[List[str]] = None,
        test_command: Optional[str] = None,
        output_dir: Optional[str] = None,
        private_key_pem: Optional[str] = None,
        public_key_pem: Optional[str] = None,
        timeout_ms: Optional[int] = None,
        require_strict: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """Call `POST /v1/ci/verify` to verify a diff and generate a signed Proof Bundle."""
        payload: Dict[str, Any] = {}
        if repo_root is not None:
            payload["repoRoot"] = repo_root
        if diff_text is not None:
            payload["diffText"] = diff_text
        if diff_file is not None:
            payload["diffFile"] = diff_file
        if allow_hosts is not None:
            payload["allowHosts"] = list(allow_hosts)
        if test_command is not None:
            payload["testCommand"] = test_command
        if output_dir is not None:
            payload["outputDir"] = output_dir
        if private_key_pem is not None:
            payload["privateKeyPem"] = private_key_pem
        if public_key_pem is not None:
            payload["publicKeyPem"] = public_key_pem
        if timeout_ms is not None:
            payload["timeoutMs"] = timeout_ms
        if require_strict is not None:
            payload["requireStrict"] = require_strict
        return self._request("POST", "/v1/ci/verify", body=payload)


__all__ = ["SsanjClient", "SsanjApiError"]
