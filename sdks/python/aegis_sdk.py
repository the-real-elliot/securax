"""Lightweight Python SDK for AEGIS Central Security Infrastructure API."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional


class AegisClient:
    def __init__(
        self,
        base_url: str,
        api_key: str,
        project_id: Optional[str] = None,
        signing_secret: Optional[str] = None,
        fail_mode: str = "fail_closed",
        timeout_sec: float = 4.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.project_id = project_id
        self.signing_secret = signing_secret
        self.fail_mode = fail_mode
        self.timeout_sec = timeout_sec

    def _headers(self, method: str, path: str, body_str: str) -> Dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "X-Aegis-Key": self.api_key,
        }
        if self.signing_secret:
            ts = str(int(time.time() * 1000))
            nonce = secrets.token_hex(12)
            payload = f"{ts}.{nonce}.{method.upper()}.{path}.{body_str}".encode("utf-8")
            sig = hmac.new(self.signing_secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
            headers["X-Aegis-Timestamp"] = ts
            headers["X-Aegis-Nonce"] = nonce
            headers["X-Aegis-Signature"] = sig
        return headers

    def _request(self, method: str, path: str, body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        body_str = json.dumps(body) if body is not None else ""
        data = body_str.encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            f"{self.base_url}{path}",
            data=data,
            headers=self._headers(method, path, body_str),
            method=method.upper(),
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"AEGIS API error {err.code}: {raw}") from err

    def inspect_request(
        self,
        method: str,
        path: str,
        headers: Optional[Dict[str, str]] = None,
        body: Any = None,
        source_ip: Optional[str] = None,
        actor_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/api/v1/gateway/inspect",
            {
                "projectId": self.project_id,
                "method": method,
                "path": path,
                "headers": headers or {},
                "body": body,
                "sourceIp": source_ip,
                "actorId": actor_id,
            },
        )

    def ingest_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        payload = {"projectId": self.project_id, **event}
        return self._request("POST", "/api/v1/telemetry/ingest", payload)

    def ingest_batch(self, events: List[Dict[str, Any]]) -> Dict[str, Any]:
        return self._request(
            "POST",
            "/api/v1/telemetry/ingest",
            {"projectId": self.project_id, "events": events},
        )

    def guard_agent_tool(
        self,
        agent_id: str,
        tool_name: str,
        tool_args: Dict[str, Any],
        prompt: Optional[str] = None,
        actor_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self.inspect_request(
            method="POST",
            path=f"/ai-agents/{agent_id}/invoke",
            actor_id=actor_id or agent_id,
            body={
                "agentId": agent_id,
                "prompt": prompt,
                "toolName": tool_name,
                "toolArgs": tool_args,
            },
        )
