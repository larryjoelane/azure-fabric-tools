"""Thin wrapper over the Microsoft Fabric REST API.

Currently exposes just the calls needed to change a data-pipeline's
`LastModifiedBy` to the calling service principal by PATCHing the pipeline's
metadata, per:
https://learn.microsoft.com/en-us/fabric/data-factory/set-pipeline-owner-tutorial
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional


class FabricAPIError(RuntimeError):
    def __init__(self, status: int, message: str, body: str = "") -> None:
        super().__init__(f"Fabric API error {status}: {message}")
        self.status = status
        self.body = body


class FabricClient:
    """Calls against api.fabric.microsoft.com using a bearer token."""

    BASE_URL = "https://api.fabric.microsoft.com/v1"

    def __init__(self, access_token: str, timeout: float = 30.0) -> None:
        self.access_token = access_token
        self.timeout = timeout

    def _request(self, method: str, path: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        url = f"{self.BASE_URL}{path}"
        data = None
        headers = {
            "Authorization": f"Bearer {self.access_token}",
            "Accept": "application/json",
        }
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read()
                if not raw:
                    return {}
                return json.loads(raw.decode("utf-8"))
        except urllib.error.HTTPError as e:
            body = ""
            try:
                body = e.read().decode("utf-8", errors="replace")
            except Exception:
                pass
            raise FabricAPIError(e.code, e.reason, body) from e
        except urllib.error.URLError as e:
            raise FabricAPIError(0, f"network error: {e.reason}") from e

    def set_pipeline_owner(
        self,
        workspace_id: str,
        pipeline_id: str,
        description: Optional[str] = None,
        display_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        """PATCH the pipeline metadata so LastModifiedBy becomes the caller SPN.

        Either `description` or `display_name` (or both) must be provided; the
        Fabric docs say updating either property triggers the owner change.
        """
        if description is None and display_name is None:
            raise ValueError("at least one of description or display_name is required")

        body: Dict[str, Any] = {}
        if description is not None:
            body["description"] = description
        if display_name is not None:
            body["displayName"] = display_name

        ws = urllib.parse.quote(workspace_id, safe="")
        pid = urllib.parse.quote(pipeline_id, safe="")
        return self._request("PATCH", f"/workspaces/{ws}/dataPipelines/{pid}", body)
