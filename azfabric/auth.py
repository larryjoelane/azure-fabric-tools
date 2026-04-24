"""Microsoft Entra ID token acquisition for Fabric REST calls."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Optional


class FabricAuthError(RuntimeError):
    pass


class FabricAuth:
    """Fetches an OAuth2 client-credentials bearer token for the Fabric API.

    Scope is fixed at `https://api.fabric.microsoft.com/.default` per the
    Fabric REST API docs for service-principal authentication.
    """

    TOKEN_ENDPOINT = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
    SCOPE = "https://api.fabric.microsoft.com/.default"

    def __init__(self, tenant_id: str, client_id: str, client_secret: str, timeout: float = 30.0) -> None:
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.client_secret = client_secret
        self.timeout = timeout
        self._token: Optional[str] = None

    def acquire_token(self, force_refresh: bool = False) -> str:
        if self._token and not force_refresh:
            return self._token

        url = self.TOKEN_ENDPOINT.format(tenant=urllib.parse.quote(self.tenant_id, safe=""))
        body = urllib.parse.urlencode({
            "grant_type": "client_credentials",
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "scope": self.SCOPE,
        }).encode("utf-8")

        req = urllib.request.Request(
            url,
            data=body,
            method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )

        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            try:
                detail = e.read().decode("utf-8", errors="replace")
            except Exception:
                detail = ""
            raise FabricAuthError(f"token request failed ({e.code}): {detail}") from e
        except urllib.error.URLError as e:
            raise FabricAuthError(f"could not reach Entra ID token endpoint: {e.reason}") from e

        token = payload.get("access_token")
        if not token:
            raise FabricAuthError(f"token response missing access_token: {payload}")
        self._token = token
        return token
