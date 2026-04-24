"""`azfabric` command-line entry point."""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from typing import Optional

from .api import FabricAPIError, FabricClient
from .auth import FabricAuth, FabricAuthError
from .storage import SecretStore


class CLI:
    """Thin dispatcher wiring argparse subcommands to the service classes."""

    def __init__(self, store: Optional[SecretStore] = None) -> None:
        self.store = store or SecretStore()

    # ---------- credential handling ----------

    def _ensure_credentials(self, tenant_override: Optional[str] = None):
        """Return (tenant, client_id, client_secret), prompting on first run."""
        if not self.store.has_credentials():
            print("No saved credentials found — let's set up your Fabric service principal.")
            print("(Stored locally in azfabricsettings.db; the secret is encrypted and can"
                  " only be decrypted by this user account on this machine.)")
            tenant = tenant_override or input("Tenant ID: ").strip()
            client_id = input("Client ID: ").strip()
            client_secret = getpass.getpass("Client Secret: ").strip()
            if not (tenant and client_id and client_secret):
                print("error: tenant id, client id, and client secret are all required", file=sys.stderr)
                sys.exit(2)
            self.store.save_credentials(tenant, client_id, client_secret)
            print("Credentials saved.")
            return tenant, client_id, client_secret

        tenant, client_id, client_secret = self.store.load_credentials()
        if tenant_override and tenant_override != tenant:
            tenant = tenant_override
        return tenant, client_id, client_secret

    # ---------- subcommand handlers ----------

    def cmd_set_pipeline_owner(self, args: argparse.Namespace) -> int:
        tenant, client_id, client_secret = self._ensure_credentials(args.tenant_id)

        description = args.description
        display_name = args.display_name
        if description is None and display_name is None:
            # Doc's simplest path: a trivial description bump is enough to
            # update LastModifiedBy to the SPN.
            description = "Owner set via azfabric CLI"

        try:
            token = FabricAuth(tenant, client_id, client_secret).acquire_token()
        except FabricAuthError as e:
            print(f"error: {e}", file=sys.stderr)
            return 1

        client = FabricClient(token)
        try:
            result = client.set_pipeline_owner(
                workspace_id=args.workspace_id,
                pipeline_id=args.pipeline_id,
                description=description,
                display_name=display_name,
            )
        except FabricAPIError as e:
            print(f"error: {e}", file=sys.stderr)
            if e.body:
                print(e.body, file=sys.stderr)
            return 1

        print(json.dumps(result, indent=2))
        print(f"\nPipeline owner updated to client_id={client_id} (LastModifiedBy).")
        return 0

    def cmd_config_reset(self, _args: argparse.Namespace) -> int:
        self.store.reset()
        print("Credentials cleared.")
        return 0

    def cmd_config_show(self, _args: argparse.Namespace) -> int:
        if not self.store.has_credentials():
            print("No credentials saved.")
            return 0
        tenant, client_id, _secret = self.store.load_credentials()
        print(f"tenant_id: {tenant}")
        print(f"client_id: {client_id}")
        print("client_secret: <encrypted, not shown>")
        return 0

    def cmd_config_set(self, _args: argparse.Namespace) -> int:
        # Force re-prompt even if creds exist.
        self.store.reset()
        self._ensure_credentials()
        return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="azfabric",
        description="Administrative CLI for Microsoft Fabric Data Factory.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # set-pipeline-owner
    spo = subparsers.add_parser(
        "set-pipeline-owner",
        help="Change a data pipeline's LastModifiedBy to the configured service principal.",
        description=(
            "Triggers the LastModifiedBy update on a Fabric data pipeline by PATCHing"
            " its metadata as the configured service principal. See"
            " https://learn.microsoft.com/en-us/fabric/data-factory/set-pipeline-owner-tutorial"
        ),
    )
    spo.add_argument("--workspace-id", required=True, help="Fabric workspace GUID")
    spo.add_argument("--pipeline-id", required=True, help="Data pipeline GUID")
    spo.add_argument("--tenant-id", help="Override stored tenant id for this call")
    spo.add_argument("--description", help="New description (optional; default bumps description to trigger the owner change)")
    spo.add_argument("--display-name", help="New display name (optional)")
    spo.set_defaults(handler="cmd_set_pipeline_owner")

    # config ...
    cfg = subparsers.add_parser("config", help="Manage stored credentials")
    cfg_sub = cfg.add_subparsers(dest="config_command", required=True)

    cfg_show = cfg_sub.add_parser("show", help="Show stored tenant/client id (secret is not printed)")
    cfg_show.set_defaults(handler="cmd_config_show")

    cfg_reset = cfg_sub.add_parser("reset", help="Delete stored credentials")
    cfg_reset.set_defaults(handler="cmd_config_reset")

    cfg_set = cfg_sub.add_parser("set", help="Re-enter tenant id / client id / secret")
    cfg_set.set_defaults(handler="cmd_config_set")

    return parser


def main(argv: Optional[list] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    cli = CLI()
    try:
        handler = getattr(cli, args.handler)
        return handler(args)
    finally:
        cli.store.close()


if __name__ == "__main__":
    sys.exit(main())
