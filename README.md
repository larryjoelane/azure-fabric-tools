# azfabric

A small, stdlib-only Python CLI for Microsoft Fabric administrative tasks.

Today it implements the ["Set a Service Principal as Pipeline Owner"](https://learn.microsoft.com/en-us/fabric/data-factory/set-pipeline-owner-tutorial)
workflow: acquires a client-credentials bearer token from Microsoft Entra ID
and PATCHes a Fabric data pipeline's metadata so its `LastModifiedBy`
becomes the configured service principal.

## Requirements

- Python 3.9+
- No third-party dependencies. Uses only the Python standard library.
- On Windows, the client secret is encrypted with [DPAPI](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata)
  (current-user scope) via `ctypes` — no extra packages needed. On other OSes
  a PBKDF2-derived, machine-bound key is used as a fallback.

## Install / run

From this directory you can run it directly with no install:

```cmd
azfabric.cmd set-pipeline-owner --workspace-id <ws-guid> --pipeline-id <pipe-guid>
```

…or invoke the module:

```cmd
python -m azfabric set-pipeline-owner --workspace-id <ws-guid> --pipeline-id <pipe-guid>
```

## First run

The first time you run any command that needs credentials you'll be prompted for:

- Tenant ID
- Client ID (Application ID)
- Client Secret  (entered via a hidden prompt)

They're stored in a local SQLite DB named `azfabricsettings.db`:

- Windows: `%APPDATA%\azfabric\azfabricsettings.db`
- Linux/macOS: `$XDG_CONFIG_HOME/azfabric/azfabricsettings.db` (or `~/.config/azfabric/…`)

The client secret is **encrypted at rest**. On Windows the ciphertext is
bound to the current user account via DPAPI — copying the DB to another
machine or another user renders the secret unreadable.

## Commands

```text
azfabric set-pipeline-owner --workspace-id <guid> --pipeline-id <guid>
                            [--tenant-id <guid>]
                            [--description "..."] [--display-name "..."]

azfabric config show      # shows tenant_id/client_id (secret is never printed)
azfabric config set       # re-enter credentials
azfabric config reset     # delete stored credentials
```

If you pass neither `--description` nor `--display-name`, the CLI sets a
default description so the PATCH still updates `LastModifiedBy`.

## Security notes

- The DB file is `chmod 0600` where the OS supports it.
- The secret is never logged or printed. `config show` prints the tenant
  and client id only.
- DPAPI uses CRYPTPROTECT's default (current-user) scope plus a static
  entropy string, so decryption requires running as the same Windows user on
  the same machine AND knowing the CLI's entropy constant.
