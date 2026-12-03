#!/usr/bin/env python3
"""Seed Google Workspace OAuth credentials into the MCP credentials store.

Reads OAuth values from the environment and writes a single refresh-token
credentials file that google_workspace_mcp can consume from
$WORKSPACE_MCP_CREDENTIALS_DIR. Secret values are never logged.
"""

import json
import os
import sys
from urllib.parse import quote

REQUIRED_ENV = (
    "GOOGLE_USER_EMAIL",
    "GOOGLE_OAUTH_CLIENT_ID",
    "GOOGLE_OAUTH_CLIENT_SECRET",
    "GOOGLE_REFRESH_TOKEN",
    "WORKSPACE_MCP_CREDENTIALS_DIR",
)

SCOPES = [
    "https://www.googleapis.com/auth/gmail.readonly",
    "https://www.googleapis.com/auth/calendar.readonly",
    "https://www.googleapis.com/auth/tasks.readonly",
]


def build_payload() -> dict:
    return {
        "token": None,
        "refresh_token": os.environ["GOOGLE_REFRESH_TOKEN"],
        "token_uri": "https://oauth2.googleapis.com/token",
        "client_id": os.environ["GOOGLE_OAUTH_CLIENT_ID"],
        "client_secret": os.environ["GOOGLE_OAUTH_CLIENT_SECRET"],
        "scopes": SCOPES,
        "universe_domain": "googleapis.com",
        "account": os.environ["GOOGLE_USER_EMAIL"],
        "expiry": None,
    }


def main() -> int:
    missing = [name for name in REQUIRED_ENV if not os.environ.get(name, "").strip()]
    if missing:
        print(
            "error: missing required environment variable(s): " + ", ".join(missing),
            file=sys.stderr,
        )
        return 1

    creds_dir = os.environ["WORKSPACE_MCP_CREDENTIALS_DIR"]
    filename = quote(os.environ["GOOGLE_USER_EMAIL"], safe="@._-") + ".json"
    path = os.path.join(creds_dir, filename)
    data = json.dumps(build_payload(), indent=2) + "\n"

    try:
        os.makedirs(creds_dir, mode=0o700, exist_ok=True)
        try:
            os.chmod(creds_dir, 0o700)
        except OSError:
            # Best effort: the directory may be owned by another uid.
            pass

        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(data)
        os.chmod(path, 0o600)
    except Exception as exc:  # noqa: BLE001 - report type only, never content
        print(
            "error: failed to write credentials file (%s): %s"
            % (type(exc).__name__, exc),
            file=sys.stderr,
        )
        return 1

    print("wrote credentials file: %s (%d bytes)" % (path, len(data.encode("utf-8"))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
