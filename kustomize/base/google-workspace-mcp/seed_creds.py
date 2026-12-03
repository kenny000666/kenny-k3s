#!/usr/bin/env python3
"""Seed Google Workspace OAuth credentials into the MCP credentials store.

Reads OAuth values from the environment and writes a single refresh-token
credentials file that google_workspace_mcp can consume from
$WORKSPACE_MCP_CREDENTIALS_DIR.

After writing the file, this asks Google's token endpoint to refresh the
refresh token *without* sending a scope parameter. Google then returns the
scopes the token was actually granted, and those are written back to the
credentials file. This matters because google-auth sends the stored scopes
when it refreshes, and a mismatch with the token's actual grants makes the
refresh fail with invalid_scope.

A failed refresh is logged (HTTP status plus Google's error code and
description) but never prevents the MCP server from starting. Secret values
are never logged.
"""

import json
import os
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

REQUIRED_ENV = (
    "GOOGLE_USER_EMAIL",
    "GOOGLE_OAUTH_CLIENT_ID",
    "GOOGLE_OAUTH_CLIENT_SECRET",
    "GOOGLE_REFRESH_TOKEN",
    "WORKSPACE_MCP_CREDENTIALS_DIR",
)

# Fallback only. When the scope-less refresh succeeds, this list is replaced by
# the scopes Google reports for the refresh token.
SCOPES = [
    "https://www.googleapis.com/auth/gmail.readonly",
    "https://www.googleapis.com/auth/calendar.readonly",
    "https://www.googleapis.com/auth/tasks.readonly",
]

TOKEN_URI = "https://oauth2.googleapis.com/token"
REFRESH_TIMEOUT_SECONDS = 15


def build_payload() -> dict:
    return {
        "token": None,
        "refresh_token": os.environ["GOOGLE_REFRESH_TOKEN"],
        "token_uri": TOKEN_URI,
        "client_id": os.environ["GOOGLE_OAUTH_CLIENT_ID"],
        "client_secret": os.environ["GOOGLE_OAUTH_CLIENT_SECRET"],
        "scopes": SCOPES,
        "universe_domain": "googleapis.com",
        "account": os.environ["GOOGLE_USER_EMAIL"],
        "expiry": None,
    }


def write_credentials(path: str, payload: dict) -> int:
    """Atomically write the credentials file and return its size in bytes."""
    data = json.dumps(payload, indent=2) + "\n"
    encoded = data.encode("utf-8")
    tmp_path = path + ".tmp"

    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(data)
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise

    return len(encoded)


def log_refresh_failure(status: int, body: bytes) -> None:
    """Log Google's token error verbatim, without logging token material."""
    error = None
    description = None
    try:
        payload = json.loads(body.decode("utf-8"))
        if isinstance(payload, dict):
            error = payload.get("error")
            description = payload.get("error_description")
    except (UnicodeDecodeError, ValueError):
        payload = None

    if error is None and description is None:
        print(
            "error: scope-less token refresh failed: HTTP %s "
            "(response did not include error/error_description)" % status,
            file=sys.stderr,
        )
        return

    print(
        "error: scope-less token refresh failed: HTTP %s error=%s "
        "error_description=%s" % (status, error, description),
        file=sys.stderr,
    )


def refresh_granted_scopes(
    client_id: str, client_secret: str, refresh_token: str
):
    """Return the scopes granted to the refresh token, or None on failure.

    The request deliberately has no ``scope`` parameter, so Google reports the
    token's actual grants in the response ``scope`` field.
    """
    form = urlencode(
        {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": client_id,
            "client_secret": client_secret,
        }
    ).encode("utf-8")
    request = Request(
        TOKEN_URI,
        data=form,
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
        method="POST",
    )

    try:
        with urlopen(request, timeout=REFRESH_TIMEOUT_SECONDS) as response:
            status = response.getcode()
            body = response.read()
    except HTTPError as exc:
        body = b""
        try:
            body = exc.read()
        except Exception as read_exc:  # noqa: BLE001 - still report HTTP status
            print(
                "warning: could not read token error body (HTTP %s): %s"
                % (exc.code, type(read_exc).__name__),
                file=sys.stderr,
            )
        log_refresh_failure(exc.code, body)
        return None
    except URLError as exc:
        print(
            "error: scope-less token refresh failed before HTTP response: %s"
            % (exc.reason,),
            file=sys.stderr,
        )
        return None
    except Exception as exc:  # noqa: BLE001 - report type/message, never content
        print(
            "error: scope-less token refresh failed (%s): %s"
            % (type(exc).__name__, exc),
            file=sys.stderr,
        )
        return None

    if status != 200:
        log_refresh_failure(status, body)
        return None

    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        print(
            "error: scope-less token refresh returned HTTP %s but the response "
            "was not valid JSON" % status,
            file=sys.stderr,
        )
        return None

    if not isinstance(payload, dict):
        print(
            "error: scope-less token refresh returned HTTP %s but the response "
            "was not a JSON object" % status,
            file=sys.stderr,
        )
        return None

    scope_value = payload.get("scope")
    if isinstance(scope_value, str):
        granted = scope_value.split()
    elif isinstance(scope_value, list) and all(
        isinstance(scope, str) for scope in scope_value
    ):
        granted = scope_value
    else:
        print(
            "error: scope-less token refresh returned HTTP %s without a usable "
            "scope field" % status,
            file=sys.stderr,
        )
        return None

    if not granted:
        print(
            "error: scope-less token refresh returned HTTP %s with an empty "
            "scope field" % status,
            file=sys.stderr,
        )
        return None

    return granted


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

    try:
        os.makedirs(creds_dir, mode=0o700, exist_ok=True)
        try:
            os.chmod(creds_dir, 0o700)
        except OSError:
            # Best effort: the directory may be owned by another uid.
            pass

        size = write_credentials(path, build_payload())
    except Exception as exc:  # noqa: BLE001 - report type only, never content
        print(
            "error: failed to write credentials file (%s): %s"
            % (type(exc).__name__, exc),
            file=sys.stderr,
        )
        return 1

    print("wrote credentials file: %s (%d bytes)" % (path, size))

    granted = refresh_granted_scopes(
        os.environ["GOOGLE_OAUTH_CLIENT_ID"],
        os.environ["GOOGLE_OAUTH_CLIENT_SECRET"],
        os.environ["GOOGLE_REFRESH_TOKEN"],
    )
    if granted is None:
        print(
            "warning: could not determine granted scopes; leaving the seeded "
            "scopes in place so the server can still start",
            file=sys.stderr,
        )
        return 0

    try:
        with open(path, "r", encoding="utf-8") as handle:
            stored = json.load(handle)
        if not isinstance(stored, dict):
            raise ValueError("credentials file is not a JSON object")
        stored["scopes"] = granted
        size = write_credentials(path, stored)
    except Exception as exc:  # noqa: BLE001 - report type only, never content
        print(
            "error: failed to apply granted scopes (%s): %s"
            % (type(exc).__name__, exc),
            file=sys.stderr,
        )
        return 0

    print(
        "updated credentials scopes: %d granted scope(s), file %d bytes"
        % (len(granted), size)
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
