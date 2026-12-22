"""CLI for deadrop administration.

Manages configuration in ~/.config/deadrop/:
- config.yaml: Global config (URL, bearer token)
- namespaces/{ns_hash}.yaml: Per-namespace config with mailbox credentials

Also supports local .deaddrop directories for offline/testing use:
- .deaddrop/config.yaml: Local namespace registry
- .deaddrop/data.db: SQLite database

The CLI is for administrators to manage namespaces and mailboxes.
Mailbox owners receive their credentials from the admin and use the API directly.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import cyclopts
import httpx

from .config import (
    GlobalConfig,
    NamespaceConfig,
    Source,
    get_config_dir,
    init_wizard,
)
from .discovery import find_deaddrop_dir

app = cyclopts.App(
    name="deadrop",
    help="Minimal inbox-only messaging for agents",
)

ns_app = cyclopts.App(name="ns", help="Namespace management")
identity_app = cyclopts.App(name="identity", help="Identity (mailbox) management")
message_app = cyclopts.App(name="message", help="Message operations (for testing)")
jobs_app = cyclopts.App(name="jobs", help="Scheduled job operations")
archive_app = cyclopts.App(name="archive", help="Archive and rehydration operations")
invite_app = cyclopts.App(name="invite", help="Invite management for web users")
source_app = cyclopts.App(name="source", help="Multi-source configuration management")

app.command(ns_app)
app.command(identity_app)
app.command(message_app)
app.command(jobs_app)
app.command(archive_app)
app.command(invite_app)
app.command(source_app)


def get_config() -> GlobalConfig:
    """Get global config, running wizard if needed."""
    if not GlobalConfig.exists():
        print("No configuration found. Let's set one up.\n")
        return init_wizard()
    return GlobalConfig.load()


def get_namespace_config(ns: str) -> NamespaceConfig:
    """Get namespace config or exit with error."""
    config = NamespaceConfig.load(ns)
    if config is None:
        print(f"Error: Namespace {ns} not found in local config.", file=sys.stderr)
        print("Run 'deadrop ns list' to see available namespaces.", file=sys.stderr)
        raise SystemExit(1)
    return config


def api_request(
    method: str,
    path: str,
    *,
    config: GlobalConfig | None = None,
    ns_config: NamespaceConfig | None = None,
    json_data: dict | None = None,
) -> httpx.Response:
    """Make an API request."""
    if config is None:
        config = get_config()

    url = f"{config.url}{path}"
    headers = {}

    # Add bearer token for admin endpoints
    if config.bearer_token and path.startswith("/admin"):
        headers["Authorization"] = f"Bearer {config.bearer_token}"

    # Add namespace secret if provided
    if ns_config:
        headers["X-Namespace-Secret"] = ns_config.secret

    response = httpx.request(method, url, headers=headers, json=json_data, timeout=30.0)

    if response.status_code >= 400:
        print(f"Error {response.status_code}: {response.text}", file=sys.stderr)
        sys.exit(1)

    return response


def print_json(data):
    """Pretty print JSON data."""
    print(json.dumps(data, indent=2, default=str))


# --- Claim Helpers (needed early for top-level command) ---


def _claim_local_invite(invite_url: str, key_override: str | None = None):
    """Claim a local file:// invite URL."""
    import base64
    from urllib.parse import parse_qs, unquote, urlparse

    from .crypto import decrypt_invite_secret

    parsed = urlparse(invite_url)
    query_params = parse_qs(parsed.query)
    fragment = parsed.fragment

    # Extract path from file:// URL
    deaddrop_path = Path(unquote(parsed.path))

    # Extract invite code
    invite_code = query_params.get("invite", [None])[0]
    if not invite_code:
        print("Error: Invalid local invite URL format", file=sys.stderr)
        print("Expected: file:///path/to/.deaddrop?invite=<code>#<key>", file=sys.stderr)
        sys.exit(1)

    # Get key from fragment, override, or prompt
    key_base64 = key_override or fragment
    if not key_base64:
        print("The invite URL appears to be missing the key fragment (after #).")
        print("This can happen if the URL wasn't quoted in the shell.")
        print()
        key_base64 = input("Paste the full invite URL again, or just the key: ").strip()
        # If they pasted the full URL, extract the fragment
        if key_base64.startswith("file://") and "#" in key_base64:
            key_base64 = key_base64.split("#", 1)[1]

    if not key_base64:
        print("Error: No key provided", file=sys.stderr)
        sys.exit(1)

    # Decode the invite code: ns:identity_id:encrypted_secret:invite_id
    try:
        assert invite_code is not None
        invite_data = base64.urlsafe_b64decode(invite_code).decode()
        ns, identity_id, encrypted_secret, invite_id = invite_data.split(":")
    except Exception:
        print("Error: Invalid invite code", file=sys.stderr)
        sys.exit(1)

    if not deaddrop_path.exists():
        print(f"Error: Local deaddrop not found at {deaddrop_path}", file=sys.stderr)
        sys.exit(1)

    # Decrypt the secret
    try:
        mailbox_secret = decrypt_invite_secret(
            encrypted_secret_hex=encrypted_secret,
            key_base64=key_base64,
            invite_id=invite_id,
        )
    except Exception as e:
        print(f"Error: Failed to decrypt credentials: {e}", file=sys.stderr)
        sys.exit(1)

    print("Claiming local invite...")
    print(f"  Path: {deaddrop_path}")
    print(f"  Namespace: {ns}")
    print(f"  Identity: {identity_id}")

    # Save to local config with local_path in namespace metadata
    ns_cfg = NamespaceConfig.load(ns)
    if ns_cfg is None:
        ns_cfg = NamespaceConfig(
            ns=ns,
            secret="",  # We don't have namespace-level access
            metadata={"local_path": str(deaddrop_path)},
            created_at=datetime.now(timezone.utc).isoformat(),
        )

    # Add the mailbox
    ns_cfg.add_mailbox(
        id=identity_id,
        secret=mailbox_secret,
    )
    ns_cfg.save()

    print()
    print("✓ Local invite claimed successfully!")
    print(f"  Credentials saved to: {ns_cfg.get_path()}")
    print()
    print("You can now use the CLI to interact with this mailbox:")
    print(f"  deadrop message inbox {ns}")


def _claim_remote_invite(invite_url: str, key_override: str | None = None):
    """Claim a remote HTTP/HTTPS invite URL."""
    import re
    from urllib.parse import urlparse

    from .crypto import decrypt_invite_secret

    cfg = get_config()

    # Parse the invite URL
    if invite_url.startswith("http://") or invite_url.startswith("https://"):
        parsed = urlparse(invite_url)
        path = parsed.path
        fragment = parsed.fragment
        server_url = f"{parsed.scheme}://{parsed.netloc}"
    elif invite_url.startswith("/"):
        # Just a path like /join/abc123#key
        if "#" in invite_url:
            path, fragment = invite_url.split("#", 1)
        else:
            path = invite_url
            fragment = ""
        server_url = cfg.url
    else:
        print("Error: Invalid invite URL format", file=sys.stderr)
        print("Expected: https://server/join/{id}#key", file=sys.stderr)
        sys.exit(1)

    # Extract invite_id from path
    match = re.match(r"/join/([a-f0-9]+)", path)
    if not match:
        print("Error: Could not parse invite ID from URL", file=sys.stderr)
        sys.exit(1)

    assert match is not None  # for type checker - we exit above if None
    invite_id = match.group(1)

    # Get key from fragment, override, or prompt
    key_base64 = key_override or fragment
    if not key_base64:
        print("The invite URL appears to be missing the key fragment (after #).")
        print("This can happen if the URL wasn't quoted in the shell.")
        print()
        key_base64 = input("Paste the full invite URL again, or just the key: ").strip()
        # If they pasted the full URL, extract the fragment
        if "#" in key_base64:
            key_base64 = key_base64.split("#", 1)[1]

    if not key_base64:
        print("Error: No key provided", file=sys.stderr)
        sys.exit(1)

    print(f"Claiming invite from {server_url}...")

    # Get invite info first
    info_response = httpx.get(f"{server_url}/api/invites/{invite_id}/info", timeout=30.0)
    if info_response.status_code == 404:
        print("Error: Invite not found", file=sys.stderr)
        sys.exit(1)
    elif info_response.status_code == 410:
        print("Error: Invite has already been claimed or expired", file=sys.stderr)
        sys.exit(1)
    elif info_response.status_code >= 400:
        print(f"Error: {info_response.text}", file=sys.stderr)
        sys.exit(1)

    info = info_response.json()
    print(f"  Namespace: {info.get('namespace_display_name') or info['ns']}")
    print(f"  Identity: {info.get('identity_display_name') or info['identity_id']}")

    # Claim the invite
    claim_response = httpx.post(f"{server_url}/api/invites/{invite_id}/claim", timeout=30.0)
    if claim_response.status_code == 410:
        print("Error: Invite has already been claimed or expired", file=sys.stderr)
        sys.exit(1)
    elif claim_response.status_code >= 400:
        print(f"Error: {claim_response.text}", file=sys.stderr)
        sys.exit(1)

    claim_data = claim_response.json()

    # Decrypt the secret
    try:
        mailbox_secret = decrypt_invite_secret(
            encrypted_secret_hex=claim_data["encrypted_secret"],
            key_base64=key_base64,
            invite_id=invite_id,
        )
    except Exception as e:
        print(f"Error: Failed to decrypt credentials: {e}", file=sys.stderr)
        sys.exit(1)

    # Save to local config
    ns = claim_data["ns"]
    identity_id = claim_data["identity_id"]

    ns_cfg = NamespaceConfig.load(ns)
    if ns_cfg is None:
        ns_cfg = NamespaceConfig(
            ns=ns,
            secret="",
            display_name=claim_data.get("namespace_display_name"),
            created_at=datetime.now(timezone.utc).isoformat(),
        )

    ns_cfg.add_mailbox(
        id=identity_id,
        secret=mailbox_secret,
        display_name=claim_data.get("identity_display_name") or claim_data.get("display_name"),
    )
    ns_cfg.save()

    print()
    print("✓ Invite claimed successfully!")
    print(f"  Credentials saved to: {ns_cfg.get_path()}")
    print()
    print("You can now use the CLI to interact with this mailbox:")
    print(f"  deadrop message inbox {ns}")
    print(f'  deadrop message send {ns} <recipient_id> "Hello!"')


def _do_claim(invite_url: str):
    """Claim an invite URL (dispatches to local or remote handler)."""
    if invite_url.startswith("file://"):
        _claim_local_invite(invite_url)
    else:
        _claim_remote_invite(invite_url)


# --- Init Command ---


@app.command
def init():
    """Initialize deadrop configuration.

    Runs an interactive wizard to set up:
    - Server URL
    - Bearer token for admin operations
    """
    if GlobalConfig.exists():
        confirm = input("Configuration already exists. Overwrite? [y/N] ")
        if confirm.lower() != "y":
            print("Cancelled.")
            return

    init_wizard()


@app.command
def config():
    """Show current configuration."""
    cfg = get_config()
    print(f"Config directory: {get_config_dir()}")
    print(f"Server URL: {cfg.url}")
    print(f"Bearer token: {'(set)' if cfg.bearer_token else '(not set)'}")


@app.command
def claim(invite_url: str):
    """Claim an invite link and save credentials locally.

    Examples:
        deadrop claim 'https://deaddrop.example.com/join/abc123#key'
        deadrop claim 'file:///path/to/.deaddrop?invite=code#key'

    Tip: Quote the URL to preserve the # fragment in your shell.
    If the fragment is stripped, you'll be prompted to re-enter it.
    """
    _do_claim(invite_url)


@app.command
def listen(
    ns: str,
    *,
    identity_id: str | None = None,
    inbox: bool = False,
    rooms: bool = False,
    all: bool = True,
    json_output: bool = False,
    timeout: int = 30,
):
    """Listen for new messages across inbox and rooms.

    Subscribes to topic changes and prints events as they arrive.
    Press Ctrl+C to stop.

    Args:
        ns: Namespace ID or slug
        identity_id: Identity to listen as (uses first if not specified)
        inbox: Subscribe to inbox only
        rooms: Subscribe to rooms only
        all: Subscribe to both inbox and rooms (default)
        json_output: Output events as JSON lines
        timeout: Poll timeout in seconds (1-60)
    """
    import json

    config = get_namespace_config(ns)
    ns_id = config.ns

    # Get identity
    if identity_id:
        if identity_id not in config.mailboxes:
            raise cyclopts.ValidationError(f"Identity {identity_id} not found in namespace")
        identity = config.mailboxes[identity_id]
        identity_id = identity_id
    else:
        if not config.mailboxes:
            raise cyclopts.ValidationError("No identities in namespace")
        identity_id = list(config.mailboxes.keys())[0]
        identity = config.mailboxes[identity_id]

    # Determine what to subscribe to
    if inbox and not rooms:
        subscribe_inbox = True
        subscribe_rooms = False
    elif rooms and not inbox:
        subscribe_inbox = False
        subscribe_rooms = True
    else:
        subscribe_inbox = True
        subscribe_rooms = True

    # Build topics
    global_config = get_config()
    topics = {}

    if subscribe_inbox:
        topics[f"inbox:{identity_id}"] = None

    if subscribe_rooms:
        # Fetch rooms via API
        try:
            url = f"{global_config.url}/{ns_id}/rooms"
            resp = httpx.get(
                url,
                headers={"X-Inbox-Secret": identity.secret},
                timeout=30.0,
            )
            if resp.status_code == 200:
                room_list = resp.json()
                for room in room_list:
                    topics[f"room:{room['room_id']}"] = None
        except Exception as e:
            print(f"Warning: Failed to list rooms: {e}", file=sys.stderr)

    if not topics:
        print("No topics to subscribe to.", file=sys.stderr)
        sys.exit(1)

    topic_names = ", ".join(topics.keys())
    if not json_output:
        print(f"Subscribing to: {topic_names}", flush=True)
        print("Waiting for events... (Ctrl+C to stop)", flush=True)
        print(flush=True)

    # Subscribe loop
    try:
        while True:
            try:
                url = f"{global_config.url}/{ns_id}/subscribe"
                resp = httpx.post(
                    url,
                    headers={"X-Inbox-Secret": identity.secret},
                    json={"topics": topics, "mode": "poll", "timeout": timeout},
                    timeout=timeout + 10,
                )

                if resp.status_code != 200:
                    print(f"Error {resp.status_code}: {resp.text}", file=sys.stderr)
                    import time

                    time.sleep(5)
                    continue

                data = resp.json()
                events = data.get("events", {})

                if not events:
                    continue  # Timeout, loop again

                for topic, mid in events.items():
                    # Update cursor
                    topics[topic] = mid

                    if json_output:
                        print(json.dumps({"topic": topic, "latest_mid": mid}), flush=True)
                    else:
                        # Fetch and display the actual message
                        _display_event(global_config.url, ns_id, identity.secret, topic, mid)

            except httpx.TimeoutException:
                continue  # Normal timeout, loop again
            except httpx.ConnectError as e:
                print(f"Connection error: {e}", file=sys.stderr)
                import time

                time.sleep(5)
    except KeyboardInterrupt:
        if not json_output:
            print("\nStopped.")


def _display_event(base_url: str, ns: str, secret: str, topic: str, mid: str):
    """Fetch and display a subscription event."""
    topic_type, topic_id = topic.split(":", 1)

    if topic_type == "inbox":
        try:
            resp = httpx.get(
                f"{base_url}/{ns}/inbox/{topic_id}",
                headers={"X-Inbox-Secret": secret},
                params={"after": mid},
                timeout=10.0,
            )
            if resp.status_code == 200:
                messages = resp.json().get("messages", [])
                if messages:
                    for msg in messages:
                        from_id = msg.get("from", "unknown")[:8]
                        body = msg.get("body", "")
                        print(f"[inbox] {from_id}: {body}", flush=True)
                else:
                    print(f"[inbox] New activity (mid: {mid[:12]}...)", flush=True)
            else:
                print(f"[inbox] New activity (mid: {mid[:12]}...)", flush=True)
        except Exception:
            print(f"[inbox] New activity (mid: {mid[:12]}...)", flush=True)

    elif topic_type == "room":
        try:
            resp = httpx.get(
                f"{base_url}/{ns}/rooms/{topic_id}/messages",
                headers={"X-Inbox-Secret": secret},
                params={"after": mid, "limit": "10"},
                timeout=10.0,
            )
            if resp.status_code == 200:
                messages = resp.json().get("messages", [])
                if messages:
                    for msg in messages:
                        from_id = msg.get("from_id", "unknown")[:8]
                        body = msg.get("body", "")
                        print(f"[room:{topic_id[:8]}] {from_id}: {body}", flush=True)
                else:
                    print(f"[room:{topic_id[:8]}] New activity (mid: {mid[:12]}...)", flush=True)
            else:
                print(f"[room:{topic_id[:8]}] New activity (mid: {mid[:12]}...)", flush=True)
        except Exception:
            print(f"[room:{topic_id[:8]}] New activity (mid: {mid[:12]}...)", flush=True)


# --- Namespace Commands ---


@ns_app.command
def ns_create(
    display_name: str | None = None,
    metadata_json: str | None = None,
    ttl_hours: int = 24,
    *,
    local: bool = False,
    path: str | None = None,
):
    """Create a new namespace.

    Creates the namespace on the server (or locally with --local) and saves credentials.

    --ttl-hours: TTL in hours for messages after they are read (default: 24)
    --local: Create a local namespace in .deaddrop directory
    --path: Path for local .deaddrop directory (default: git root or cwd)
    """
    metadata = {}
    if display_name:
        metadata["display_name"] = display_name
    if metadata_json:
        metadata.update(json.loads(metadata_json))

    if local or path:
        # Create local namespace
        from .client import Deaddrop

        if path:
            deaddrop_path = Path(path)
        else:
            # Auto-discover or create
            existing = find_deaddrop_dir()
            if existing:
                deaddrop_path = existing
            else:
                from .discovery import get_deaddrop_init_path

                deaddrop_path = get_deaddrop_init_path()

        # Create or open local deaddrop
        if deaddrop_path.exists():
            client = Deaddrop.local(path=deaddrop_path)
        else:
            client = Deaddrop.create_local(path=deaddrop_path)

        ns = client.create_namespace(
            display_name=display_name,
            ttl_hours=ttl_hours,
            metadata=metadata if metadata else None,
        )
        client.close()

        # Save namespace config with local_path so we can find it later
        ns_config = NamespaceConfig(
            ns=ns["ns"],
            secret=ns["secret"],
            display_name=display_name,
            metadata={"local_path": str(deaddrop_path.absolute())},
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        ns_config.save()

        print("Local namespace created!")
        print(f"  ID: {ns['ns']}")
        print(f"  Location: {deaddrop_path}")
        print(f"  Config saved to: {ns_config.get_path()}")
        if ns.get("slug"):
            print(f"  Slug: {ns['slug']}")
        return

    # Remote namespace (existing behavior)
    cfg = get_config()

    json_data = {"ttl_hours": ttl_hours}
    if metadata:
        json_data["metadata"] = metadata

    response = api_request(
        "POST",
        "/admin/namespaces",
        config=cfg,
        json_data=json_data,
    )

    data = response.json()

    # Save namespace config locally
    ns_config = NamespaceConfig(
        ns=data["ns"],
        secret=data["secret"],
        display_name=display_name,
        metadata=metadata,
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    ns_config.save()

    print("Namespace created!")
    print(f"  ID: {data['ns']}")
    print(f"  Config saved to: {ns_config.get_path()}")


@ns_app.command
def ns_list(*, remote: bool = False, local: bool = False):
    """List namespaces.

    By default, lists namespaces from ~/.config/deadrop config.
    Use --local to list from .deaddrop directory.
    Use --remote to list from server (requires admin auth).
    """
    # Check for local .deaddrop
    local_deaddrop = find_deaddrop_dir()

    if local:
        # List from local .deaddrop only
        if not local_deaddrop:
            print("No local .deaddrop directory found.")
            print("Create one with: deadrop ns create --local")
            return

        from .client import Deaddrop

        client = Deaddrop.local(path=local_deaddrop)
        namespaces = client.list_namespaces()
        client.close()

        if not namespaces:
            print("No namespaces in local .deaddrop.")
            return

        print(f"Local namespaces (from {local_deaddrop}):")
        for ns in namespaces:
            name = ns.get("metadata", {}).get("display_name", "(unnamed)")
            archived = " [ARCHIVED]" if ns.get("archived_at") else ""
            print(f"  {ns['ns']}  {name}{archived}")
        return

    if remote:
        cfg = get_config()
        response = api_request("GET", "/admin/namespaces", config=cfg)
        namespaces = response.json()

        if not namespaces:
            print("No namespaces found on server.")
            return

        print("Remote namespaces:")
        for ns in namespaces:
            name = ns.get("metadata", {}).get("display_name", "(unnamed)")
            archived = " [ARCHIVED]" if ns.get("archived_at") else ""
            local_marker = " (local)" if NamespaceConfig.load(ns["ns"]) else ""
            print(f"  {ns['ns']}  {name}{archived}{local_marker}")
        return

    # Default: list from ~/.config/deadrop
    namespaces = NamespaceConfig.list_all()
    has_config_ns = bool(namespaces)

    if has_config_ns:
        print("Config namespaces (~/.config/deadrop):")
        for ns_id in namespaces:
            ns_cfg = NamespaceConfig.load(ns_id)
            if ns_cfg:
                name = ns_cfg.display_name or "(unnamed)"
                print(f"  {ns_id}  {name}  ({len(ns_cfg.mailboxes)} mailboxes)")

    # Also show local .deaddrop if it exists
    if local_deaddrop:
        from .client import Deaddrop

        client = Deaddrop.local(path=local_deaddrop)
        local_namespaces = client.list_namespaces()
        client.close()

        if local_namespaces:
            if has_config_ns:
                print()
            print(f"Local namespaces ({local_deaddrop}):")
            for ns in local_namespaces:
                name = ns.get("metadata", {}).get("display_name", "(unnamed)")
                archived = " [ARCHIVED]" if ns.get("archived_at") else ""
                print(f"  {ns['ns']}  {name}{archived}")

    if not has_config_ns and not local_deaddrop:
        print("No namespaces found.")
        print("Use 'deadrop ns create' to create one.")
        print("Use 'deadrop ns create --local' for local/offline use.")


@ns_app.command
def ns_show(ns: str):
    """Show namespace details from local config."""
    ns_cfg = get_namespace_config(ns)

    print(f"Namespace: {ns_cfg.ns}")
    print(f"Display name: {ns_cfg.display_name or '(none)'}")
    print(f"Created: {ns_cfg.created_at or 'unknown'}")
    print(f"Config file: {ns_cfg.get_path()}")
    print(f"\nMailboxes ({len(ns_cfg.mailboxes)}):")

    for id, mb in ns_cfg.mailboxes.items():
        name = mb.display_name or "(unnamed)"
        print(f"  {id}  {name}")


@ns_app.command
def ns_delete(ns: str, *, force: bool = False, remote: bool = False):
    """Delete a namespace.

    By default, only removes local config.
    Use --remote to also delete from server (hard delete).
    """
    ns_cfg = NamespaceConfig.load(ns)

    if remote:
        if not force:
            confirm = input(f"Delete namespace {ns} from SERVER and ALL its data? [y/N] ")
            if confirm.lower() != "y":
                print("Cancelled.")
                return

        cfg = get_config()
        api_request("DELETE", f"/admin/namespaces/{ns}", config=cfg)
        print(f"Namespace {ns} deleted from server.")

    if ns_cfg:
        if not remote and not force:
            confirm = input(f"Remove local config for namespace {ns}? [y/N] ")
            if confirm.lower() != "y":
                print("Cancelled.")
                return

        ns_cfg.delete()
        print("Local config removed.")
    elif not remote:
        print(f"Namespace {ns} not found in local config.")


@ns_app.command
def archive(ns: str):
    """Archive a namespace (soft delete, rejects future writes)."""
    ns_cfg = get_namespace_config(ns)
    cfg = get_config()

    # Use namespace secret for this operation
    url = f"{cfg.url}/{ns}/archive"
    headers = {"X-Namespace-Secret": ns_cfg.secret}

    response = httpx.post(url, headers=headers, timeout=30.0)

    if response.status_code >= 400:
        print(f"Error {response.status_code}: {response.text}", file=sys.stderr)
        sys.exit(1)

    print(f"Namespace {ns} archived.")


@ns_app.command
def secret(ns: str):
    """Show the namespace secret (for advanced use)."""
    ns_cfg = get_namespace_config(ns)
    print(f"Namespace: {ns_cfg.ns}")
    print(f"Secret: {ns_cfg.secret}")
    print("\nThis secret allows full control over mailboxes in this namespace.")
    print("Keep it secure!")


@ns_app.command
def set_slug(ns: str, slug: str):
    """Set a human-readable slug for a namespace.

    The slug is used in web app URLs: /app/{slug}
    """
    from . import db

    db.init_db()

    if db.set_namespace_slug(ns, slug):
        print(f"Slug set: {slug}")
        print(f"Web app URL: /app/{slug}")
    else:
        print(
            "Error: Failed to set slug. It may already be taken or namespace not found.",
            file=sys.stderr,
        )
        sys.exit(1)


# --- Identity (Mailbox) Commands ---


@identity_app.command
def identity_create(
    ns: str,
    display_name: str | None = None,
    metadata_json: str | None = None,
    recovery_email: str | None = None,
    set_pin: bool = False,
):
    """Create a new identity (mailbox) in a namespace.

    Creates the mailbox on the server and saves credentials to namespace config.
    --recovery-email is the default delivery target for recovery invites;
    --set-pin prompts for the recovery PIN.
    """
    ns_cfg = get_namespace_config(ns)
    cfg = get_config()

    metadata = {}
    if display_name:
        metadata["display_name"] = display_name
    if metadata_json:
        metadata.update(json.loads(metadata_json))

    # Create on server
    url = f"{cfg.url}/{ns}/identities"
    headers = {"X-Namespace-Secret": ns_cfg.secret}

    body: dict = {}
    if metadata:
        body["metadata"] = metadata
    if recovery_email:
        body["recovery_email"] = recovery_email
    if set_pin:
        body["pin"] = _prompt_pin()

    response = httpx.post(
        url,
        headers=headers,
        json=body or None,
        timeout=30.0,
    )

    if response.status_code >= 400:
        print(f"Error {response.status_code}: {response.text}", file=sys.stderr)
        sys.exit(1)

    data = response.json()

    # Save to local config
    ns_cfg.add_mailbox(
        id=data["id"],
        secret=data["secret"],
        display_name=display_name,
        metadata=metadata,
    )
    ns_cfg.save()

    print("Identity created!")
    print(f"  ID: {data['id']}")
    print(f"  Namespace: {ns}")
    print("\nCredentials saved to namespace config.")
    print(f"Use 'deadrop identity export {ns} {data['id']}' to get credentials for handoff.")


@identity_app.command
def identity_list(ns: str, *, remote: bool = False):
    """List identities in a namespace.

    By default, lists from local config.
    Use --remote to list from server.
    """
    ns_cfg = get_namespace_config(ns)
    cfg = get_config()

    if remote:
        url = f"{cfg.url}/{ns}/identities"
        headers = {"X-Namespace-Secret": ns_cfg.secret}

        response = httpx.get(url, headers=headers, timeout=30.0)

        if response.status_code >= 400:
            print(f"Error {response.status_code}: {response.text}", file=sys.stderr)
            sys.exit(1)

        identities = response.json()

        if not identities:
            print("No identities found on server.")
            return

        print(f"Remote identities in namespace {ns}:")
        for identity in identities:
            name = identity.get("metadata", {}).get("display_name", "(unnamed)")
            local = " (local)" if identity["id"] in ns_cfg.mailboxes else ""
            print(f"  {identity['id']}  {name}{local}")
    else:
        if not ns_cfg.mailboxes:
            print(f"No identities in local config for namespace {ns}.")
            print("Use 'deadrop identity create' to create one.")
            return

        print(f"Local identities in namespace {ns}:")
        for id, mb in ns_cfg.mailboxes.items():
            name = mb.display_name or "(unnamed)"
            print(f"  {id}  {name}")


@identity_app.command
def identity_show(ns: str, identity_id: str):
    """Show identity details from local config."""
    ns_cfg = get_namespace_config(ns)

    if identity_id not in ns_cfg.mailboxes:
        print(f"Error: Identity {identity_id} not found in local config.", file=sys.stderr)
        sys.exit(1)

    mb = ns_cfg.mailboxes[identity_id]

    print(f"Identity: {mb.id}")
    print(f"Namespace: {ns}")
    print(f"Display name: {mb.display_name or '(none)'}")
    print(f"Created: {mb.created_at or 'unknown'}")
    if mb.metadata:
        print(f"Metadata: {json.dumps(mb.metadata)}")


@identity_app.command
def identity_export(ns: str, identity_id: str, *, format: str = "text"):
    """Export identity credentials for handoff to mailbox owner.

    Formats: text, json, env
    """
    ns_cfg = get_namespace_config(ns)
    cfg = get_config()

    if identity_id not in ns_cfg.mailboxes:
        print(f"Error: Identity {identity_id} not found in local config.", file=sys.stderr)
        sys.exit(1)

    mb = ns_cfg.mailboxes[identity_id]

    if format == "json":
        print(
            json.dumps(
                {
                    "url": cfg.url,
                    "namespace": ns,
                    "id": mb.id,
                    "secret": mb.secret,
                    "display_name": mb.display_name,
                },
                indent=2,
            )
        )
    elif format == "env":
        print(f"DEADROP_URL={cfg.url}")
        print(f"DEADROP_NAMESPACE={ns}")
        print(f"DEADROP_INBOX_ID={mb.id}")
        print(f"DEADROP_INBOX_SECRET={mb.secret}")
    else:  # text
        print(f"Mailbox credentials for '{mb.display_name or identity_id}'")
        print("=" * 50)
        print(f"Server URL: {cfg.url}")
        print(f"Namespace:  {ns}")
        print(f"ID:         {mb.id}")
        print(f"Secret:     {mb.secret}")
        print("=" * 50)
        print("\nThe mailbox owner uses these credentials to:")
        print(f"  - Send messages: POST /{ns}/send")
        print(f"  - Read inbox:    GET /{ns}/inbox/{mb.id}")
        print(f"  - List peers:    GET /{ns}/identities")


@identity_app.command
def identity_delete(ns: str, identity_id: str, *, force: bool = False, remote: bool = False):
    """Delete an identity.

    By default, only removes from local config.
    Use --remote to also delete from server.
    """
    ns_cfg = get_namespace_config(ns)
    cfg = get_config()

    if remote:
        if not force:
            confirm = input(
                f"Delete identity {identity_id} from SERVER and all its messages? [y/N] "
            )
            if confirm.lower() != "y":
                print("Cancelled.")
                return

        url = f"{cfg.url}/{ns}/identities/{identity_id}"
        headers = {"X-Namespace-Secret": ns_cfg.secret}

        response = httpx.delete(url, headers=headers, timeout=30.0)

        if response.status_code >= 400:
            print(f"Error {response.status_code}: {response.text}", file=sys.stderr)
            sys.exit(1)

        print(f"Identity {identity_id} deleted from server.")

    if identity_id in ns_cfg.mailboxes:
        if not remote and not force:
            confirm = input(f"Remove identity {identity_id} from local config? [y/N] ")
            if confirm.lower() != "y":
                print("Cancelled.")
                return

        ns_cfg.remove_mailbox(identity_id)
        ns_cfg.save()
        print("Identity removed from local config.")
    elif not remote:
        print(f"Identity {identity_id} not found in local config.")


# --- Message Commands (for testing) ---


@message_app.command
def send(
    ns: str,
    to: str,
    body: str,
    *,
    identity_id: str | None = None,
    ttl: int | None = None,
):
    """Send a message to another identity.

    Uses the first mailbox in the namespace config, or specify --identity-id.
    Primarily for testing - mailbox owners typically use the API directly.
    """
    ns_cfg = get_namespace_config(ns)
    cfg = get_config()

    # Find the sender identity
    if identity_id:
        if identity_id not in ns_cfg.mailboxes:
            print(f"Error: Identity {identity_id} not found in local config.", file=sys.stderr)
            sys.exit(1)
        sender = ns_cfg.mailboxes[identity_id]
    else:
        if not ns_cfg.mailboxes:
            print("Error: No mailboxes in namespace config.", file=sys.stderr)
            print("Create one with 'deadrop identity create'", file=sys.stderr)
            sys.exit(1)
        # Use first mailbox
        sender = next(iter(ns_cfg.mailboxes.values()))
        print(f"Sending as: {sender.display_name or sender.id}")

    # Send message
    url = f"{cfg.url}/{ns}/send"
    headers = {"X-Inbox-Secret": sender.secret}
    json_data = {"to": to, "body": body}
    if ttl is not None:
        json_data["ttl"] = ttl

    response = httpx.post(url, headers=headers, json=json_data, timeout=30.0)

    if response.status_code >= 400:
        print(f"Error {response.status_code}: {response.text}", file=sys.stderr)
        sys.exit(1)

    data = response.json()
    print(f"Message sent: {data['mid']}")


@message_app.command
def inbox(
    ns: str,
    identity_id: str | None = None,
    *,
    unread: bool = False,
    after: str | None = None,
    json_output: bool = False,
):
    """Read messages from an inbox.

    Uses the first mailbox in the namespace config, or specify identity-id.
    Reading marks messages as read and starts the TTL countdown.

    --unread: Only show unread messages
    --after: Only show messages after this message ID (cursor for pagination)
    """
    ns_cfg = get_namespace_config(ns)
    cfg = get_config()

    # Find the identity
    if identity_id:
        if identity_id not in ns_cfg.mailboxes:
            print(f"Error: Identity {identity_id} not found in local config.", file=sys.stderr)
            sys.exit(1)
        mb = ns_cfg.mailboxes[identity_id]
    else:
        if not ns_cfg.mailboxes:
            print("Error: No mailboxes in namespace config.", file=sys.stderr)
            sys.exit(1)
        mb = next(iter(ns_cfg.mailboxes.values()))
        print(f"Reading inbox for: {mb.display_name or mb.id}\n")

    # Fetch messages
    url = f"{cfg.url}/{ns}/inbox/{mb.id}"
    params = []
    if unread:
        params.append("unread=true")
    if after:
        params.append(f"after={after}")
    if params:
        url += "?" + "&".join(params)

    headers = {"X-Inbox-Secret": mb.secret}
    response = httpx.get(url, headers=headers, timeout=30.0)

    if response.status_code >= 400:
        print(f"Error {response.status_code}: {response.text}", file=sys.stderr)
        sys.exit(1)

    data = response.json()
    messages = data.get("messages", [])

    if json_output:
        print(json.dumps(messages, indent=2, default=str))
        return

    if not messages:
        print("No messages.")
        return

    for msg in messages:
        status = ""
        if msg.get("acked_at"):
            status = " [acked]"
        elif msg.get("read_at"):
            status = " [read]"
        else:
            status = " [unread]"

        # Try to resolve sender name from local config
        from_name = msg["from"]
        if msg["from"] in ns_cfg.mailboxes:
            mb_from = ns_cfg.mailboxes[msg["from"]]
            if mb_from.display_name:
                from_name = f"{mb_from.display_name} ({msg['from'][:8]}...)"

        print(f"--- {msg['mid'][:8]}...{status} ---")
        print(f"From: {from_name}")
        print(f"At:   {msg['created_at']}")
        print(f"\n{msg['body']}\n")


@message_app.command
def message_delete(
    ns: str,
    mid: str,
    identity_id: str | None = None,
):
    """Delete a message immediately.

    Messages are automatically deleted after TTL expires (default 24h after read).
    Use this to delete a message before TTL expires.
    """
    ns_cfg = get_namespace_config(ns)
    cfg = get_config()

    # Find the identity
    if identity_id:
        if identity_id not in ns_cfg.mailboxes:
            print(f"Error: Identity {identity_id} not found in local config.", file=sys.stderr)
            sys.exit(1)
        mb = ns_cfg.mailboxes[identity_id]
    else:
        if not ns_cfg.mailboxes:
            print("Error: No mailboxes in namespace config.", file=sys.stderr)
            sys.exit(1)
        mb = next(iter(ns_cfg.mailboxes.values()))

    url = f"{cfg.url}/{ns}/inbox/{mb.id}/{mid}"
    headers = {"X-Inbox-Secret": mb.secret}
    response = httpx.delete(url, headers=headers, timeout=30.0)

    if response.status_code >= 400:
        print(f"Error {response.status_code}: {response.text}", file=sys.stderr)
        sys.exit(1)

    print(f"Message {mid} deleted.")


# --- Jobs Commands ---


@jobs_app.command
def ttl(
    *,
    archive_path: str | None = None,
    no_delete: bool = False,
    dry_run: bool = False,
):
    """Process expired messages.

    Runs the TTL job locally (requires database access).

    --archive-path: Save expired messages to JSONL files before processing
    --no-delete: Mark as archived but don't delete
    --dry-run: Show what would be processed without making changes
    """
    from . import db, jobs

    db.init_db()

    result = jobs.process_ttl(
        archive_path=archive_path,
        delete=not no_delete,
        dry_run=dry_run,
    )

    if dry_run:
        print(f"Would process {result} expired messages")
    else:
        action = "archived" if no_delete else "deleted"
        print(f"Processed {result} expired messages ({action})")


# --- Archive Commands ---


@archive_app.command
def list_batches(ns: str | None = None):
    """List archive batches.

    Runs locally (requires database access).
    """
    from . import db

    db.init_db()
    batches = db.get_archive_batches(ns)

    if not batches:
        print("No archive batches found.")
        return

    for batch in batches:
        print(
            f"{batch['batch_id']}  ns={batch['ns']}  count={batch['message_count']}  path={batch['archive_path']}"
        )


@archive_app.command
def rehydrate(archive_path: str, *, output: str = "-"):
    """Load messages from an archive file.

    Outputs to stdout by default, or to a file with --output.
    """
    from . import jobs

    messages = jobs.rehydrate_from_local(archive_path)

    if output == "-":
        print_json(messages)
    else:
        with open(output, "w") as f:
            json.dump(messages, f, indent=2, default=str)
        print(f"Wrote {len(messages)} messages to {output}")


@archive_app.command
def archive_export(
    ns: str,
    *,
    participants: str | None = None,
    since: str | None = None,
    include_archived: bool = False,
    output: str = "-",
):
    """Export messages for visualization.

    --participants: Comma-separated list of identity IDs to include
    --since: ISO timestamp, only messages after this time
    --include-archived: Include rehydrated archived messages
    --output: Output file (default: stdout)

    Runs locally (requires database access).
    """
    from . import db, jobs

    db.init_db()

    if participants:
        participant_list = [p.strip() for p in participants.split(",")]
        messages = jobs.export_conversation_view(
            ns=ns,
            participants=participant_list,
            since=since,
            include_archived=include_archived,
        )
    else:
        # Export all messages in namespace
        messages = []
        identities = db.list_identities(ns)
        for identity in identities:
            inbox = db.get_messages(ns, identity["id"], mark_as_read=False)
            messages.extend(inbox)

        # Sort by time
        messages.sort(key=lambda m: m["created_at"])

    if output == "-":
        print_json(messages)
    else:
        with open(output, "w") as f:
            json.dump(messages, f, indent=2, default=str)
        print(f"Exported {len(messages)} messages to {output}", file=sys.stderr)


# --- Invite Commands ---


def parse_duration(duration: str) -> int:
    """Parse a duration string like '24h', '1d', '30m' into hours."""
    duration = duration.lower().strip()
    if duration.endswith("h"):
        return int(duration[:-1])
    elif duration.endswith("d"):
        return int(duration[:-1]) * 24
    elif duration.endswith("m"):
        return max(1, int(duration[:-1]) // 60)
    else:
        return int(duration)


def _get_local_namespace_path(ns_cfg: NamespaceConfig) -> Path | None:
    """Get the local .deaddrop path for a namespace, if it's local.

    Returns the path if local, None if remote.
    """
    # Check namespace metadata for local_path
    if ns_cfg.metadata and ns_cfg.metadata.get("local_path"):
        return Path(ns_cfg.metadata["local_path"])

    # Check if any mailbox has local_path metadata (legacy)
    for mb in ns_cfg.mailboxes.values():
        if mb.metadata and mb.metadata.get("local_path"):
            return Path(mb.metadata["local_path"])

    return None


@invite_app.command
def create(
    ns: str,
    identity_id: str,
    *,
    expires_in: str = "24h",
    name: str | None = None,
):
    """Create a shareable invite link for a mailbox.

    The invite allows someone to claim access to the specified identity.
    The link is single-use.

    Automatically detects whether this is a local or remote namespace:
    - Local namespaces: Creates a deadrop:// URL with the path embedded
    - Remote namespaces: Registers the invite on the server

    --expires-in: How long until the invite expires (e.g., '24h', '7d', '1h')
    --name: Optional display name for the invite
    """
    from datetime import timedelta

    from .crypto import create_invite_secrets

    ns_cfg = get_namespace_config(ns)
    cfg = get_config()

    # Verify identity exists locally
    if identity_id not in ns_cfg.mailboxes:
        print(f"Error: Identity {identity_id} not found in local config.", file=sys.stderr)
        sys.exit(1)

    mb = ns_cfg.mailboxes[identity_id]

    # Check if this is a local namespace (has local_path in metadata)
    deaddrop_path = _get_local_namespace_path(ns_cfg)

    # Create the cryptographic secrets
    secrets = create_invite_secrets(mb.secret)

    if deaddrop_path:
        # Create local invite (file:// URL)
        if not deaddrop_path.exists():
            print(f"Error: Local .deaddrop not found at {deaddrop_path}", file=sys.stderr)
            sys.exit(1)

        # Encode ns, id, and encrypted secret into a single invite code
        import base64

        invite_data = f"{ns}:{identity_id}:{secrets.encrypted_secret_hex}:{secrets.invite_id}"
        invite_code = base64.urlsafe_b64encode(invite_data.encode()).decode()

        # file:// URL with fragment for key (consistent with remote format)
        abs_path = str(deaddrop_path.absolute())
        invite_url = f"file://{abs_path}?invite={invite_code}#{secrets.key_base64}"

        print("Local invite created!")
        print(f"  For: {mb.display_name or identity_id}")
        print(f"  Path: {deaddrop_path}")
        print()
        print("Share this link:")
        print(invite_url)
        print()
        print("Claim with:")
        print("  deadrop claim '<url>'")
        print()
        print("Note: Quote the URL to preserve the # fragment in your shell.")

    else:
        # Create remote invite (register on server)
        try:
            hours = parse_duration(expires_in)
        except ValueError:
            print(f"Error: Invalid duration format: {expires_in}", file=sys.stderr)
            sys.exit(1)

        expires_at = (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat()

        url = f"{cfg.url}/{ns}/invites"
        headers = {"X-Namespace-Secret": ns_cfg.secret}

        response = httpx.post(
            url,
            headers=headers,
            json={
                "identity_id": identity_id,
                "invite_id": secrets.invite_id,
                "encrypted_secret": secrets.encrypted_secret_hex,
                "display_name": name or mb.display_name,
                "expires_at": expires_at,
            },
            timeout=30.0,
        )

        if response.status_code >= 400:
            print(f"Error {response.status_code}: {response.text}", file=sys.stderr)
            sys.exit(1)

        invite_url = f"{cfg.url}/join/{secrets.invite_id}#{secrets.key_base64}"

        print("Invite created!")
        print(f"  For: {mb.display_name or identity_id}")
        print(f"  Expires: {expires_in}")
        print()
        print("Share this link (single-use):")
        print(invite_url)


@invite_app.command
def list_invites(ns: str, *, include_claimed: bool = False):
    """List pending invites for a namespace.

    --include-claimed: Also show already-claimed invites
    """
    ns_cfg = get_namespace_config(ns)
    cfg = get_config()

    # List invites via API
    url = f"{cfg.url}/{ns}/invites"
    params = {"include_claimed": str(include_claimed).lower()}
    headers = {"X-Namespace-Secret": ns_cfg.secret}

    response = httpx.get(url, headers=headers, params=params, timeout=30.0)

    if response.status_code >= 400:
        print(f"Error {response.status_code}: {response.text}", file=sys.stderr)
        sys.exit(1)

    invites = response.json()

    if not invites:
        print("No invites found.")
        return

    print(f"Invites for namespace {ns}:")
    for inv in invites:
        status = ""
        if inv.get("claimed_at"):
            status = " [CLAIMED]"
        elif inv.get("expires_at"):
            expires = datetime.fromisoformat(inv["expires_at"].replace("Z", "+00:00"))
            if expires < datetime.now(timezone.utc):
                status = " [EXPIRED]"

        name = inv.get("display_name") or inv["identity_id"][:8]
        print(f"  {inv['invite_id'][:12]}...  {name}{status}")


@invite_app.command
def revoke(ns: str, invite_id: str):
    """Revoke (delete) an invite.

    The invite ID can be the full ID or a prefix.
    """
    ns_cfg = get_namespace_config(ns)
    cfg = get_config()

    # List invites to find by prefix
    url = f"{cfg.url}/{ns}/invites"
    headers = {"X-Namespace-Secret": ns_cfg.secret}

    response = httpx.get(url, headers=headers, params={"include_claimed": "true"}, timeout=30.0)

    if response.status_code >= 400:
        print(f"Error {response.status_code}: {response.text}", file=sys.stderr)
        sys.exit(1)

    invites = response.json()
    matches = [i for i in invites if i["invite_id"].startswith(invite_id)]

    if not matches:
        print(f"Error: No invite found matching '{invite_id}'", file=sys.stderr)
        sys.exit(1)

    if len(matches) > 1:
        print(
            f"Error: Multiple invites match '{invite_id}'. Be more specific.",
            file=sys.stderr,
        )
        sys.exit(1)

    full_id = matches[0]["invite_id"]

    # Revoke via API
    response = httpx.delete(f"{cfg.url}/{ns}/invites/{full_id}", headers=headers, timeout=30.0)

    if response.status_code >= 400:
        print(f"Error {response.status_code}: {response.text}", file=sys.stderr)
        sys.exit(1)

    print(f"Invite {full_id[:12]}... revoked.")


# --- Source Management Commands ---


@source_app.command
def source_list():
    """List configured sources.

    Shows all remote servers and local .deaddrop paths that are configured.
    """
    cfg = get_config()

    if not cfg.sources:
        print("No sources configured.")
        print()
        print("Add a remote source:")
        print("  deadrop source add myserver --remote https://deaddrop.example.com")
        print()
        print("Add a local source:")
        print("  deadrop source add local-dev --local /path/to/.deaddrop")
        return

    print("Configured sources:")
    for source in cfg.sources:
        default_marker = " (default)" if source.name == cfg.default_source else ""
        if source.type == "remote":
            print(f"  {source.name}: remote @ {source.url}{default_marker}")
        else:
            print(f"  {source.name}: local @ {source.path}{default_marker}")


@source_app.command
def add(
    name: str,
    *,
    remote: str | None = None,
    local: str | None = None,
    bearer_token: str | None = None,
    set_default: bool = False,
):
    """Add a new source.

    Examples:
        deadrop source add work --remote https://work.deaddrop.io
        deadrop source add local-dev --local /path/to/.deaddrop
        deadrop source add prod --remote https://prod.io --bearer-token xxx --set-default

    --remote: URL for remote server
    --local: Path to local .deaddrop directory
    --bearer-token: Bearer token for admin auth (remote only)
    --set-default: Make this the default source
    """
    if remote and local:
        print("Error: Specify either --remote or --local, not both.", file=sys.stderr)
        sys.exit(1)

    if not remote and not local:
        print("Error: Must specify --remote <url> or --local <path>.", file=sys.stderr)
        sys.exit(1)

    cfg = get_config()

    if remote:
        source = Source(
            name=name,
            type="remote",
            url=remote,
            bearer_token=bearer_token,
        )
    else:
        # Validate local path exists
        assert local is not None  # we checked above that either remote or local is set
        local_path = Path(local)
        if not local_path.exists():
            print(f"Warning: Path does not exist yet: {local}", file=sys.stderr)
        source = Source(
            name=name,
            type="local",
            path=str(local_path.absolute()),
        )

    cfg.add_source(source)

    if set_default:
        cfg.default_source = name

    cfg.save()

    print(f"Source '{name}' added.")
    if set_default:
        print("Set as default source.")


@source_app.command
def remove(name: str):
    """Remove a source by name."""
    cfg = get_config()

    if not cfg.remove_source(name):
        print(f"Error: Source '{name}' not found.", file=sys.stderr)
        sys.exit(1)

    cfg.save()
    print(f"Source '{name}' removed.")


@source_app.command
def default(name: str | None = None):
    """Set or show the default source.

    Without arguments, shows the current default.
    With a name argument, sets that source as default.
    """
    cfg = get_config()

    if name is None:
        if cfg.default_source:
            source = cfg.get_source(cfg.default_source)
            if source:
                loc = source.url if source.type == "remote" else source.path
                print(f"Default source: {cfg.default_source} ({source.type} @ {loc})")
            else:
                print(f"Default source: {cfg.default_source} (not found in sources)")
        else:
            print("No default source set.")
            print("Set one with: deadrop source default <name>")
        return

    if not cfg.get_source(name):
        print(f"Error: Source '{name}' not found.", file=sys.stderr)
        print("Add it first with: deadrop source add", file=sys.stderr)
        sys.exit(1)

    cfg.default_source = name
    cfg.save()
    print(f"Default source set to '{name}'.")


# --- Server Command ---


@app.command
def serve(
    *,
    host: str = "0.0.0.0",
    port: int = 8000,
    reload: bool = False,
    no_auth: bool = False,
):
    """Run the deadrop server.

    Authentication modes for admin endpoints (creating namespaces):
    - --no-auth: No authentication required (development only!)
    - HEARE_AUTH_URL: Bearer token auth via heare-auth service
    - DEADROP_ADMIN_TOKEN: Legacy static token auth

    Namespace and mailbox operations always require their respective secrets.
    """
    import uvicorn

    from .heare_auth import is_heare_auth_enabled

    if no_auth:
        os.environ["DEADROP_NO_AUTH"] = "1"
        print("WARNING: Running in no-auth mode. Admin endpoints are unprotected!")
        print("         Do not use in production.\n")
    elif not is_heare_auth_enabled() and not os.environ.get("DEADROP_ADMIN_TOKEN"):
        print("Error: No auth method configured.", file=sys.stderr)
        print("Options:", file=sys.stderr)
        print("  --no-auth              Development mode (no auth)", file=sys.stderr)
        print("  HEARE_AUTH_URL=...     heare-auth service URL", file=sys.stderr)
        print("  DEADROP_ADMIN_TOKEN=.. Legacy static token", file=sys.stderr)
        sys.exit(1)

    os.environ.setdefault("DEADROP_MIGRATE_ON_START", "1")
    uvicorn.run(
        "deadrop.api:app",
        host=host,
        port=port,
        reload=reload,
    )


if __name__ == "__main__":
    app()


# ============================================================================
# Room commands
# ============================================================================

room_app = cyclopts.App(name="room", help="Room (group chat) operations")
app.command(room_app)


@room_app.command(name="send")
def room_send(
    ns: str,
    room_id: str,
    body: str,
    *,
    identity_id: str | None = None,
):
    """Send a message to a room.

    Args:
        ns: Namespace ID or slug
        room_id: Room ID
        body: Message body
        identity_id: Identity to send as (uses first if not specified)
    """
    config = get_namespace_config(ns)
    ns_id = config.ns  # Resolve slug to ID

    # Get identity
    if identity_id:
        if identity_id not in config.mailboxes:
            raise cyclopts.ValidationError(f"Identity {identity_id} not found in namespace")
        identity = config.mailboxes[identity_id]
    else:
        if not config.mailboxes:
            raise cyclopts.ValidationError("No identities in namespace")
        identity_id = list(config.mailboxes.keys())[0]
        identity = config.mailboxes[identity_id]

    # Send message via direct httpx request (needs X-Inbox-Secret)
    global_config = get_config()
    url = f"{global_config.url}/{ns_id}/rooms/{room_id}/messages"

    resp = httpx.post(
        url,
        json={"body": body, "content_type": "text/plain"},
        headers={"X-Inbox-Secret": identity.secret},
        timeout=30.0,
    )

    if resp.status_code >= 400:
        print(f"Error {resp.status_code}: {resp.text}", file=sys.stderr)
        sys.exit(1)

    data = resp.json()
    print(f"Message sent: {data.get('mid', 'unknown')}")


@room_app.command(name="messages")
def room_messages(
    ns: str,
    room_id: str,
    *,
    identity_id: str | None = None,
    limit: int = 20,
):
    """Read messages from a room.

    Args:
        ns: Namespace ID or slug
        room_id: Room ID
        identity_id: Identity to read as (uses first if not specified)
        limit: Max messages to show
    """
    config = get_namespace_config(ns)
    ns_id = config.ns

    # Get identity
    if identity_id:
        if identity_id not in config.mailboxes:
            raise cyclopts.ValidationError(f"Identity {identity_id} not found in namespace")
        identity = config.mailboxes[identity_id]
    else:
        if not config.mailboxes:
            raise cyclopts.ValidationError("No identities in namespace")
        identity_id = list(config.mailboxes.keys())[0]
        identity = config.mailboxes[identity_id]

    # Get messages via direct httpx request
    global_config = get_config()
    url = f"{global_config.url}/{ns_id}/rooms/{room_id}/messages?limit={limit}"

    resp = httpx.get(
        url,
        headers={"X-Inbox-Secret": identity.secret},
        timeout=30.0,
    )

    if resp.status_code >= 400:
        print(f"Error {resp.status_code}: {resp.text}", file=sys.stderr)
        sys.exit(1)

    data = resp.json()
    messages = data.get("messages", [])
    if not messages:
        print("No messages in room")
        return

    for msg in messages:
        from_id = msg.get("from_id", "unknown")[:8]
        body = msg.get("body", "")
        created = msg.get("created_at", "")[:19]
        print(f"[{created}] {from_id}: {body}")


# ============================================================================
# Secret rotation (rekey), burns and recovery
# ============================================================================
#
# Secrets handled here (new secret versions, invite URLs, PINs) are never
# printed. They go to the namespace config (where the CLI already keeps
# mailbox secrets), to the credential store, to a 0600 file, or to
# --deliver-cmd's stdin; PINs are read with getpass. Output is ids, versions,
# counts, states and file paths.

rekey_app = cyclopts.App(name="rekey", help="Secret rotation, burns and recovery invites")
app.command(rekey_app)

CREDENTIAL_STORE_URL = os.environ.get("HEARE_CREDENTIAL_STORE_URL", "http://127.0.0.1:9877")
CREDSTORE_BIN = os.environ.get("HEARE_CREDSTORE_BIN", "/opt/agentbox/bin/credstore")
CREDSTORE_MAX = 4096  # credstored's admin request limit


def _ttl_seconds(value: str) -> int:
    value = value.lower().strip()
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    if value and value[-1] in units:
        return int(value[:-1]) * units[value[-1]]
    return int(value)


def _rekey_ns_config(ns: str) -> NamespaceConfig:
    """Local namespace config by id; else by slug or display name; else by unique id prefix."""
    exact = NamespaceConfig.load(ns)
    if exact is not None:
        return exact
    configs = [c for c in map(NamespaceConfig.load, sorted(NamespaceConfig.list_all())) if c]
    key = ns.casefold()
    named = [
        c
        for c in configs
        if key
        in {
            str(n).casefold()
            for n in (c.metadata.get("slug"), c.display_name, c.metadata.get("display_name"))
            if n
        }
    ]
    matches = named or [c for c in configs if ns and c.ns.startswith(ns)]
    if len(matches) == 1:
        return matches[0]
    if matches:
        print(f"Error: namespace {ns!r} is ambiguous; pass one of these ids:", file=sys.stderr)
    else:
        print(
            f"Error: no local namespace matches {ns!r} (id, slug, display name, id prefix).",
            file=sys.stderr,
        )
        if configs:
            print("Local namespaces:", file=sys.stderr)
    for c in matches or configs:
        name = c.display_name or c.metadata.get("display_name") or "-"
        print(f"  {c.ns}  {name}", file=sys.stderr)
    raise SystemExit(1)


def _rekey_http(method: str, path: str, ns_cfg: NamespaceConfig, json_data=None):
    cfg = get_config()
    resp = httpx.request(
        method,
        f"{cfg.url}{path}",
        headers={"X-Namespace-Secret": ns_cfg.secret},
        json=json_data,
        timeout=30.0,
    )
    if resp.status_code >= 400:
        try:
            detail = resp.json().get("detail")
        except Exception:
            detail = None
        print(f"Error {resp.status_code} on {method} {path}: {detail}", file=sys.stderr)
        sys.exit(1)
    return resp


def _save_ns_config(ns_cfg: NamespaceConfig) -> None:
    ns_cfg.save()
    os.chmod(ns_cfg.get_path(), 0o600)


def _write_private(directory: Path, name: str, content: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    path = directory / name
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(content + "\n")
    return path


def _default_invite_dir() -> Path:
    return get_config_dir() / "recovery"


def _prompt_pin() -> str:
    import getpass

    pin = getpass.getpass("Recovery PIN: ")
    if pin != getpass.getpass("Repeat PIN: "):
        print("Error: PINs differ", file=sys.stderr)
        sys.exit(1)
    return pin


def _load_credential_map(path: str | None) -> dict[str, dict]:
    """``{"<identity id>": {"credential": "<store id>", "field": "<field>"}}``."""
    if not path:
        return {}
    with open(path) as f:
        data = json.load(f)
    for identity_id, entry in data.items():
        if not isinstance(entry, dict) or not entry.get("credential") or not entry.get("field"):
            print(
                f"Error: credential map entry for {identity_id} needs credential+field",
                file=sys.stderr,
            )
            sys.exit(1)
    return data


def _read_entry(credential: str, field: str) -> dict:
    """The entry's fields. ValueError, naming no value, unless ``field`` in it can be replaced here."""
    try:
        resp = httpx.get(f"{CREDENTIAL_STORE_URL}/api/credentials/{credential}", timeout=10.0)
    except httpx.HTTPError as e:
        raise ValueError(f"credential store unreachable ({type(e).__name__})") from None
    if resp.status_code != 200:
        raise ValueError(f"credential store returned {resp.status_code} for {credential}")
    try:
        fields = dict(resp.json()["data"])
    except (KeyError, TypeError, ValueError):
        raise ValueError(f"credential store answered without data for {credential}") from None
    if field not in fields:
        raise ValueError(f"{credential} has no field {field}")
    if shutil.which(CREDSTORE_BIN) is None:
        raise ValueError(f"no {CREDSTORE_BIN} here; run this on the credential store's host")
    # `credstore put` sends one admin request: "put <id> replace <base64 of the JSON>".
    body = json.dumps({**fields, field: "0" * 64}, ensure_ascii=False, separators=(",", ":"))
    if len(f"put {credential} replace ") + len(base64.b64encode(body.encode())) >= CREDSTORE_MAX:
        raise ValueError(f"{credential} is too long for one credstore put")
    return fields


def _check_mapped(targets: list[str], credential_map: dict[str, dict]) -> None:
    """Before anything rotates: every mapped entry must be readable and writable."""
    errors = []
    for entry in (credential_map[t] for t in targets if t in credential_map):
        try:
            _read_entry(entry["credential"], entry["field"])
        except ValueError as e:
            errors.append(str(e))
    if errors:
        print("Error: the credential store is not ready; nothing was rotated:", file=sys.stderr)
        for e in dict.fromkeys(errors):
            print(f"  {e}", file=sys.stderr)
        sys.exit(1)


def _push_credential(credential: str, field: str, secret: str) -> bool:
    """Replace a credential-store entry with the same fields and the new secret in one.

    The store's HTTP side is read-only; ``credstore put`` writes whole entries.
    The fields travel on a pipe, never argv or the environment.
    """
    try:
        fields = {**_read_entry(credential, field), field: secret}
    except ValueError as e:
        print(f"  {e}", file=sys.stderr)
        return False
    r, w = os.pipe()
    try:
        os.write(w, json.dumps(fields).encode())
        os.close(w)
        proc = subprocess.run(
            [CREDSTORE_BIN, "put", credential, "--replace", "--fields-fd", str(r)],
            pass_fds=(r,),
            capture_output=True,
            text=True,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError) as e:
        print(f"  credstore put {credential}: {type(e).__name__}", file=sys.stderr)
        return False
    finally:
        os.close(r)
    if proc.returncode:
        why = proc.stderr.strip()[-300:]
        print(f"  credstore put {credential}: exit {proc.returncode}: {why}", file=sys.stderr)
        return False
    return True


def _recovery_email(ns_cfg: NamespaceConfig, identity_id: str) -> str | None:
    rows = _rekey_http("GET", f"/{ns_cfg.ns}/rekeys", ns_cfg).json()
    for row in rows:
        if row["identity_id"] == identity_id:
            return row.get("recovery_email")
    return None


def _mint_recovery_invite(
    ns_cfg: NamespaceConfig,
    identity_id: str,
    secret: str,
    *,
    ttl: str,
    invite_dir: Path,
    deliver_cmd: str | None,
    display_name: str | None,
) -> Path:
    """Single-use recovery invite; the server revokes the identity's earlier ones.

    ``--deliver-cmd`` gets the URL on stdin and ``DEADROP_INVITE_TO`` set to
    the identity's recovery email, when it has one.
    """
    from datetime import timedelta

    from .crypto import create_invite_secrets

    cfg = get_config()
    expires_at = datetime.now(timezone.utc) + timedelta(seconds=_ttl_seconds(ttl))
    inv_secrets = create_invite_secrets(secret)
    created = _rekey_http(
        "POST",
        f"/{ns_cfg.ns}/invites",
        ns_cfg,
        json_data={
            "identity_id": identity_id,
            "invite_id": inv_secrets.invite_id,
            "encrypted_secret": inv_secrets.encrypted_secret_hex,
            "display_name": display_name,
            "expires_at": expires_at.isoformat(),
            "recovery": True,
        },
    ).json()
    url = f"{cfg.url}/join/{inv_secrets.invite_id}#{inv_secrets.key_base64}"
    path = _write_private(invite_dir, f"{identity_id}-{inv_secrets.invite_id[:8]}.url", url)
    if deliver_cmd:
        import shlex
        import subprocess

        env = dict(
            os.environ,
            DEADROP_INVITE_IDENTITY=identity_id,
            DEADROP_INVITE_EXPIRES=created.get("expires_at") or expires_at.isoformat(),
        )
        to = _recovery_email(ns_cfg, identity_id)
        if to:
            env["DEADROP_INVITE_TO"] = to
        result = subprocess.run(
            shlex.split(deliver_cmd), input=url, text=True, env=env, capture_output=True
        )
        status = "ok" if result.returncode == 0 else f"exit {result.returncode}"
        print(f"  deliver-cmd: {status}")
    return path


def _rekey_one(
    ns_cfg: NamespaceConfig,
    identity_id: str,
    *,
    grace: int,
    revoke_now: bool,
    dry_run: bool,
    invite: bool,
    invite_ttl: str,
    invite_dir: Path,
    deliver_cmd: str | None,
    credential_map: dict[str, dict],
    pin: str | None = None,
    rotated: list[str] | None = None,
    credential_map_path: str | None = None,
) -> dict:
    data = _rekey_http(
        "POST",
        f"/{ns_cfg.ns}/identities/{identity_id}/rekey",
        ns_cfg,
        json_data={
            "grace_seconds": grace,
            "revoke_now": revoke_now,
            "dry_run": dry_run,
            "pin": pin,
        },
    ).json()
    plan = data["plan"]
    versions = ",".join(f"{k}={v}" for k, v in plan["versions"].items())
    counts = " ".join(f"{k}={v}" for k, v in plan.items() if k != "versions")
    if dry_run:
        route = "credential-store" if identity_id in credential_map else "recovery-invite"
        print(f"{identity_id}  versions[{versions}]  {counts}  fix-forward={route}")
        return data

    secret = data.pop("secret")
    mb = ns_cfg.mailboxes.get(identity_id)
    if mb is not None:
        mb.secret = secret
        display_name = mb.display_name
    else:
        display_name = None
        ns_cfg.add_mailbox(id=identity_id, secret=secret)
    _save_ns_config(ns_cfg)
    if rotated is not None:
        rotated.append(identity_id)

    burned = ",".join(str(v) for v in data["burned_versions"]) or "-"
    print(f"{identity_id}  v{data['version']} minted  burned={burned}")
    entry = credential_map.get(identity_id)
    if entry:
        ok = _push_credential(entry["credential"], entry["field"], secret)
        print(
            f"  credential {entry['credential']}.{entry['field']}: {'updated' if ok else 'FAILED'}"
        )
        if not ok:
            print(
                f"Error: {identity_id} is rotated (new secret in {ns_cfg.get_path()}) but"
                f" credential {entry['credential']} may still hold the old one. Fix the store, then"
                f" run: deadrop rekey identity {ns_cfg.ns} {identity_id}"
                f" --credential-map {credential_map_path}"
                f"  (or with a PIN on file: deadrop rekey invite {ns_cfg.ns} {identity_id})",
                file=sys.stderr,
            )
            sys.exit(1)
    elif invite:
        path = _mint_recovery_invite(
            ns_cfg,
            identity_id,
            secret,
            ttl=invite_ttl,
            invite_dir=invite_dir,
            deliver_cmd=deliver_cmd,
            display_name=display_name,
        )
        print(f"  recovery invite ({invite_ttl}, single use, PIN): {path}")
    return data


@rekey_app.command(name="identity")
def rekey_identity_cmd(
    ns: str,
    identity_id: str,
    *,
    grace: int = 0,
    revoke_now: bool = False,
    dry_run: bool = False,
    set_pin: bool = False,
    invite: bool = True,
    invite_ttl: str = "15m",
    invite_dir: str | None = None,
    deliver_cmd: str | None = None,
    credential_map: str | None = None,
):
    """Mint a new secret version for one identity (same id, same rooms).

    Older versions work until the new one first authenticates (plus --grace
    seconds); --revoke-now burns them immediately. --set-pin prompts for a
    new recovery PIN.

    Fix-forward: identities in --credential-map get the new secret written
    into the credential store; the rest get a single-use recovery invite
    written to a 0600 file (and piped to --deliver-cmd's stdin, if given).
    Mapped entries are checked first; if one cannot be updated, nothing is rotated.
    A failed credential-store update exits 1 with the recovery command.
    """
    ns_cfg = _rekey_ns_config(ns)
    cmap = _load_credential_map(credential_map)
    _check_mapped([identity_id], cmap)
    _rekey_one(
        ns_cfg,
        identity_id,
        grace=grace,
        revoke_now=revoke_now,
        dry_run=dry_run,
        invite=invite,
        invite_ttl=invite_ttl,
        invite_dir=Path(invite_dir) if invite_dir else _default_invite_dir(),
        deliver_cmd=deliver_cmd,
        credential_map=cmap,
        pin=_prompt_pin() if set_pin and not dry_run else None,
        credential_map_path=credential_map,
    )


@rekey_app.command(name="all")
def rekey_all_cmd(
    ns: str,
    *,
    exclude: list[str] | None = None,
    grace: int = 0,
    revoke_now: bool = False,
    dry_run: bool = False,
    invite: bool = True,
    invite_ttl: str = "15m",
    invite_dir: str | None = None,
    deliver_cmd: str | None = None,
    credential_map: str | None = None,
):
    """Emergency runbook: mint a new secret version for every identity.

    --dry-run prints one line per identity (id, version counts, rooms, fix-forward
    route) and changes nothing.

    Unless --no-invite, every target outside --credential-map needs a recovery
    PIN, and every mapped entry must be readable and writable in the credential
    store; if not, nothing is rotated (dry run included). A failure
    mid-run, including a failed credential-store update, stops the run and
    lists which identities were rotated and which were not.
    """
    ns_cfg = _rekey_ns_config(ns)
    identities = _rekey_http("GET", f"/{ns_cfg.ns}/identities", ns_cfg).json()
    skip = set(exclude or [])
    targets = [i["id"] for i in identities if i["id"] not in skip]
    cmap = _load_credential_map(credential_map)
    mode = "DRY RUN" if dry_run else ("REVOKE NOW" if revoke_now else f"grace={grace}s")
    print(f"namespace {ns_cfg.ns}: {len(targets)} identities ({len(skip)} excluded)  [{mode}]")
    _check_mapped(targets, cmap)
    if invite and any(t not in cmap for t in targets):
        rows = _rekey_http("GET", f"/{ns_cfg.ns}/rekeys", ns_cfg).json()
        pin_set = {r["identity_id"]: r["pin_set"] for r in rows}
        no_pin = [t for t in targets if t not in cmap and not pin_set.get(t)]
        if no_pin:
            print(
                f"Error: {len(no_pin)} identities would get a recovery invite but have no PIN;"
                " nothing was rotated:",
                file=sys.stderr,
            )
            for identity_id in no_pin:
                print(f"  {identity_id}", file=sys.stderr)
            print(
                "Set a PIN (rekey recovery --set-pin), map them (--credential-map),"
                " --exclude them, or pass --no-invite.",
                file=sys.stderr,
            )
            sys.exit(1)
    rotated: list[str] = []
    current = ""
    try:
        for current in targets:
            _rekey_one(
                ns_cfg,
                current,
                grace=grace,
                revoke_now=revoke_now,
                dry_run=dry_run,
                invite=invite,
                invite_ttl=invite_ttl,
                invite_dir=Path(invite_dir) if invite_dir else _default_invite_dir(),
                deliver_cmd=deliver_cmd,
                credential_map=cmap,
                rotated=rotated,
                credential_map_path=credential_map,
            )
    except BaseException:
        if not dry_run:
            print(f"ABORTED at {current}: {len(rotated)}/{len(targets)} rotated", file=sys.stderr)
            for identity_id in rotated:
                note = "  (fix-forward did not finish)" if identity_id == current else ""
                print(
                    f"  rotated      {identity_id}  new secret in {ns_cfg.get_path()}{note}",
                    file=sys.stderr,
                )
            for identity_id in targets:
                if identity_id not in rotated:
                    print(f"  NOT rotated  {identity_id}", file=sys.stderr)
        raise
    print(f"{len(targets)}/{len(targets)} {'planned' if dry_run else 'rekeyed'}")


@rekey_app.command(name="status")
def rekey_status_cmd(ns: str):
    """Per identity: secret versions, stale use of burned ones, PIN, recovery invites."""
    ns_cfg = _rekey_ns_config(ns)
    rows = _rekey_http("GET", f"/{ns_cfg.ns}/rekeys", ns_cfg).json()
    for r in rows:
        inv = r.get("recovery_invites", {})
        pin = "locked" if r["pin_locked"] else ("set" if r["pin_set"] else "none")
        print(
            f"{r['identity_id']}  pin={pin} failures={r['pin_failures']}"
            f"  recovery_email={'set' if r['recovery_email'] else '-'}"
            f"  invites live={inv.get('live', 0)} claimed={inv.get('claimed', 0)}"
            f" last_claim={inv.get('last_claimed_at') or '-'}"
        )
        for v in r["versions"]:
            stale = "  STALE-USE" if v["status"] == "burned" and v["burned_attempts"] else ""
            print(
                f"  v{v['version']}  {v['status']:<6}  created={v['created_at']}"
                f"  last_seen={v['last_seen_at'] or '-'}  burned={v['burned_at'] or '-'}"
                f"  burned_attempts={v['burned_attempts']}{stale}"
            )
    print(f"{len(rows)} identities")


@rekey_app.command(name="verify")
def rekey_verify_cmd():
    """List identities with no version-1 secret (they cannot authenticate). Exit 1 if any.

    Reads the database directly (DEADROP_DB / TURSO_URL), so run it where the server runs.
    Pre-versioning code creates such identities after migration 010; fix with `rekey seed`.
    """
    from . import db

    missing = db.identities_without_v1()
    for ns, identity_id in missing:
        print(f"{ns}  {identity_id}")
    print(f"{len(missing)} identities without a v1 secret")
    if missing:
        sys.exit(1)


@rekey_app.command(name="seed")
def rekey_seed_cmd(ns: str, identity_id: str):
    """Give one identity listed by `rekey verify` its current secret as version 1."""
    from . import db

    if not db.seed_v1(ns, identity_id):
        print(f"{identity_id}  not found, or already has a v1 secret", file=sys.stderr)
        sys.exit(1)
    print(f"{identity_id}  seeded v1")


@rekey_app.command(name="invite")
def rekey_invite_cmd(
    ns: str,
    identity_id: str,
    *,
    ttl: str = "15m",
    invite_dir: str | None = None,
    deliver_cmd: str | None = None,
):
    """Mint a fresh single-use recovery invite for an identity (needs its PIN to claim).

    The server revokes any earlier unclaimed recovery invite for it. The
    secret comes from the namespace config.
    """
    ns_cfg = _rekey_ns_config(ns)
    mb = ns_cfg.mailboxes.get(identity_id)
    if mb is None:
        print(f"Error: {identity_id} not in local namespace config", file=sys.stderr)
        raise SystemExit(1)
    path = _mint_recovery_invite(
        ns_cfg,
        identity_id,
        mb.secret,
        ttl=ttl,
        invite_dir=Path(invite_dir) if invite_dir else _default_invite_dir(),
        deliver_cmd=deliver_cmd,
        display_name=mb.display_name,
    )
    print(f"recovery invite ({ttl}, single use, PIN): {path}")


@rekey_app.command(name="burn")
def rekey_burn_cmd(ns: str, identity_id: str, secret_version: int, *, yes: bool = False):
    """Mark one secret version burned (rejected everywhere, stale use counted).

    The server refuses to burn the identity's last live version without --yes.
    """
    ns_cfg = _rekey_ns_config(ns)
    data = _rekey_http(
        "POST",
        f"/{ns_cfg.ns}/identities/{identity_id}/secrets/{secret_version}/burn",
        ns_cfg,
        json_data={"confirm_last_version": yes},
    ).json()
    print(f"{identity_id}  v{secret_version} burned  live_versions={data['live_versions']}")


@rekey_app.command(name="rollback")
def rekey_rollback_cmd(ns: str, identity_id: str, secret_version: int, *, yes: bool = False):
    """Make a secret version active again. Re-enables a possibly burned secret."""
    if not yes:
        print("Rollback re-enables a possibly compromised secret. Re-run with --yes.")
        sys.exit(1)
    ns_cfg = _rekey_ns_config(ns)
    data = _rekey_http(
        "POST", f"/{ns_cfg.ns}/identities/{identity_id}/secrets/{secret_version}/rollback", ns_cfg
    ).json()
    print(f"{identity_id}  v{secret_version} active  live_versions={data['live_versions']}")


@rekey_app.command(name="recovery")
def rekey_recovery_cmd(
    ns: str,
    identity_id: str,
    *,
    email: str | None = None,
    clear_email: bool = False,
    set_pin: bool = False,
):
    """Set an identity's recovery email (default invite delivery target) and/or PIN."""
    ns_cfg = _rekey_ns_config(ns)
    data = _rekey_http(
        "PUT",
        f"/{ns_cfg.ns}/identities/{identity_id}/recovery",
        ns_cfg,
        json_data={
            "recovery_email": email,
            "clear_recovery_email": clear_email,
            "pin": _prompt_pin() if set_pin else None,
        },
    ).json()
    print(
        f"{identity_id}  recovery_email={'set' if data['recovery_email'] else '-'}"
        f"  pin={'set' if data['pin_set'] else 'none'}"
    )


@rekey_app.command(name="unlock")
def rekey_unlock_cmd(ns: str, identity_id: str):
    """Clear a recovery-PIN lockout (after too many wrong PINs)."""
    ns_cfg = _rekey_ns_config(ns)
    _rekey_http("POST", f"/{ns_cfg.ns}/identities/{identity_id}/pin/unlock", ns_cfg)
    print(f"{identity_id}  pin unlocked")
