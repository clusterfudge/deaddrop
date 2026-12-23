"""FastAPI application for deadrop."""

import asyncio
import contextvars
import hashlib
import json
import logging
import os
import re as _re
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    Response,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from . import cache, db, instrument, push, rekey
from .turso_http import TursoUnavailableError
from .auth import RETIRED_DETAIL, hash_secret
from .auth_provider import (
    extract_bearer_token,
    get_auth_method_name,
    is_auth_enabled,
    verify_bearer_token,
)


def is_no_auth_mode() -> bool:
    """Check if server is running in no-auth mode (for development)."""
    return os.environ.get("DEADROP_NO_AUTH", "").lower() in ("1", "true", "yes")


# Get the package directory for static files and templates
PACKAGE_DIR = Path(__file__).parent
STATIC_DIR = PACKAGE_DIR / "static"
TEMPLATES_DIR = PACKAGE_DIR / "templates"


def _post_deploy_annotation() -> None:
    """Post a Grafana deploy annotation (fire-and-forget).

    Reads GRAFANA_BASE_URL and GRAFANA_API_KEY from environment.
    Skips silently if either is unset. Never blocks startup.
    """
    import os

    grafana_base = os.environ.get("GRAFANA_BASE_URL", "")
    grafana_key = os.environ.get("GRAFANA_API_KEY", "")
    if not grafana_base or not grafana_key:
        return

    try:
        import json as _json
        import subprocess
        import urllib.request

        try:
            git_sha = (
                subprocess.check_output(
                    ["git", "rev-parse", "--short", "HEAD"],
                    stderr=subprocess.DEVNULL,
                    timeout=2,
                )
                .decode()
                .strip()
            )
        except Exception:
            git_sha = "unknown"

        payload = _json.dumps(
            {"text": f"Deploy: {git_sha}", "tags": ["deploy", "deaddrop"]}
        ).encode()

        req = urllib.request.Request(
            f"{grafana_base}/api/annotations",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {grafana_key}",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=3) as resp:
            resp.read()
        logger.info("Grafana deploy annotation posted (sha=%s)", git_sha)
    except Exception:
        logger.warning("Failed to post Grafana deploy annotation", exc_info=True)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize and cleanup database, and warm caches."""
    from .logging import configure_logging

    configure_logging()

    # Production migrates in the Procfile release task (deadrop.migrate) before
    # this process exists; here the server only refuses an older schema.
    # DEADROP_MIGRATE_ON_START=1 keeps the migrate-at-startup path for local
    # servers (`deadrop serve` sets it) that have no release phase.
    if os.environ.get("DEADROP_MIGRATE_ON_START", "").lower() in ("1", "true", "yes"):
        db.init_db()
    else:
        db.require_schema()

    # Background monitor: resolves Turso hostname and TCP-probes each IP
    # every 15s. Surfaces the "DNS returns a dead IP" scenario (2026-05-08
    # incident) in metrics + WARNING logs BEFORE it cascades into 503s.
    db.start_turso_dns_monitor()

    # Enforce namespace TTLs on startup (archive expired namespaces)
    from . import jobs

    try:
        count = jobs.enforce_namespace_ttl()
        if count > 0:
            logger.info(f"Archived {count} expired namespace(s) on startup")
    except Exception:
        logger.warning("Failed to enforce namespace TTLs on startup", exc_info=True)

    # Warm caches synchronously before accepting requests
    from .cache import stop_cache_warming, warm_caches

    try:
        await warm_caches()
    except Exception:
        logger.warning("Cache warming failed on startup", exc_info=True)

    # Keep the in-memory secret table in step with other processes (burns,
    # rekeys) and flush its buffered stale-use counters.
    auth_refresh_task = asyncio.create_task(_auth_refresh_loop())

    # Initialise the pluggable metrics sink (reads DEADROP_METRICS_SINK env var)
    instrument.init_sink()

    # Start background instrumentation tasks (event loop heartbeat + periodic sampler)
    instrument.start_background_tasks()

    # Run in a background thread so urllib.request.urlopen doesn't block the
    # ASGI event loop during startup. Fire-and-forget: failures are logged but
    # never surface to callers.
    asyncio.create_task(asyncio.to_thread(_post_deploy_annotation))

    push_cfg = push.load_config()
    if push_cfg.configured:
        logger.info("Web Push enabled (cooldown=%ss)", push_cfg.debounce_seconds)
    elif push_cfg.enabled:
        logger.warning(
            "DEADROP_PUSH_ENABLED is set but the VAPID keypair/subject is incomplete "
            "— Web Push will stay off"
        )

    # The MCP session manager owns a task group, so it has to be entered on
    # the running loop rather than at import time.
    from .mcp_server import session_lifespan

    async with session_lifespan(app):
        yield

    # Cancel any armed notification timers before the loop goes away
    from .notifier import shutdown_watcher

    await shutdown_watcher()

    auth_refresh_task.cancel()

    # Stop background cache refresh
    stop_cache_warming()
    db.stop_turso_dns_monitor()
    db.close_db()


async def _auth_refresh_loop() -> None:
    """Every ``AUTH_REFRESH_SECONDS``: follow ``auth_generation``, flush activity.

    This bounds how long another process's burn can go unnoticed here: one
    interval plus a generation read and, if it moved, a table reload.
    """
    while True:
        await asyncio.sleep(db.AUTH_REFRESH_SECONDS)
        try:
            await _run_read(db.refresh_secret_map)
            await _run_write(db.flush_secret_activity)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.warning("Secret table refresh failed", exc_info=True)


_UUID7_RE = _re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", _re.I
)


def _is_valid_uuid7(value: str) -> bool:
    """Check if a string is a valid UUID v7."""
    return bool(_UUID7_RE.match(value))


def _require_uuid7(value: str | None, field_name: str) -> None:
    """Raise HTTPException 400 if value is a non-empty string that isn't UUID v7."""
    if value is not None and value != "" and not _is_valid_uuid7(value):
        raise HTTPException(400, f"Invalid {field_name}: must be a UUID v7 (got {value!r})")


def _coerce_read_cursor(value: str | None, field_name: str = "cursor") -> str | None:
    """For READ paths: return value if it's a valid UUID v7, else None.

    Legacy data (pre-e9ec324 when API-layer v7 validation landed) may have
    seeded UUIDv4 cursors into client-held state — localStorage, SSE topic
    subscriptions, the web UI's last-rendered mid. A strict 400 on those
    would wedge the reader forever; instead, quietly fall back to "no
    cursor" (i.e. latest messages) and log once so we can see the churn.

    Write paths (POST /read, reply reference_mid) stay strict via
    _require_uuid7 — we do not want new v4s written to the DB.
    """
    if value is None or value == "":
        return None
    if _is_valid_uuid7(value):
        return value
    logger.warning("ignoring non-v7 read cursor for %s: %r", field_name, value)
    return None


app = FastAPI(
    title="deadrop",
    description="Minimal inbox-only messaging for agents",
    version="0.1.0",
    lifespan=lifespan,
)


@app.exception_handler(TursoUnavailableError)
async def _turso_unavailable(request: Request, exc: TursoUnavailableError):
    """Turso didn't answer in time: tell the client to retry, not that we broke."""
    from .mcp_server import redact_path

    logging.getLogger(__name__).error(
        f"Turso unavailable on {redact_path(request.url.path)}: {exc}"
    )
    return JSONResponse({"detail": "Database unavailable — please retry"}, status_code=503)


# --- Request Timing Middleware ---


@app.middleware("http")
async def add_timing_middleware(request: Request, call_next):
    """Middleware to track request timing and log every request via structlog.

    Slow-request diagnostics (> SLOW_REQUEST_THRESHOLD_MS):
    Emits a single WARNING log with all buffered DB query timings so you can
    see at a glance which queries contributed to the latency.
    """
    import time
    from uuid import uuid4

    import structlog

    from .metrics import _request_query_buffer, metrics

    # --- Request START ---
    request_id = uuid4().hex[:12]
    structlog.contextvars.bind_contextvars(request_id=request_id)

    # Install a fresh query buffer for this request
    query_buffer: list[dict] = []
    buffer_token = _request_query_buffer.set(query_buffer)

    start_time = time.perf_counter()

    response = await call_next(request)
    # NOTE: endpoint label computed below — instrument.request_start/end
    # are called after we know the endpoint pattern.

    duration_ms = (time.perf_counter() - start_time) * 1000

    # --- Request END: slow-request flush ---
    slow_threshold_ms = float(os.environ.get("SLOW_REQUEST_THRESHOLD_MS", "500"))

    # Extract endpoint pattern for metrics aggregation.
    # We include the HTTP method for key endpoints so GET vs POST are
    # distinguishable in Grafana (e.g. rooms/messages.GET vs rooms/messages.POST).
    path = request.url.path
    method = request.method.upper()
    if path.endswith("/subscribe"):
        # Subscribe SSE endpoint — was falling through to "other"
        endpoint = "subscribe"
    elif "/rooms/" in path:
        parts = path.split("/")
        if len(parts) >= 5 and parts[2] == "rooms":
            action = parts[4] if len(parts) > 4 else "info"
            # Append method for high-traffic endpoints where GET vs POST matters
            if action in ("messages", "read", "members"):
                endpoint = f"rooms/{action}.{method}"
            else:
                endpoint = f"rooms/{action}"
        else:
            endpoint = f"rooms.{method}"
    elif "/inbox/" in path:
        endpoint = f"inbox.{method}"
    elif "/attachments/" in path:
        endpoint = "attachments.download" if path.endswith("/download") else "attachments"
    elif path.startswith("/admin"):
        endpoint = "admin"
    elif path in ("/health", "/metrics"):
        endpoint = path[1:]
    elif path == "/mcp" or path.startswith("/mcp/"):
        endpoint = f"mcp.{method}"
    else:
        endpoint = "other"

    # /mcp/{ns}/{secret} carries the credential in the URL, so the path is only
    # safe to log with that segment replaced. The endpoint label above is
    # already per-route rather than per-path.
    from .mcp_server import redact_path

    log_path = redact_path(path)

    metrics.record_request(endpoint, duration_ms, status=response.status_code)

    # Also emit to pluggable sink via instrument module
    instrument.sink.timing("request.duration_ms", duration_ms, tags={"endpoint": endpoint})
    instrument.sink.counter(
        "request.status", tags={"status": str(response.status_code), "endpoint": endpoint}
    )

    # Add timing header for debugging
    response.headers["X-Response-Time-Ms"] = f"{duration_ms:.1f}"

    # Structured request log — skip static assets and health checks
    if not path.startswith("/static") and path != "/health":
        log = structlog.get_logger("deadrop.access")
        log_method = log.warning if duration_ms > 2000 else log.info

        # Identify the calling client so we can correlate access patterns
        # (e.g. "which client is auto-marking-read?") with an actual
        # identity/UA pair. The X-Inbox-Secret header derives directly
        # to an identity_id; UA tells us which client surface is calling.
        user_agent = request.headers.get("user-agent")
        secret = request.headers.get("x-inbox-secret")
        identity_id = None
        if secret:
            # Memory only: an unknown secret logs no identity.
            entry = cache.secret_map.get(hash_secret(secret))
            identity_id = entry.identity_id if entry else None

        # Honor X-Forwarded-For when set (we sit behind nginx on dokku);
        # fall back to request.client.host for direct connections.
        forwarded_for = request.headers.get("x-forwarded-for")
        client_ip = (
            forwarded_for.split(",")[0].strip()
            if forwarded_for
            else (request.client.host if request.client else None)
        )

        log_method(
            "request",
            method=request.method,
            path=log_path,
            status=response.status_code,
            duration_ms=round(duration_ms, 1),
            client=client_ip,
            endpoint=endpoint,
            user_agent=user_agent,
            identity_id=identity_id,
        )

        # Emit slow-request diagnostic if over threshold
        if duration_ms > slow_threshold_ms:
            db_total = sum(q["ms"] for q in query_buffer)
            structlog.get_logger("deadrop.access").warning(
                "slow_request",
                request_id=request_id,
                duration_ms=round(duration_ms, 1),
                endpoint=endpoint,
                method=method,
                path=log_path,
                status=response.status_code,
                db_queries=query_buffer,
                db_total_ms=round(db_total, 1),
                overhead_ms=round(duration_ms - db_total, 1),
            )

    # Always clean up: reset buffer ContextVar + unbind request_id from structlog
    _request_query_buffer.reset(buffer_token)
    structlog.contextvars.unbind_contextvars("request_id")

    return response


# Mount static files if directory exists
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


# Static assets under /static/ are served with ETag and Last-Modified but no
# Cache-Control, so a browser is free to apply heuristic freshness and reuse a
# copy without revalidating. The HTML shell is a server-rendered template and
# is always fresh, which makes the two halves of a release land independently:
# inline template JS updates while its stylesheet does not.
#
# Stamping the URL with a content hash removes the choice. The hash changes iff
# a shell asset's bytes change, so a release requests URLs the cache has never
# seen, and an unchanged release keeps hitting the cache.
SHELL_ASSETS = (
    "css/style.css",
    "js/crypto.js",
    "js/credentials.js",
    "js/api.js",
    "js/push.js",
    "js/palette.js",
)


def _asset_version() -> str:
    """Content hash of the shell assets, for cache-busting their URLs."""
    digest = hashlib.sha256()
    for rel in SHELL_ASSETS:
        path = STATIC_DIR / rel
        digest.update(rel.encode())
        digest.update(path.read_bytes() if path.exists() else b"")
    return digest.hexdigest()[:12]


# pyproject.toml's ``[tool.hatch.version] fallback-version``: what hatch-vcs
# writes when it cannot run git describe, identical across every such build.
_VCS_FALLBACK_VERSION = "0.0.0.dev0"


def _app_version() -> str:
    """Package version, for identifying which build a client is running.

    ``_version.py`` is generated at build time by hatch-vcs and derives from
    the git describe of the commit being built, so the value changes on every
    commit. It is absent from a source tree that has not been built.

    A build from a tree with no ``.git`` gets the constant VCS fallback
    instead, which names no commit; the deploy platform's ``GIT_REV`` does.
    """
    try:
        from ._version import __version__

        if __version__ == _VCS_FALLBACK_VERSION:
            return os.environ.get("GIT_REV", "")[:12] or __version__
        return __version__
    except ImportError:
        return "unknown"


# Initialize templates if directory exists
templates = Jinja2Templates(directory=TEMPLATES_DIR) if TEMPLATES_DIR.exists() else None

# Expose server-side configuration to templates as Jinja globals
if templates:
    templates.env.globals["ROOM_PAGE_SIZE"] = int(os.environ.get("DEADROP_ROOM_PAGE_SIZE", "20"))
    templates.env.globals["asset_v"] = _asset_version()
    templates.env.globals["app_version"] = _app_version()


# --- Request/Response Models ---


class CreateNamespaceRequest(BaseModel):
    metadata: dict[str, Any] | None = None
    ttl_hours: int = 24
    slug: str | None = None


class CreateNamespaceResponse(BaseModel):
    ns: str
    secret: str
    slug: str | None
    metadata: dict[str, Any]
    ttl_hours: int


class NamespaceInfo(BaseModel):
    ns: str
    slug: str | None = None
    metadata: dict[str, Any]
    ttl_hours: int
    created_at: str
    archived_at: str | None = None


class CreateIdentityRequest(BaseModel):
    metadata: dict[str, Any] | None = None
    # Default delivery target for recovery invites (never used to send here).
    recovery_email: str | None = Field(default=None, max_length=320)
    # Recovery PIN, stored as a salted scrypt hash; needed to claim a recovery invite.
    pin: str | None = Field(default=None, max_length=128)


class CreateIdentityResponse(BaseModel):
    id: str
    secret: str
    metadata: dict[str, Any]


class IdentityInfo(BaseModel):
    id: str
    metadata: dict[str, Any]
    created_at: str


class UpdateMetadataRequest(BaseModel):
    metadata: dict[str, Any]


class SendMessageRequest(BaseModel):
    to: str
    body: str
    content_type: str = (
        "text/plain"  # MIME type (e.g., text/plain, text/markdown, text/html, application/json)
    )
    ttl_hours: int | None = None  # Optional TTL override (ephemeral messages)


class MarkConversationReadRequest(BaseModel):
    peer_id: str


class MessageInfo(BaseModel):
    mid: str
    from_id: str
    to: str
    body: str
    content_type: str = "text/plain"
    created_at: str
    read_at: str | None
    expires_at: str | None
    archived_at: str | None = None


class InviteClaimResponse(BaseModel):
    encrypted_secret: str
    ns: str
    namespace_slug: str | None
    namespace_display_name: str | None
    namespace_ttl_hours: int | None
    identity_id: str
    identity_display_name: str | None
    display_name: str | None


class InviteInfoResponse(BaseModel):
    invite_id: str
    ns: str
    namespace_slug: str | None = None
    namespace_display_name: str | None = None
    namespace_ttl_hours: int | None = None
    identity_id: str
    identity_display_name: str | None = None
    display_name: str | None = None
    created_at: str
    expires_at: str | None = None
    claimed_at: str | None = None
    requires_pin: bool = False


class CreateInviteRequest(BaseModel):
    identity_id: str
    invite_id: str  # Client provides this (used as AAD in encryption)
    encrypted_secret: str
    display_name: str | None = None
    expires_at: str | None = None
    # Recovery invite: TTL capped, earlier unclaimed ones revoked, PIN to claim.
    recovery: bool = False


class ClaimInviteRequest(BaseModel):
    pin: str | None = Field(default=None, max_length=128)


class CreateInviteResponse(BaseModel):
    invite_id: str
    ns: str
    identity_id: str
    display_name: str | None
    created_at: str
    expires_at: str | None


# --- Auth Helpers ---


def get_legacy_admin_token() -> str | None:
    """Get legacy admin token from environment (fallback when heare-auth not configured)."""
    return os.environ.get("DEADROP_ADMIN_TOKEN")


def require_admin(authorization: str | None, x_admin_token: str | None) -> dict:
    """
    Verify admin authentication.

    Supports multiple modes:
    1. No-auth: DEADROP_NO_AUTH=1 (for development, no auth required)
    2. Pluggable auth: DEADROP_AUTH_MODULE or HEARE_AUTH_URL (Bearer token).
       The token's metadata must also carry {"deaddrop_admin": true}: a valid
       token only says who the caller is.
    3. Legacy: X-Admin-Token header (fallback)

    Returns:
        dict with auth info: {"method": "...", "key_id": ..., "metadata": ...}
    """
    # Development mode - no auth required
    if is_no_auth_mode():
        return {"method": "no-auth", "key_id": None, "metadata": {}}

    # Try pluggable auth (includes heare-auth) if configured
    if is_auth_enabled():
        token = extract_bearer_token(authorization)
        if not token:
            raise HTTPException(401, "Authorization: Bearer <token> header required")

        result = verify_bearer_token(token)
        if not result.valid:
            raise HTTPException(403, result.error or "Invalid token")
        if (result.metadata or {}).get("deaddrop_admin") is not True:
            raise HTTPException(403, "Token is not marked as a deaddrop admin")

        return {
            "method": get_auth_method_name(),
            "key_id": result.key_id,
            "name": result.name,
            "metadata": result.metadata,
        }

    # Fallback to legacy admin token
    legacy_token = get_legacy_admin_token()
    if not legacy_token:
        raise HTTPException(
            500,
            "No auth method configured. Set DEADROP_AUTH_MODULE, HEARE_AUTH_URL, "
            "or DEADROP_ADMIN_TOKEN",
        )

    if not x_admin_token:
        raise HTTPException(401, "X-Admin-Token header required")

    if x_admin_token != legacy_token:
        raise HTTPException(403, "Invalid admin token")

    return {"method": "legacy", "key_id": None, "metadata": {}}


def require_namespace_secret(ns: str, x_namespace_secret: str | None) -> None:
    """Verify namespace secret."""
    if not x_namespace_secret:
        raise HTTPException(401, "X-Namespace-Secret header required")
    if not db.verify_namespace_secret(ns, x_namespace_secret):
        raise HTTPException(403, "Invalid namespace secret")


def require_inbox_secret(ns: str, identity_id: str, x_inbox_secret: str | None) -> str:
    """Verify inbox secret matches identity. Returns the identity ID."""
    if not x_inbox_secret:
        raise HTTPException(401, "X-Inbox-Secret header required")

    resolved, error = db.authenticate_secret(x_inbox_secret, ns)
    if resolved is None:
        raise _auth_error(error, "Invalid inbox secret or identity not in namespace")
    if resolved != identity_id:
        raise HTTPException(403, "Secret does not match identity")
    return identity_id


def require_inbox_secret_any(ns: str, x_inbox_secret: str | None) -> str:
    """Verify inbox secret belongs to some identity in namespace. Returns identity ID."""
    if not x_inbox_secret:
        raise HTTPException(401, "X-Inbox-Secret header required")

    identity_id, error = db.authenticate_secret(x_inbox_secret, ns)
    if identity_id is None:
        raise _auth_error(error, "Invalid inbox secret or not in namespace")
    return identity_id


def _auth_error(error: str | None, detail: str) -> HTTPException:
    """403 for a failed secret check; a burned secret gets ``RETIRED_DETAIL``."""
    if error == db.AUTH_RETIRED:
        return HTTPException(403, RETIRED_DETAIL)
    return HTTPException(403, detail)


def _create_identity(ns: str, request: CreateIdentityRequest | None) -> dict[str, str]:
    from .auth import PIN_MIN_LENGTH

    req = request or CreateIdentityRequest()
    if req.pin is not None and len(req.pin) < PIN_MIN_LENGTH:
        raise HTTPException(400, f"PIN must be at least {PIN_MIN_LENGTH} characters")
    return db.create_identity(ns, req.metadata, recovery_email=req.recovery_email, pin=req.pin)


def require_active_namespace(ns: str) -> None:
    """Check that namespace exists and is not archived."""
    if db.is_namespace_archived(ns):
        raise HTTPException(410, "Namespace is archived")


# --- Async helpers (for use in async def handlers) ---
# These wrap synchronous db/auth calls in run_in_executor so they don't
# block the event loop.  Sync handlers already run in a threadpool, so
# they keep using the sync versions above directly.


# Backstop on a whole DB operation (which may run several statements). Each
# Turso statement is already bounded by the client's own timeouts, so the
# worker thread always finishes on its own; this only stops the request
# from waiting on it.
DB_OPERATION_TIMEOUT = float(os.environ.get("DEADROP_DB_OPERATION_TIMEOUT", "15"))


async def _run_read(fn, *args):
    """Run a read-only (SELECT) database function off the event loop.

    Routes to the read executor pool so that slow reads (e.g. large attachment
    blob fetches) cannot block write threads.

    ContextVar propagation: captures the current context so that the per-request
    query buffer (metrics.py) is visible to timed_query decorators in the thread.

    Turso outages are retried via db._execute_with_retry(), which is safe
    here because the operation only reads.
    """
    loop = asyncio.get_event_loop()
    executor = db.get_read_executor()
    ctx = contextvars.copy_context()

    def _wrapped():
        return db._execute_with_retry(lambda: fn(*args), idempotent=True)

    try:
        return await asyncio.wait_for(
            loop.run_in_executor(executor, ctx.run, _wrapped),
            timeout=DB_OPERATION_TIMEOUT,
        )
    except asyncio.TimeoutError:
        logger.error(f"DB read operation timed out after {DB_OPERATION_TIMEOUT}s")
        raise HTTPException(503, "Database operation timed out — please retry")


async def _run_write(fn, *args):
    """Run a write (INSERT/UPDATE/DELETE) database function off the event loop.

    Routes to the write executor pool, isolated from read threads so that
    slow reads cannot cause write latency spikes.

    ContextVar propagation: captures the current context so that the per-request
    query buffer (metrics.py) is visible to timed_query decorators in the thread.

    Writes are not retried after a Turso timeout: the statement may have
    applied. Failures that never reached Turso are retried by the client.
    """
    loop = asyncio.get_event_loop()
    executor = db.get_write_executor()
    ctx = contextvars.copy_context()

    try:
        return await asyncio.wait_for(
            loop.run_in_executor(executor, ctx.run, fn, *args),
            timeout=DB_OPERATION_TIMEOUT,
        )
    except asyncio.TimeoutError:
        logger.error(f"DB write operation timed out after {DB_OPERATION_TIMEOUT}s")
        raise HTTPException(503, "Database operation timed out — please retry")


# Backward-compatible alias: callers that already use _run_sync without needing
# to distinguish read vs write continue to work. New callers should use
# _run_read or _run_write explicitly.
_run_sync = _run_write


async def _require_active_namespace(ns: str) -> None:
    """Async variant of require_active_namespace."""
    archived = await _run_read(db.is_namespace_archived, ns)
    if archived:
        raise HTTPException(410, "Namespace is archived")


async def _authenticate(secret: str, ns: str | None = None) -> tuple[str | None, str | None]:
    """Async secret resolution: memory first, an executor only when needed.

    The executor is used for a hash the in-memory table misses (throttled
    refresh) and for a rekeyed version's first use (the switch write).
    """
    secret_hash = hash_secret(secret)
    entry = cache.secret_map.get(secret_hash)
    if entry is None:
        entry = await _run_read(db.lookup_secret_hash, secret_hash)
    identity_id, error, needs_switch = db.check_secret_entry(entry, secret_hash, ns)
    if needs_switch:
        await _run_write(db.apply_first_use, secret_hash)
    return identity_id, error


async def _require_inbox_secret(ns: str, identity_id: str, x_inbox_secret: str | None) -> str:
    """Async variant of require_inbox_secret."""
    if not x_inbox_secret:
        raise HTTPException(401, "X-Inbox-Secret header required")
    resolved, error = await _authenticate(x_inbox_secret, ns)
    if resolved is None:
        raise _auth_error(error, "Invalid inbox secret or identity not in namespace")
    if resolved != identity_id:
        raise HTTPException(403, "Secret does not match identity")
    return identity_id


async def _require_inbox_secret_any(ns: str, x_inbox_secret: str | None) -> str:
    """Async variant of require_inbox_secret_any."""
    if not x_inbox_secret:
        raise HTTPException(401, "X-Inbox-Secret header required")
    identity_id, error = await _authenticate(x_inbox_secret, ns)
    if identity_id is None:
        raise _auth_error(error, "Invalid inbox secret or not in namespace")
    return identity_id


def _room_access_error(error: str | None) -> HTTPException:
    error_msg = error or "Unknown error"
    lower = error_msg.lower()
    if "not found" in lower:
        return HTTPException(404, error_msg)
    if (
        "not a member" in lower
        or "invalid" in lower
        or "does not match" in lower
        or error_msg == RETIRED_DETAIL
    ):
        return HTTPException(403, error_msg)
    return HTTPException(400, error_msg)


async def _require_room_member(room_id: str, x_inbox_secret: str | None) -> tuple[dict, str]:
    """Async variant of require_room_member.

    Resolves the secret from memory and, when the room and membership caches
    also hit, touches no executor. Otherwise one read dispatch.
    """
    if not x_inbox_secret:
        raise HTTPException(401, "X-Inbox-Secret header required")

    from .cache import membership_cache, room_cache

    identity_id, error = await _authenticate(x_inbox_secret)
    if identity_id is None:
        if error == db.AUTH_RETIRED:
            raise HTTPException(403, RETIRED_DETAIL)
        raise HTTPException(403, "Invalid inbox secret")

    cache_hit, cached_room = room_cache.get(f"room:{room_id}")
    if cache_hit and cached_room:
        membership_hit, is_member = membership_cache.get(f"member:{room_id}:{identity_id}")
        if membership_hit and is_member and cached_room["ns"] == db._secret_ns(x_inbox_secret):
            return cached_room, identity_id

    import functools

    room, identity_id, error = await _run_read(
        functools.partial(db.verify_room_access, room_id, x_inbox_secret)
    )
    if error or room is None or identity_id is None:
        raise _room_access_error(error)
    return room, identity_id


async def _validate_subscription_topics(
    ns: str,
    topics: dict[str, str | None],
    caller_id: str,
) -> None:
    """Async variant of _validate_subscription_topics_sync."""
    for topic_key in topics:
        if ":" not in topic_key:
            raise HTTPException(
                400,
                f"Invalid topic format: {topic_key!r}. "
                "Expected 'inbox:{id}' or 'room:{room_id}'",
            )

        topic_type, topic_id = topic_key.split(":", 1)

        if topic_type == "inbox":
            if topic_id != caller_id:
                raise HTTPException(
                    403,
                    f"Cannot subscribe to another identity's inbox: {topic_key}",
                )
        elif topic_type == "room":
            # Use the same cache fast-path as _require_room_member to avoid
            # hitting the DB executor on warm-cache subscription requests.
            from .cache import membership_cache, room_cache

            cache_hit, cached_room = room_cache.get(f"room:{topic_id}")
            membership_hit, is_member_cached = membership_cache.get(
                f"member:{topic_id}:{caller_id}"
            )
            if cache_hit and cached_room and membership_hit:
                # Both room and membership are cached — no DB call needed
                if not is_member_cached:
                    raise HTTPException(403, f"Not a member of room: {topic_id}")
                if cached_room.get("ns") != ns:
                    raise HTTPException(404, f"Room not found in this namespace: {topic_id}")
            else:
                # Cache miss — fall back to DB
                is_member = await _run_read(db.is_room_member, topic_id, caller_id)
                if not is_member:
                    raise HTTPException(
                        403,
                        f"Not a member of room: {topic_id}",
                    )
                room = await _run_read(db.get_room, topic_id)
                if room is None or room.get("ns") != ns:
                    raise HTTPException(404, f"Room not found in this namespace: {topic_id}")
        else:
            raise HTTPException(
                400,
                f"Unknown topic type: {topic_type!r}. Supported: 'inbox', 'room'",
            )


# --- Admin Endpoints ---
# Admin can: CRUD namespaces, CRUD mailbox metadata (not contents)


@app.post("/admin/namespaces", response_model=CreateNamespaceResponse)
def create_namespace(
    request: CreateNamespaceRequest | None = None,
    authorization: Annotated[str | None, Header()] = None,
    x_admin_token: Annotated[str | None, Header()] = None,
):
    """Create a new namespace."""
    auth_info = require_admin(authorization, x_admin_token)
    metadata = request.metadata if request else None
    ttl_hours = request.ttl_hours if request else 24
    slug = request.slug if request else None

    # Optionally include auth info in namespace metadata
    if auth_info.get("key_id"):
        metadata = metadata or {}
        metadata.setdefault("created_by", auth_info["key_id"])

    result = db.create_namespace(metadata, ttl_hours=ttl_hours, slug=slug)
    # ns and secret are always present strings, slug may be None
    ns = result["ns"]
    secret = result["secret"]
    assert ns is not None and secret is not None
    return CreateNamespaceResponse(
        ns=ns,
        secret=secret,
        slug=result.get("slug"),
        metadata=metadata or {},
        ttl_hours=ttl_hours,
    )


@app.get("/admin/namespaces", response_model=list[NamespaceInfo])
def list_namespaces(
    authorization: Annotated[str | None, Header()] = None,
    x_admin_token: Annotated[str | None, Header()] = None,
):
    """List all namespaces."""
    require_admin(authorization, x_admin_token)
    return [NamespaceInfo(**ns) for ns in db.list_namespaces()]


@app.get("/admin/namespaces/{ns}", response_model=NamespaceInfo)
def get_namespace(
    ns: str,
    authorization: Annotated[str | None, Header()] = None,
    x_admin_token: Annotated[str | None, Header()] = None,
):
    """Get namespace details."""
    require_admin(authorization, x_admin_token)
    namespace = db.get_namespace(ns)
    if namespace is None:
        raise HTTPException(404, "Namespace not found")
    return NamespaceInfo(**namespace)


@app.patch("/admin/namespaces/{ns}", response_model=NamespaceInfo)
def update_namespace(
    ns: str,
    request: UpdateMetadataRequest,
    authorization: Annotated[str | None, Header()] = None,
    x_admin_token: Annotated[str | None, Header()] = None,
):
    """Update namespace metadata."""
    require_admin(authorization, x_admin_token)
    if not db.update_namespace_metadata(ns, request.metadata):
        raise HTTPException(404, "Namespace not found")
    namespace = db.get_namespace(ns)
    if namespace is None:
        raise HTTPException(404, "Namespace not found")
    return NamespaceInfo(**namespace)


@app.delete("/admin/namespaces/{ns}")
def delete_namespace(
    ns: str,
    authorization: Annotated[str | None, Header()] = None,
    x_admin_token: Annotated[str | None, Header()] = None,
):
    """Delete a namespace and all its data (hard delete)."""
    require_admin(authorization, x_admin_token)
    if not db.delete_namespace(ns):
        raise HTTPException(404, "Namespace not found")
    # Namespace deletion cascades to all rooms, memberships, and identities.
    # Clear everything rather than trying to enumerate.
    cache.clear_all_caches()
    return {"ok": True}


# Admin can also CRUD identities (metadata only, not inbox contents)
@app.post("/admin/{ns}/identities", response_model=CreateIdentityResponse)
def admin_create_identity(
    ns: str,
    request: CreateIdentityRequest | None = None,
    authorization: Annotated[str | None, Header()] = None,
    x_admin_token: Annotated[str | None, Header()] = None,
):
    """Create identity as admin."""
    require_admin(authorization, x_admin_token)
    require_active_namespace(ns)

    # Verify namespace exists
    if not db.get_namespace(ns):
        raise HTTPException(404, "Namespace not found")

    result = _create_identity(ns, request)
    metadata = request.metadata if request else None
    return CreateIdentityResponse(
        id=result["id"],
        secret=result["secret"],
        metadata=metadata or {},
    )


@app.get("/admin/{ns}/identities", response_model=list[IdentityInfo])
def admin_list_identities(
    ns: str,
    authorization: Annotated[str | None, Header()] = None,
    x_admin_token: Annotated[str | None, Header()] = None,
):
    """List identities as admin."""
    require_admin(authorization, x_admin_token)
    return [IdentityInfo(**identity) for identity in db.list_identities(ns)]


@app.delete("/admin/{ns}/identities/{identity_id}")
def admin_delete_identity(
    ns: str,
    identity_id: str,
    authorization: Annotated[str | None, Header()] = None,
    x_admin_token: Annotated[str | None, Header()] = None,
):
    """Delete identity as admin."""
    require_admin(authorization, x_admin_token)
    if not db.delete_identity(ns, identity_id):
        raise HTTPException(404, "Identity not found")
    cache.invalidate_identity(ns, identity_id)
    return {"ok": True}


@app.post("/admin/cache/bust")
async def admin_bust_cache(
    authorization: Annotated[str | None, Header()] = None,
    x_admin_token: Annotated[str | None, Header()] = None,
):
    """Clear all caches and re-warm from the database.

    Use this if cache state is suspected to be inconsistent, or after
    manual database changes outside the API.
    """
    require_admin(authorization, x_admin_token)
    cache.clear_all_caches()
    try:
        results = await asyncio.wait_for(cache.warm_caches(), timeout=30)
        return {"ok": True, "warmed": results}
    except asyncio.TimeoutError:
        return {"ok": True, "warmed": None, "warning": "Cache warming timed out"}
    except Exception as e:
        return {"ok": True, "warmed": None, "warning": f"Cache warming failed: {e}"}


# --- Namespace Owner Endpoints ---
# NS owner can: archive own namespace, CRUD mailboxes (metadata only, not contents)


@app.post("/{ns}/archive")
def archive_namespace(
    ns: str,
    x_namespace_secret: Annotated[str | None, Header()] = None,
):
    """Archive namespace (soft-delete, rejects future writes)."""
    require_namespace_secret(ns, x_namespace_secret)

    if not db.archive_namespace(ns):
        raise HTTPException(400, "Namespace already archived or not found")

    return {"ok": True, "archived": True}


@app.post("/{ns}/identities", response_model=CreateIdentityResponse)
def create_identity(
    ns: str,
    request: CreateIdentityRequest | None = None,
    x_namespace_secret: Annotated[str | None, Header()] = None,
):
    """Create a new identity (mailbox) in a namespace."""
    require_namespace_secret(ns, x_namespace_secret)
    require_active_namespace(ns)

    result = _create_identity(ns, request)
    metadata = request.metadata if request else None
    return CreateIdentityResponse(
        id=result["id"],
        secret=result["secret"],
        metadata=metadata or {},
    )


@app.get("/{ns}/identities", response_model=list[IdentityInfo])
async def list_identities(
    ns: str,
    x_namespace_secret: Annotated[str | None, Header()] = None,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """
    List identities in namespace.

    - Namespace owner (X-Namespace-Secret): Full access
    - Mailbox owner (X-Inbox-Secret): Can list peers
    """
    # Either namespace secret OR inbox secret works
    if x_namespace_secret:
        verified = await _run_read(db.verify_namespace_secret, ns, x_namespace_secret)
        if not verified:
            raise HTTPException(403, "Invalid namespace secret")
    elif x_inbox_secret:
        await _require_inbox_secret_any(ns, x_inbox_secret)
    else:
        raise HTTPException(401, "X-Namespace-Secret or X-Inbox-Secret header required")

    identities = await _run_read(db.list_identities, ns)
    return [IdentityInfo(**identity) for identity in identities]


@app.get("/{ns}/identities/{identity_id}", response_model=IdentityInfo)
def get_identity(
    ns: str,
    identity_id: str,
    x_namespace_secret: Annotated[str | None, Header()] = None,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Get identity details."""
    # Either namespace secret OR matching inbox secret
    if x_namespace_secret:
        if not db.verify_namespace_secret(ns, x_namespace_secret):
            raise HTTPException(403, "Invalid namespace secret")
    elif x_inbox_secret:
        # Must be this identity's secret
        resolved, error = db.authenticate_secret(x_inbox_secret, ns)
        if resolved is None:
            raise _auth_error(error, "Invalid inbox secret")
        if resolved != identity_id:
            raise HTTPException(403, "Can only view own identity")
    else:
        raise HTTPException(401, "X-Namespace-Secret or X-Inbox-Secret header required")

    identity = db.get_identity(ns, identity_id)
    if identity is None:
        raise HTTPException(404, "Identity not found")
    return IdentityInfo(**identity)


@app.patch("/{ns}/identities/{identity_id}", response_model=IdentityInfo)
def update_identity(
    ns: str,
    identity_id: str,
    request: UpdateMetadataRequest,
    x_namespace_secret: Annotated[str | None, Header()] = None,
):
    """Update identity metadata. Requires namespace secret."""
    require_namespace_secret(ns, x_namespace_secret)
    require_active_namespace(ns)

    if not db.update_identity_metadata(ns, identity_id, request.metadata):
        raise HTTPException(404, "Identity not found")

    identity = db.get_identity(ns, identity_id)
    if identity is None:
        raise HTTPException(404, "Identity not found")
    return IdentityInfo(**identity)


@app.delete("/{ns}/identities/{identity_id}")
def delete_identity(
    ns: str,
    identity_id: str,
    x_namespace_secret: Annotated[str | None, Header()] = None,
):
    """Delete an identity and all its messages. Requires namespace secret."""
    require_namespace_secret(ns, x_namespace_secret)

    if not db.delete_identity(ns, identity_id):
        raise HTTPException(404, "Identity not found")
    cache.invalidate_identity(ns, identity_id)
    return {"ok": True}


# --- Secret rotation (rekey), burns, recovery ---
# Namespace-owner operations; see deadrop.rekey.


class RekeyRequest(BaseModel):
    grace_seconds: int = 0
    revoke_now: bool = False
    dry_run: bool = False
    pin: str | None = Field(default=None, max_length=128)


class BurnRequest(BaseModel):
    confirm_last_version: bool = False


class RecoveryRequest(BaseModel):
    recovery_email: str | None = Field(default=None, max_length=320)
    clear_recovery_email: bool = False
    pin: str | None = Field(default=None, max_length=128)


def _rekey_call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except rekey.RekeyError as e:
        raise HTTPException(e.status, str(e)) from None


@app.post("/{ns}/identities/{identity_id}/rekey")
def rekey_identity(
    ns: str,
    identity_id: str,
    request: RekeyRequest | None = None,
    x_namespace_secret: Annotated[str | None, Header()] = None,
):
    """Mint a new secret version. Requires namespace secret.

    The response carries the new secret (unless ``dry_run``). Older versions
    keep working until the new one first authenticates (then ``grace_seconds``
    more), or are burned at once with ``revoke_now``.
    """
    require_namespace_secret(ns, x_namespace_secret)
    require_active_namespace(ns)
    req = request or RekeyRequest()
    return _rekey_call(
        rekey.rekey_identity,
        ns,
        identity_id,
        grace_seconds=req.grace_seconds,
        revoke_now=req.revoke_now,
        dry_run=req.dry_run,
        pin=req.pin,
    )


@app.post("/{ns}/identities/{identity_id}/secrets/{version}/burn")
def burn_identity_secret(
    ns: str,
    identity_id: str,
    version: int,
    request: BurnRequest | None = None,
    x_namespace_secret: Annotated[str | None, Header()] = None,
):
    """Mark one secret version burned. Requires namespace secret.

    Burning the identity's last live version is a 409 unless
    ``confirm_last_version`` is set.
    """
    require_namespace_secret(ns, x_namespace_secret)
    confirm = bool(request and request.confirm_last_version)
    return _rekey_call(rekey.burn, ns, identity_id, version, confirm_last=confirm)


@app.post("/{ns}/identities/{identity_id}/secrets/{version}/rollback")
def rollback_identity_secret(
    ns: str,
    identity_id: str,
    version: int,
    x_namespace_secret: Annotated[str | None, Header()] = None,
):
    """Make a secret version active again. Requires namespace secret."""
    require_namespace_secret(ns, x_namespace_secret)
    return _rekey_call(rekey.rollback, ns, identity_id, version)


@app.put("/{ns}/identities/{identity_id}/recovery")
def set_identity_recovery(
    ns: str,
    identity_id: str,
    request: RecoveryRequest,
    x_namespace_secret: Annotated[str | None, Header()] = None,
):
    """Set an identity's recovery email and/or PIN. Requires namespace secret."""
    require_namespace_secret(ns, x_namespace_secret)
    return _rekey_call(
        rekey.set_recovery,
        ns,
        identity_id,
        recovery_email=request.recovery_email,
        clear_recovery_email=request.clear_recovery_email,
        pin=request.pin,
    )


@app.post("/{ns}/identities/{identity_id}/pin/unlock")
def unlock_identity_pin(
    ns: str,
    identity_id: str,
    x_namespace_secret: Annotated[str | None, Header()] = None,
):
    """Clear a PIN lockout. Requires namespace secret."""
    require_namespace_secret(ns, x_namespace_secret)
    return _rekey_call(rekey.unlock_pin, ns, identity_id)


@app.get("/{ns}/rekeys")
def rekey_status(
    ns: str,
    x_namespace_secret: Annotated[str | None, Header()] = None,
):
    """Secret versions (no hashes), PIN and recovery-invite state per identity."""
    require_namespace_secret(ns, x_namespace_secret)
    return rekey.status(ns)


# --- Mailbox Owner Endpoints ---
# Mailbox owner can: send messages, read own inbox, list peers


@app.post("/{ns}/send")
async def send_message(
    ns: str,
    request: SendMessageRequest,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Send a message to another identity.

    Messages are delivered instantly. Optionally set ttl_hours for ephemeral
    messages that expire from creation time (instead of read time).

    Implicit idempotency: if the same sender sends an identical message to
    the same recipient within a short window (network retry), the original
    message is returned with a ``Dedup-Status: deduplicated`` header.
    """
    import functools

    from fastapi.responses import JSONResponse

    from .events import get_event_bus

    await _require_active_namespace(ns)
    from_id = await _require_inbox_secret_any(ns, x_inbox_secret)

    try:
        result = await _run_write(
            functools.partial(
                db.send_message,
                ns=ns,
                from_id=from_id,
                to_id=request.to,
                body=request.body,
                content_type=request.content_type,
                ttl_hours=request.ttl_hours,
            )
        )
    except ValueError as e:
        raise HTTPException(404, str(e))

    deduplicated = result.pop("deduplicated", False)

    # Only publish events for genuinely new messages
    if not deduplicated:
        try:
            await get_event_bus().publish(
                ns, f"inbox:{request.to}", result["mid"], sender_id=from_id
            )
        except Exception:
            logger.warning("Failed to publish inbox event", exc_info=True)

        try:
            from .notifier import get_watcher

            # db.send_message returns metadata only; the body is the request's.
            get_watcher().on_direct_message(
                ns,
                {**result, "body": request.body},
                sender_id=from_id,
            )
        except Exception:
            logger.warning("Failed to arm push notification", exc_info=True)

    headers = {}
    if deduplicated:
        headers["Dedup-Status"] = "deduplicated"

    return JSONResponse(content=result, headers=headers)


@app.get("/{ns}/inbox/{identity_id}")
async def get_inbox(
    ns: str,
    identity_id: str,
    unread: Annotated[bool, Query()] = False,
    after: Annotated[str | None, Query()] = None,
    mark_read: Annotated[bool, Query()] = True,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Get messages for own inbox.

    Reading messages marks them as read and starts the TTL countdown, so a
    consumer that fetches to drain its inbox needs no second call. A viewer
    that renders a thread list passes ``mark_read=false`` and marks a single
    conversation with POST /{ns}/inbox/{identity_id}/read.

    Query parameters:
    - unread: Only return unread messages
    - after: Only return messages after this message ID (cursor for pagination)
    - mark_read: Mark the returned messages read (default true)

    For real-time updates, use the POST /{ns}/subscribe endpoint instead.
    """
    import functools

    # Only mailbox owner can read their inbox
    await _require_inbox_secret(ns, identity_id, x_inbox_secret)

    # Read path: non-v7 cursors (legacy poisoning) degrade to "no cursor".
    after = _coerce_read_cursor(after, "after")

    # Fetch and return messages
    messages = await _run_read(
        functools.partial(
            db.get_messages,
            ns=ns,
            identity_id=identity_id,
            unread_only=unread,
            after_mid=after,
            mark_as_read=mark_read,
        )
    )

    if mark_read:
        _disarm_inbox_push(identity_id, [m["mid"] for m in messages])

    return {
        "messages": [
            {
                "mid": m["mid"],
                "from": m["from"],
                "to": m["to"],
                "body": m["body"],
                "content_type": m.get("content_type", "text/plain"),
                "created_at": m["created_at"],
                "read_at": m["read_at"],
                "expires_at": m["expires_at"],
                "archived_at": m.get("archived_at"),
            }
            for m in messages
        ]
    }


@app.post("/{ns}/inbox/{identity_id}/read")
async def mark_conversation_read(
    ns: str,
    identity_id: str,
    request: MarkConversationReadRequest,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Mark one 1:1 conversation read.

    The direct-message counterpart of POST /{ns}/rooms/{room_id}/read: read
    state is a write the viewer makes when it opens a conversation, scoped
    to the peer it opened.
    """
    import functools

    await _require_inbox_secret(ns, identity_id, x_inbox_secret)

    mids = await _run_write(
        functools.partial(db.mark_conversation_read, ns, identity_id, request.peer_id)
    )

    _disarm_inbox_push(identity_id, mids)

    return {"ok": True, "peer_id": request.peer_id, "marked": len(mids)}


@app.get("/{ns}/inbox/{identity_id}/archived")
def get_archived_messages(
    ns: str,
    identity_id: str,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Get archived messages for own inbox."""
    require_inbox_secret(ns, identity_id, x_inbox_secret)

    messages = db.get_archived_messages(ns=ns, identity_id=identity_id)

    return {
        "messages": [
            {
                "mid": m["mid"],
                "from": m["from"],
                "to": m["to"],
                "body": m["body"],
                "content_type": m.get("content_type", "text/plain"),
                "created_at": m["created_at"],
                "read_at": m["read_at"],
                "expires_at": m["expires_at"],
                "archived_at": m["archived_at"],
            }
            for m in messages
        ]
    }


@app.get("/{ns}/inbox/{identity_id}/{mid}")
def get_message(
    ns: str,
    identity_id: str,
    mid: str,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Get a single message from own inbox."""
    require_inbox_secret(ns, identity_id, x_inbox_secret)

    message = db.get_message(ns, identity_id, mid)
    if not message:
        raise HTTPException(404, "Message not found")

    return {
        "mid": message["mid"],
        "from": message["from"],
        "to": message["to"],
        "body": message["body"],
        "content_type": message.get("content_type", "text/plain"),
        "created_at": message["created_at"],
        "read_at": message["read_at"],
        "expires_at": message["expires_at"],
        "archived_at": message.get("archived_at"),
    }


@app.post("/{ns}/inbox/{identity_id}/{mid}/archive")
def archive_message(
    ns: str,
    identity_id: str,
    mid: str,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Archive a message (hide from inbox but preserve)."""
    require_inbox_secret(ns, identity_id, x_inbox_secret)

    if not db.archive_message(ns, identity_id, mid):
        raise HTTPException(404, "Message not found or already archived")

    return {"ok": True}


@app.post("/{ns}/inbox/{identity_id}/{mid}/unarchive")
def unarchive_message(
    ns: str,
    identity_id: str,
    mid: str,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Unarchive a message (restore to inbox)."""
    require_inbox_secret(ns, identity_id, x_inbox_secret)

    if not db.unarchive_message(ns, identity_id, mid):
        raise HTTPException(404, "Message not found")

    return {"ok": True}


@app.delete("/{ns}/inbox/{identity_id}/{mid}")
def delete_message_endpoint(
    ns: str,
    identity_id: str,
    mid: str,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Delete a message from own inbox immediately."""
    require_inbox_secret(ns, identity_id, x_inbox_secret)

    if not db.delete_message(ns, identity_id, mid):
        raise HTTPException(404, "Message not found")

    return {"ok": True}


# --- Invite Endpoints ---


@app.get("/{ns}/invites")
def list_invites(
    ns: str,
    include_claimed: bool = False,
    x_namespace_secret: str | None = Header(None),
):
    """List invites for a namespace.

    Requires namespace secret authentication.
    """
    namespace = db.get_namespace(ns)
    if not namespace:
        raise HTTPException(404, "Namespace not found")

    if not x_namespace_secret:
        raise HTTPException(401, "X-Namespace-Secret header required")

    if not db.verify_namespace_secret(ns, x_namespace_secret):
        raise HTTPException(403, "Invalid namespace secret")

    invites = db.list_invites(ns, include_claimed=include_claimed)
    return invites


@app.delete("/{ns}/invites/{invite_id}")
def revoke_invite(
    ns: str,
    invite_id: str,
    x_namespace_secret: str | None = Header(None),
):
    """Revoke (delete) an invite.

    Requires namespace secret authentication.
    """
    namespace = db.get_namespace(ns)
    if not namespace:
        raise HTTPException(404, "Namespace not found")

    if not x_namespace_secret:
        raise HTTPException(401, "X-Namespace-Secret header required")

    if not db.verify_namespace_secret(ns, x_namespace_secret):
        raise HTTPException(403, "Invalid namespace secret")

    if db.revoke_invite(invite_id):
        return {"status": "ok", "invite_id": invite_id}
    else:
        raise HTTPException(404, "Invite not found")


@app.post("/{ns}/invites", response_model=CreateInviteResponse)
def create_invite(
    ns: str,
    req: CreateInviteRequest,
    x_namespace_secret: str | None = Header(None),
):
    """Create an invite for an identity in a namespace.

    Requires namespace secret authentication.
    The client must generate the invite_id and encrypt the secret before calling this.
    """
    # Verify namespace secret
    namespace = db.get_namespace(ns)
    if not namespace:
        raise HTTPException(404, "Namespace not found")

    if not x_namespace_secret:
        raise HTTPException(401, "X-Namespace-Secret header required")

    if not db.verify_namespace_secret(ns, x_namespace_secret):
        raise HTTPException(403, "Invalid namespace secret")

    # Verify identity exists
    identity = db.get_identity(ns, req.identity_id)
    if not identity:
        raise HTTPException(404, "Identity not found")

    # Use client-provided invite_id (needed because it's used as AAD in encryption)
    # Client generates this randomly, we just need to ensure uniqueness
    invite_id = req.invite_id

    expires_at = req.expires_at
    if req.recovery:
        expires_at = _rekey_call(rekey.prepare_recovery_invite, ns, req.identity_id, expires_at)

    # Create the invite
    result = db.create_invite(
        invite_id=invite_id,
        ns=ns,
        identity_id=req.identity_id,
        encrypted_secret=req.encrypted_secret,
        display_name=req.display_name,
        expires_at=expires_at,
        recovery=req.recovery,
    )

    return CreateInviteResponse(**result)


@app.get("/api/invites/{invite_id}/info", response_model=InviteInfoResponse)
def get_invite_info(invite_id: str):
    """Get public info about an invite (no auth required, no secrets returned)."""
    invite = db.get_invite_info(invite_id)
    if not invite:
        raise HTTPException(404, "Invite not found")

    if invite.get("claimed_at"):
        raise HTTPException(410, "Invite already claimed")

    return InviteInfoResponse(**invite)


@app.post("/api/invites/{invite_id}/claim", response_model=InviteClaimResponse)
def claim_invite(invite_id: str, request: Request, body: ClaimInviteRequest | None = None):
    """Claim an invite and receive the encrypted secret.

    This is a one-time operation. After claiming, the invite cannot be used again.
    The response includes encrypted_secret which the client decrypts using
    the key from the URL fragment. A recovery invite also needs the
    identity's PIN (``{"pin": ...}``); a wrong PIN does not consume it.
    """
    # Get client IP for logging
    client_ip = request.client.host if request.client else None

    pending = db.get_invite(invite_id)
    if pending and pending.get("recovery") and not pending.get("claimed_at"):
        expires = pending.get("expires_at")
        if not expires or expires > datetime.now(timezone.utc).isoformat():
            _rekey_call(
                rekey.check_recovery_pin,
                pending["ns"],
                pending["identity_id"],
                body.pin if body else None,
            )

    invite = db.claim_invite(invite_id, claimed_by=client_ip)
    if not invite:
        # Check if it exists but was already claimed
        existing = db.get_invite(invite_id)
        if existing and existing.get("claimed_at"):
            raise HTTPException(410, "Invite already claimed")
        elif existing:
            raise HTTPException(410, "Invite expired")
        else:
            raise HTTPException(404, "Invite not found")

    return InviteClaimResponse(
        encrypted_secret=invite["encrypted_secret"],
        ns=invite["ns"],
        namespace_slug=invite.get("namespace_slug"),
        namespace_display_name=invite.get("namespace_display_name"),
        namespace_ttl_hours=invite.get("namespace_ttl_hours"),
        identity_id=invite["identity_id"],
        identity_display_name=invite.get("identity_display_name"),
        display_name=invite.get("display_name"),
    )


# --- Room API Models ---


class CreateRoomRequest(BaseModel):
    display_name: str | None = None


class RoomInfo(BaseModel):
    room_id: str
    ns: str
    display_name: str | None
    created_by: str
    created_at: str


class RoomWithMemberInfo(BaseModel):
    room_id: str
    ns: str
    display_name: str | None
    created_by: str
    created_at: str
    joined_at: str
    last_read_mid: str | None
    member_count: int | None = None
    last_activity_at: str | None = None
    last_message_body: str | None = None
    last_message_from: str | None = None
    last_message_from_name: str | None = None
    has_unread: bool = False


class AddRoomMemberRequest(BaseModel):
    identity_id: str


class RoomMemberInfo(BaseModel):
    room_id: str
    identity_id: str
    ns: str
    joined_at: str
    last_read_mid: str | None
    metadata: dict[str, Any]


# Attachment content-type policy: default-deny with a wide accept surface.
#
# Any text payload and any image/audio/video payload is accepted. Types outside
# those families are accepted only by exact match, which keeps archives
# (application/zip, gzip, tar), opaque binaries (application/octet-stream) and
# executables out without needing a blocklist to enumerate them.
ALLOWED_ATTACHMENT_TYPE_PREFIXES = ("text/", "image/", "audio/", "video/")

ALLOWED_ATTACHMENT_TYPES = frozenset(
    {
        "application/json",
        "application/har+json",
        "application/yaml",
        "application/x-yaml",
        "application/xml",
        "application/pdf",
    }
)

# Script MIME types under an allowed prefix. A download served with one of
# these Content-Types is loadable by <script src>, so they are denied even
# though text/* is otherwise accepted.
DENIED_ATTACHMENT_TYPES = frozenset(
    {
        "text/javascript",
        "text/ecmascript",
        "text/vbscript",
    }
)


def normalize_content_type(content_type: str) -> str:
    """Lowercase a MIME type and drop any parameters (e.g. "; charset=utf-8")."""
    return content_type.split(";", 1)[0].strip().lower()


def is_allowed_attachment_type(content_type: str) -> bool:
    """Whether an attachment may be stored, per the policy above."""
    ct = normalize_content_type(content_type)
    if ct in DENIED_ATTACHMENT_TYPES:
        return False
    if ct in ALLOWED_ATTACHMENT_TYPES:
        return True
    return any(
        ct.startswith(prefix) and len(ct) > len(prefix)
        for prefix in ALLOWED_ATTACHMENT_TYPE_PREFIXES
    )


# Content types that must never be served with a renderable Content-Type on the
# wire. text/html attachments (e.g. from a large paste) could contain <script>
# and would execute if a browser rendered them inline; XML can carry script
# (e.g. inline SVG) or external-entity payloads. The raw download path serves
# all of these as text/plain and always forces Content-Disposition: attachment.
NON_RENDERABLE_ATTACHMENT_TYPES = frozenset(
    {
        "text/html",
        "application/xml",
        "text/xml",
    }
)
DOWNLOAD_SAFE_CONTENT_TYPE = "text/plain; charset=utf-8"

# Applied to every raw attachment download. `sandbox` with no tokens denies
# script execution, form submission and same-origin access; `default-src 'none'`
# denies every subresource fetch. Together they make an image/svg+xml payload
# inert even if a browser renders it as a document instead of downloading it.
ATTACHMENT_CSP = "sandbox; default-src 'none'"
ATTACHMENT_CACHE_CONTROL = "private, max-age=31536000, immutable"

MAX_ATTACHMENT_SIZE = 10 * 1024 * 1024  # 10MB per attachment
MAX_ATTACHMENTS_PER_MESSAGE = 10
MAX_TOTAL_ATTACHMENT_SIZE = 25 * 1024 * 1024  # 25MB total per message


class AttachmentRequest(BaseModel):
    filename: str | None = None
    content_type: str  # e.g. "image/png"
    data: str  # base64-encoded content


class SendRoomMessageRequest(BaseModel):
    body: str
    content_type: str = "text/plain"
    reference_mid: str | None = None
    attachments: list[AttachmentRequest] | None = None


class AttachmentInfo(BaseModel):
    id: str
    message_mid: str
    filename: str | None = None
    content_type: str
    size: int
    created_at: str


class AttachmentDataInfo(AttachmentInfo):
    """Attachment info with base64 data included."""

    data: str


class RoomAttachmentInfo(AttachmentInfo):
    """Attachment metadata plus the fields a gallery entry needs.

    ``from_id`` and ``message_created_at`` come from the owning room message,
    so a listing can show who sent it and when without a second fetch.
    """

    from_id: str
    message_created_at: str


class RoomMessageInfo(BaseModel):
    mid: str
    room_id: str
    from_id: str  # The sender's identity ID
    body: str
    content_type: str
    reference_mid: str | None = None
    created_at: str
    attachments: list[AttachmentInfo] | None = None

    @classmethod
    def from_db(cls, data: dict, attachments: list[dict] | None = None) -> "RoomMessageInfo":
        """Create from db result which uses 'from' key."""
        att_infos = None
        if attachments:
            att_infos = [
                AttachmentInfo(
                    id=a["id"],
                    message_mid=a["message_mid"],
                    filename=a.get("filename"),
                    content_type=a["content_type"],
                    size=a.get("size", 0),
                    created_at=a.get("created_at", ""),
                )
                for a in attachments
            ]
        return cls(
            mid=data["mid"],
            room_id=data["room_id"],
            from_id=data["from"],
            body=data["body"],
            content_type=data.get("content_type", "text/plain"),
            reference_mid=data.get("reference_mid"),
            created_at=data["created_at"],
            attachments=att_infos,
        )


class UpdateReadCursorRequest(BaseModel):
    last_read_mid: str


class PushSubscriptionKeys(BaseModel):
    """The key material a browser hands back from PushManager.subscribe()."""

    p256dh: str
    auth: str


class PushSubscriptionRequest(BaseModel):
    endpoint: str
    keys: PushSubscriptionKeys
    user_agent: str | None = None


class PushPrefsRequest(BaseModel):
    """The identity-wide push switch."""

    enabled: bool


class PushMuteRequest(BaseModel):
    """Mute push for one room, or for one sender in it when ``sender_id`` is set."""

    muted: bool
    sender_id: str | None = Field(default=None, max_length=64)


# --- Room Helper Functions ---


def require_room_member(room_id: str, x_inbox_secret: str | None) -> tuple[dict, str]:
    """Verify caller is a member of the room. Returns (room, identity_id)."""
    if not x_inbox_secret:
        raise HTTPException(401, "X-Inbox-Secret header required")

    room, identity_id, error = db.verify_room_access(room_id, x_inbox_secret)
    if error or room is None or identity_id is None:
        raise _room_access_error(error)
    return room, identity_id


# --- Room Endpoints ---


@app.post("/{ns}/rooms", response_model=RoomInfo)
async def create_room(
    ns: str,
    request: CreateRoomRequest | None = None,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Create a new room in a namespace.

    The caller becomes the first member of the room.
    Requires inbox secret of an identity in the namespace.
    """
    await _require_active_namespace(ns)

    # Verify caller is in namespace
    created_by = await _require_inbox_secret_any(ns, x_inbox_secret)

    display_name = request.display_name if request else None

    try:
        room = await _run_write(db.create_room, ns, created_by, display_name)
    except ValueError as e:
        raise HTTPException(400, str(e))

    return RoomInfo(**room)


@app.get("/{ns}/rooms", response_model=list[RoomWithMemberInfo])
async def list_my_rooms(
    ns: str,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """List rooms that the caller is a member of.

    Returns rooms with membership info (joined_at, last_read_mid).
    """
    identity_id = await _require_inbox_secret_any(ns, x_inbox_secret)

    rooms = await _run_read(db.list_rooms_for_identity, ns, identity_id)
    return [RoomWithMemberInfo(**r) for r in rooms]


@app.get("/{ns}/rooms/{room_id}", response_model=RoomInfo)
async def get_room(
    ns: str,
    room_id: str,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Get room details. Requires membership."""
    room, _ = await _require_room_member(room_id, x_inbox_secret)

    if room["ns"] != ns:
        raise HTTPException(404, "Room not found in this namespace")

    return RoomInfo(**room)


class UpdateRoomRequest(BaseModel):
    display_name: str | None = None


@app.patch("/{ns}/rooms/{room_id}", response_model=RoomInfo)
async def update_room_endpoint(
    ns: str,
    room_id: str,
    request: UpdateRoomRequest,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Update a room's properties (currently display_name). Requires membership."""
    room, _ = await _require_room_member(room_id, x_inbox_secret)

    if room["ns"] != ns:
        raise HTTPException(404, "Room not found in this namespace")

    updated = await _run_write(db.update_room, room_id, request.display_name)
    if not updated:
        raise HTTPException(404, "Room not found")

    # Invalidate cached room so subsequent reads see the new display_name.
    from .cache import invalidate_room

    invalidate_room(room_id)

    return RoomInfo(**updated)


@app.delete("/{ns}/rooms/{room_id}")
def delete_room_endpoint(
    ns: str,
    room_id: str,
    x_namespace_secret: Annotated[str | None, Header()] = None,
):
    """Delete a room and all its messages/members.

    Requires namespace secret (only namespace owner can delete rooms).
    """
    require_namespace_secret(ns, x_namespace_secret)

    room = db.get_room(room_id)
    if not room or room["ns"] != ns:
        raise HTTPException(404, "Room not found")

    db.delete_room(room_id)

    # Invalidate room cache
    from .cache import invalidate_room

    invalidate_room(room_id)

    return {"ok": True}


@app.get("/{ns}/rooms/{room_id}/members", response_model=list[RoomMemberInfo])
async def list_room_members(
    ns: str,
    room_id: str,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """List members of a room. Requires membership."""
    room, _ = await _require_room_member(room_id, x_inbox_secret)

    if room["ns"] != ns:
        raise HTTPException(404, "Room not found in this namespace")

    members = await _run_read(db.list_room_members, room_id)
    return [RoomMemberInfo(**m) for m in members]


@app.post("/{ns}/rooms/{room_id}/members", response_model=RoomMemberInfo)
async def add_room_member(
    ns: str,
    room_id: str,
    request: AddRoomMemberRequest,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Add a member to a room.

    Any room member can invite other identities from the same namespace.
    """
    room, _ = await _require_room_member(room_id, x_inbox_secret)

    if room["ns"] != ns:
        raise HTTPException(404, "Room not found in this namespace")

    try:
        await _run_write(db.add_room_member, room_id, request.identity_id)
        cache.invalidate_membership(room_id, request.identity_id)
    except ValueError as e:
        raise HTTPException(400, str(e))

    # Get full member info with metadata
    member_info = await _run_read(db.get_room_member_info, room_id, request.identity_id)
    if not member_info:
        raise HTTPException(500, "Failed to get member info")

    return RoomMemberInfo(**member_info)


@app.delete("/{ns}/rooms/{room_id}/members/{identity_id}")
def remove_room_member(
    ns: str,
    room_id: str,
    identity_id: str,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Remove a member from a room.

    Members can remove themselves. Namespace owner can remove anyone.
    """
    if not x_inbox_secret:
        raise HTTPException(401, "X-Inbox-Secret header required")

    room = db.get_room(room_id)
    if not room or room["ns"] != ns:
        raise HTTPException(404, "Room not found")

    caller_id = require_inbox_secret_any(ns, x_inbox_secret)

    # Verify caller is either the member being removed or a room member
    if caller_id != identity_id:
        # Must be a member to remove others
        if not db.is_room_member(room_id, caller_id):
            raise HTTPException(403, "Not authorized to remove members")

    if not db.remove_room_member(room_id, identity_id):
        raise HTTPException(404, "Member not found")

    # Invalidate membership cache
    from .cache import invalidate_membership

    invalidate_membership(room_id, identity_id)

    return {"ok": True}


@app.get("/{ns}/rooms/{room_id}/messages")
async def get_room_messages(
    ns: str,
    room_id: str,
    after: Annotated[str | None, Query()] = None,
    before: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    exclude_reactions: Annotated[bool, Query()] = False,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Get messages from a room.

    Query parameters:
    - after: Only return messages after this message ID (forward pagination / polling)
    - before: Only return messages before this message ID (backward pagination / scroll-up)
    - limit: Maximum number of messages to return (default: 100, max: 1000)
    - exclude_reactions: If true, reactions are excluded from the result and don't count against limit

    Messages are always returned in chronological order regardless of
    pagination direction.

    For real-time updates, use the POST /{ns}/subscribe endpoint instead.
    """
    import functools

    room, identity_id = await _require_room_member(room_id, x_inbox_secret)

    if room["ns"] != ns:
        raise HTTPException(404, "Room not found in this namespace")

    # Read path: non-v7 cursors (legacy poisoning) degrade to "no cursor".
    after = _coerce_read_cursor(after, "after")
    before = _coerce_read_cursor(before, "before")

    messages = await _run_read(
        functools.partial(
            db.get_room_messages,
            room_id,
            after_mid=after,
            before_mid=before,
            limit=limit,
            exclude_reactions=exclude_reactions,
        )
    )

    # Attachment metadata is already JOINed into each message dict by
    # get_room_messages — no second round-trip needed.
    enriched = [
        RoomMessageInfo.from_db(m, m.get("attachments") or None).model_dump() for m in messages
    ]

    return {
        "messages": enriched,
        "room_id": room_id,
    }


@app.get("/{ns}/rooms/{room_id}/attachments")
async def list_room_attachments(
    ns: str,
    room_id: str,
    before_mid: Annotated[str | None, Query()] = None,
    before_id: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 60,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """List the room's attachment metadata, newest first.

    Query parameters:
    - before_mid / before_id: keyset cursor, both taken from the last row of
      the previous page. Supplying only one is a 400 — a lone ``before_mid``
      would skip the rest of that message's attachments.
    - limit: maximum attachments per page (default 60, max 200)

    Base64 data is not included; fetch it per attachment from
    ``GET /{ns}/attachments/{id}``.
    """
    import functools

    room, _identity_id = await _require_room_member(room_id, x_inbox_secret)

    if room["ns"] != ns:
        raise HTTPException(404, "Room not found in this namespace")

    if bool(before_mid) != bool(before_id):
        raise HTTPException(400, "before_mid and before_id must be supplied together")

    _require_uuid7(before_mid, "before_mid")

    rows = await _run_read(
        functools.partial(
            db.list_room_attachments,
            room_id,
            before_mid=before_mid,
            before_id=before_id,
            limit=limit + 1,
        )
    )

    has_more = len(rows) > limit
    page = rows[:limit]

    return {
        "room_id": room_id,
        "attachments": [
            RoomAttachmentInfo(
                id=r["id"],
                message_mid=r["message_mid"],
                filename=r.get("filename"),
                content_type=r["content_type"],
                size=r.get("size", 0),
                created_at=r.get("created_at", ""),
                from_id=r["from"],
                message_created_at=r.get("message_created_at", ""),
            ).model_dump()
            for r in page
        ],
        "has_more": has_more,
        "next_before_mid": page[-1]["message_mid"] if has_more and page else None,
        "next_before_id": page[-1]["id"] if has_more and page else None,
    }


@app.get("/{ns}/rooms/{room_id}/search")
async def search_room_messages(
    ns: str,
    room_id: str,
    q: Annotated[str, Query(min_length=1, max_length=200)],
    before_mid: Annotated[str | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Substring-search the room's message bodies, newest match first.

    Query parameters:
    - q: search term, matched literally (LIKE wildcards are escaped)
    - before_mid: keyset cursor — only matches older than this mid
    - limit: maximum matches per page (default 50, max 100)

    Reactions are excluded. Attachment metadata is not returned; use the
    attachments listing for that.
    """
    import functools

    room, _identity_id = await _require_room_member(room_id, x_inbox_secret)

    if room["ns"] != ns:
        raise HTTPException(404, "Room not found in this namespace")

    term = q.strip()
    if not term:
        raise HTTPException(400, "Search term must not be blank")

    _require_uuid7(before_mid, "before_mid")

    rows = await _run_read(
        functools.partial(
            db.search_room_messages,
            room_id,
            term,
            before_mid=before_mid,
            limit=limit + 1,
        )
    )

    has_more = len(rows) > limit
    page = rows[:limit]

    return {
        "room_id": room_id,
        "query": term,
        "messages": [RoomMessageInfo.from_db(r).model_dump() for r in page],
        "has_more": has_more,
        "next_before_mid": page[-1]["mid"] if has_more and page else None,
    }


@app.post("/{ns}/rooms/{room_id}/messages")
async def send_room_message(
    ns: str,
    room_id: str,
    request: SendRoomMessageRequest,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Send a message to a room. Requires membership.

    Implicit idempotency: if the same sender sends an identical message to
    the same room within a short window (network retry), the original
    message is returned with a ``Dedup-Status: deduplicated`` header.
    """

    from fastapi.responses import JSONResponse

    from .events import get_event_bus

    room, from_id = await _require_room_member(room_id, x_inbox_secret)

    if room["ns"] != ns:
        raise HTTPException(404, "Room not found in this namespace")

    _require_uuid7(request.reference_mid, "reference_mid")

    # Validate attachments: count, content-type allowlist, sizes
    validated_attachments: list[tuple] = []  # (att, raw_size)
    if request.attachments:
        import base64

        if len(request.attachments) > MAX_ATTACHMENTS_PER_MESSAGE:
            raise HTTPException(
                400,
                f"Too many attachments: {len(request.attachments)} (max {MAX_ATTACHMENTS_PER_MESSAGE})",
            )

        total_size = 0
        for att in request.attachments:
            # Content-type allowlist
            if not is_allowed_attachment_type(att.content_type):
                raise HTTPException(
                    400,
                    f"Unsupported attachment type: {att.content_type!r}. Allowed: any "
                    f"{', '.join(p + '*' for p in ALLOWED_ATTACHMENT_TYPE_PREFIXES)} type "
                    f"(except {', '.join(sorted(DENIED_ATTACHMENT_TYPES))}), plus "
                    f"{', '.join(sorted(ALLOWED_ATTACHMENT_TYPES))}",
                )
            try:
                raw = base64.b64decode(att.data, validate=True)
            except Exception:
                raise HTTPException(400, "Invalid base64 data in attachment")
            raw_size = len(raw)
            if raw_size > MAX_ATTACHMENT_SIZE:
                raise HTTPException(
                    413,
                    f"Attachment too large: {raw_size} bytes (max {MAX_ATTACHMENT_SIZE})",
                )
            total_size += raw_size
            if total_size > MAX_TOTAL_ATTACHMENT_SIZE:
                raise HTTPException(
                    413,
                    f"Total attachment size too large: {total_size} bytes (max {MAX_TOTAL_ATTACHMENT_SIZE})",
                )
            validated_attachments.append((att, raw_size))

    # Batch send + attachment storage into a single executor call
    def _send_with_attachments():
        msg = db.send_room_message(
            room_id=room_id,
            from_id=from_id,
            body=request.body,
            content_type=request.content_type,
            reference_mid=request.reference_mid,
        )
        deduped = msg.pop("deduplicated", False)
        att_records = []
        if not deduped and validated_attachments:
            for att, raw_size in validated_attachments:
                record = db.add_attachment(
                    message_mid=msg["mid"],
                    content_type=att.content_type,
                    data=att.data,
                    size=raw_size,
                    filename=att.filename,
                )
                att_records.append(record)
        return msg, deduped, att_records

    try:
        message, deduplicated, attachment_records = await _run_write(_send_with_attachments)
    except ValueError as e:
        raise HTTPException(400, str(e))

    # Only publish events for genuinely new messages
    if not deduplicated:
        try:
            await get_event_bus().publish(ns, f"room:{room_id}", message["mid"], sender_id=from_id)
        except Exception:
            logger.warning("Failed to publish room event", exc_info=True)

        try:
            from .notifier import get_watcher

            get_watcher().on_room_message(
                ns,
                room_id,
                message,
                sender_id=from_id,
                room_name=room.get("display_name"),
            )
        except Exception:
            logger.warning("Failed to arm push notification", exc_info=True)

    response_data = RoomMessageInfo.from_db(message, attachment_records or None).model_dump()

    headers = {}
    if deduplicated:
        headers["Dedup-Status"] = "deduplicated"

    return JSONResponse(content=response_data, headers=headers)


def _disarm_inbox_push(identity_id: str, mids: list[str]) -> None:
    """Tell the watcher which direct messages the inbox fetch marked read.

    The watcher re-reads ``read_at`` before sending anyway; this call just
    avoids the wait and the round-trip.
    """
    try:
        from .notifier import get_watcher

        get_watcher().on_inbox_read(identity_id, mids)
    except Exception:
        logger.warning("Failed to disarm push notification", exc_info=True)


def _disarm_push(room_id: str, identity_id: str, last_read_mid: str) -> None:
    """Tell the watcher a reader caught up, so a pending push is dropped.

    The watcher re-reads the cursor from the DB before sending anyway; this
    call just avoids the wait and the round-trip.
    """
    try:
        from .notifier import get_watcher

        get_watcher().on_read_cursor(room_id, identity_id, last_read_mid)
    except Exception:
        logger.warning("Failed to disarm push notification", exc_info=True)


@app.post("/{ns}/rooms/{room_id}/read")
async def update_read_cursor(
    ns: str,
    room_id: str,
    request: UpdateReadCursorRequest,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Update the read cursor for the calling user.

    The cursor tracks the last message the user has read.
    """
    _require_uuid7(request.last_read_mid, "last_read_mid")

    # Fast-path: if caches are warm, auth is free and we only need one
    # executor dispatch (for the write).  On cache miss we combine auth+write
    # into a single _run_sync to avoid two sequential round-trips.
    import functools

    from .cache import membership_cache, room_cache

    if not x_inbox_secret:
        raise HTTPException(401, "X-Inbox-Secret header required")
    identity_id, auth_error = await _authenticate(x_inbox_secret, ns)
    if identity_id is None:
        raise _auth_error(auth_error, "Invalid inbox secret")

    cache_hit, cached_room = room_cache.get(f"room:{room_id}")
    membership_hit, is_member = membership_cache.get(f"member:{room_id}:{identity_id}")
    if cache_hit and cached_room and membership_hit and is_member:
        # All caches hit — auth is free, just do the write
        if cached_room["ns"] != ns:
            raise HTTPException(404, "Room not found in this namespace")
        result = await _run_write(
            functools.partial(
                db.update_room_read_cursor, room_id, identity_id, request.last_read_mid
            )
        )
        if not result:
            raise HTTPException(400, "Failed to update read cursor")
        _disarm_push(room_id, identity_id, request.last_read_mid)
        return {"ok": True, "last_read_mid": request.last_read_mid}

    # Cache miss — combine membership check + write in a single executor dispatch
    def _auth_and_update():
        room, _, error = db.verify_room_access(room_id, x_inbox_secret)
        if error or room is None:
            return None, None, error or "Unknown error"
        if room["ns"] != ns:
            return None, None, "namespace_mismatch"
        ok = db.update_room_read_cursor(room_id, identity_id, request.last_read_mid)
        return room, ok, None

    room, result, error = await _run_write(_auth_and_update)

    if error:
        if error == "namespace_mismatch":
            raise HTTPException(404, "Room not found in this namespace")
        error_lower = error.lower()
        if "not found" in error_lower:
            raise HTTPException(404, error)
        elif "not a member" in error_lower or "invalid" in error_lower or error == RETIRED_DETAIL:
            raise HTTPException(403, error)
        else:
            raise HTTPException(400, error)

    if not result:
        raise HTTPException(400, "Failed to update read cursor")

    _disarm_push(room_id, identity_id, request.last_read_mid)
    return {"ok": True, "last_read_mid": request.last_read_mid}


@app.get("/{ns}/rooms/{room_id}/unread")
async def get_unread_count(
    ns: str,
    room_id: str,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Get the count of unread messages for the calling user."""
    room, identity_id = await _require_room_member(room_id, x_inbox_secret)

    if room["ns"] != ns:
        raise HTTPException(404, "Room not found in this namespace")

    count = await _run_read(db.get_room_unread_count, room_id, identity_id)
    return {"unread_count": count, "room_id": room_id}


# --- Web Push Endpoints ---


def _validate_push_endpoint(endpoint: str) -> None:
    """Reject endpoints the server has no business POSTing to.

    Every real push service (Apple, Mozilla, FCM) issues an https URL on a
    public host. Refusing anything else keeps the subscription table from
    being usable as an SSRF primitive.
    """
    from urllib.parse import urlparse

    parsed = urlparse(endpoint)
    if parsed.scheme != "https":
        raise HTTPException(400, "Push endpoint must be an https URL")
    host = (parsed.hostname or "").lower()
    if not host or "." not in host:
        raise HTTPException(400, "Push endpoint must have a public hostname")
    if host.endswith(".local") or host in ("localhost", "127.0.0.1", "::1"):
        raise HTTPException(400, "Push endpoint must not be a local address")
    if len(endpoint) > 2048:
        raise HTTPException(400, "Push endpoint too long")


@app.get("/push/vapid-public-key")
def push_vapid_public_key():
    """Public VAPID key for ``PushManager.subscribe()``.

    Unauthenticated: the application server public key is public by design,
    and the client needs it before it has picked an identity.
    """

    cfg = push.load_config()
    return {
        "enabled": cfg.configured,
        "public_key": cfg.public_key if cfg.configured else None,
        "debounce_seconds": cfg.debounce_seconds,
    }


@app.post("/{ns}/push/subscriptions")
async def create_push_subscription(
    ns: str,
    request: PushSubscriptionRequest,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Register a Web Push subscription for the calling identity."""
    import functools

    await _require_active_namespace(ns)
    identity_id = await _require_inbox_secret_any(ns, x_inbox_secret)
    _validate_push_endpoint(request.endpoint)

    record = await _run_write(
        functools.partial(
            db.upsert_push_subscription,
            ns,
            identity_id,
            request.endpoint,
            request.keys.p256dh,
            request.keys.auth,
            request.user_agent,
        )
    )
    return {"ok": True, "endpoint": record.get("endpoint"), "identity_id": identity_id}


@app.get("/{ns}/push/subscriptions")
async def list_push_subscriptions(
    ns: str,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """List the calling identity's subscriptions, without key material."""
    await _require_active_namespace(ns)
    identity_id = await _require_inbox_secret_any(ns, x_inbox_secret)

    rows = await _run_read(db.list_push_subscriptions, ns, identity_id)
    return {
        "subscriptions": [
            {
                "endpoint": row["endpoint"],
                "user_agent": row.get("user_agent"),
                "created_at": row.get("created_at"),
                "last_ok_at": row.get("last_ok_at"),
            }
            for row in rows
        ]
    }


@app.delete("/{ns}/push/subscriptions")
async def remove_push_subscription(
    ns: str,
    endpoint: Annotated[str, Query()],
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Remove one of the calling identity's subscriptions."""
    import functools

    await _require_active_namespace(ns)
    identity_id = await _require_inbox_secret_any(ns, x_inbox_secret)

    deleted = await _run_write(
        functools.partial(db.delete_push_subscription, endpoint, ns, identity_id)
    )
    if not deleted:
        raise HTTPException(404, "Subscription not found")
    return {"ok": True, "endpoint": endpoint}


@app.get("/{ns}/push/prefs")
async def get_push_prefs(
    ns: str,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Read the calling identity's push switch and badge count."""
    await _require_active_namespace(ns)
    identity_id = await _require_inbox_secret_any(ns, x_inbox_secret)

    enabled = await _run_read(db.get_push_enabled, ns, identity_id)
    badge = await _run_read(db.count_unread_for_identity, ns, identity_id)
    return {"enabled": enabled, "badge": badge}


@app.put("/{ns}/push/prefs")
async def set_push_prefs(
    ns: str,
    request: PushPrefsRequest,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Turn push on or off for the calling identity, on every device.

    Independent of the subscription rows: switching off keeps the devices
    registered so switching back on doesn't need the permission gesture again.
    """
    import functools

    await _require_active_namespace(ns)
    identity_id = await _require_inbox_secret_any(ns, x_inbox_secret)

    enabled = await _run_write(
        functools.partial(db.set_push_enabled, ns, identity_id, request.enabled)
    )
    return {"ok": True, "enabled": enabled}


@app.get("/{ns}/rooms/{room_id}/push/mutes")
async def get_room_push_mutes(
    ns: str,
    room_id: str,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Read the calling member's push mutes for this room."""
    room, identity_id = await _require_room_member(room_id, x_inbox_secret)
    if room["ns"] != ns:
        raise HTTPException(404, "Room not found in this namespace")
    return await _run_read(db.get_push_mutes, room_id, identity_id)


@app.put("/{ns}/rooms/{room_id}/push/mutes")
async def set_room_push_mute(
    ns: str,
    room_id: str,
    request: PushMuteRequest,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Mute or unmute push for the calling member, on every device.

    Without ``sender_id`` the whole room is muted; with it, only that sender's
    messages. Muted messages are still delivered and still count as unread.
    """
    import functools

    room, identity_id = await _require_room_member(room_id, x_inbox_secret)
    if room["ns"] != ns:
        raise HTTPException(404, "Room not found in this namespace")
    await _run_write(
        functools.partial(db.set_push_mute, room_id, identity_id, request.sender_id, request.muted)
    )
    mutes = await _run_read(db.get_push_mutes, room_id, identity_id)
    return {"ok": True, **mutes}


@app.post("/{ns}/push/test")
async def send_test_push(
    ns: str,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Send a test notification to every device the caller has registered.

    The one-tap check that a subscription actually reaches the phone,
    without waiting for someone to send a message and not read it.
    """

    from .notifier import get_watcher

    await _require_active_namespace(ns)
    identity_id = await _require_inbox_secret_any(ns, x_inbox_secret)

    cfg = push.load_config()
    if not cfg.configured:
        raise HTTPException(503, "Web Push is not configured on this server")

    subscriptions = await _run_read(db.list_push_subscriptions, ns, identity_id)
    if not subscriptions:
        raise HTTPException(404, "No push subscriptions registered")

    namespace = await _run_read(db.get_namespace, ns)
    slug = (namespace or {}).get("slug") or ns
    payload = push.build_payload(
        title="Deadrop",
        body="Test notification — push is working.",
        navigate=f"/app/{slug}",
        tag="deadrop-test",
        badge=await _run_read(db.count_unread_for_identity, ns, identity_id),
    )

    sender = get_watcher().sender
    results = await asyncio.gather(
        *(sender(sub, payload, cfg) for sub in subscriptions),
        return_exceptions=True,
    )

    sent, failed = 0, []
    for result in results:
        if isinstance(result, BaseException):
            failed.append(str(result))
            continue
        if result.ok:
            sent += 1
        else:
            failed.append(f"{result.status_code}: {result.error}")

    return {"sent": sent, "total": len(subscriptions), "errors": failed}


# --- Subscription Endpoint ---

logger = logging.getLogger(__name__)


class SubscribeRequest(BaseModel):
    """Request body for topic subscription."""

    topics: dict[str, str | None]
    """Map of topic_key -> last_seen_mid. Use None for 'never seen'."""

    mode: Literal["poll", "stream"] = "poll"
    """Subscription mode: 'poll' blocks and returns, 'stream' uses SSE."""

    timeout: int = Field(default=30, ge=1, le=60)
    """Timeout in seconds for poll mode (ignored for stream mode)."""


def _validate_subscription_topics_sync(
    ns: str,
    topics: dict[str, str | None],
    caller_id: str,
) -> None:
    """Validate that the caller has access to all requested topics (sync version).

    Used only by tests. The subscribe endpoint uses the async variant above.
    """
    for topic_key in topics:
        if ":" not in topic_key:
            raise HTTPException(
                400,
                f"Invalid topic format: {topic_key!r}. "
                "Expected 'inbox:{id}' or 'room:{room_id}'",
            )

        topic_type, topic_id = topic_key.split(":", 1)

        if topic_type == "inbox":
            # Can only subscribe to your own inbox
            if topic_id != caller_id:
                raise HTTPException(
                    403,
                    f"Cannot subscribe to another identity's inbox: {topic_key}",
                )
        elif topic_type == "room":
            # Must be a member of the room
            if not db.is_room_member(topic_id, caller_id):
                raise HTTPException(
                    403,
                    f"Not a member of room: {topic_id}",
                )
            # Also verify room belongs to this namespace
            room = db.get_room(topic_id)
            if room is None or room.get("ns") != ns:
                raise HTTPException(404, f"Room not found in this namespace: {topic_id}")
        else:
            raise HTTPException(
                400,
                f"Unknown topic type: {topic_type!r}. Supported: 'inbox', 'room'",
            )


@app.get("/{ns}/attachments/{attachment_id}")
async def get_attachment(
    ns: str,
    attachment_id: str,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Fetch a single attachment with its base64 data.

    The caller must be a member of the room the attachment's message belongs to.
    Returns the full attachment including base64-encoded data.
    """
    if not x_inbox_secret:
        raise HTTPException(401, "X-Inbox-Secret header required")

    caller_id = await _require_inbox_secret_any(ns, x_inbox_secret)

    def _fetch_and_verify_attachment():
        """Fetch attachment + verify room membership in a single read executor dispatch."""
        attachment = db.get_attachment(attachment_id, include_data=True)
        if not attachment:
            return None, None, "not_found"

        # Look up the message's room_id to verify membership
        conn = db.get_connection()
        cursor = conn.execute(
            "SELECT room_id FROM room_messages WHERE mid = ?",
            (attachment["message_mid"],),
            name="get_attachment.lookup_room",
        )
        row = cursor.fetchone()
        if not row:
            return None, None, "not_found"

        room_id = row[0]
        room = db.get_room(room_id)
        if not room or room["ns"] != ns:
            return None, None, "not_found"

        if not db.is_room_member(room_id, caller_id):
            return None, None, "forbidden"

        return attachment, room_id, None

    attachment, _room_id, err = await _run_read(_fetch_and_verify_attachment)
    if err == "not_found":
        raise HTTPException(404, "Attachment not found")
    if err == "forbidden":
        raise HTTPException(403, "Not a room member")
    if not attachment:
        raise HTTPException(404, "Attachment not found")

    return AttachmentDataInfo(
        id=attachment["id"],
        message_mid=attachment["message_mid"],
        filename=attachment.get("filename"),
        content_type=attachment["content_type"],
        size=attachment.get("size", 0),
        created_at=attachment.get("created_at", ""),
        data=attachment["data"],
    ).model_dump()


def _safe_download_headers(filename: str | None, content_type: str) -> tuple[str, dict[str, str]]:
    """Compute the wire content-type and headers for a raw attachment download.

    Always forces Content-Disposition: attachment so browsers download rather
    than render. text/html (and any other non-renderable type) is downgraded to
    text/plain on the wire so a pasted .html with <script> cannot execute.
    Every response carries ATTACHMENT_CSP, which neutralises script in types
    that keep their real Content-Type (image/svg+xml).
    """
    wire_content_type = content_type
    if normalize_content_type(content_type) in NON_RENDERABLE_ATTACHMENT_TYPES:
        wire_content_type = DOWNLOAD_SAFE_CONTENT_TYPE
    safe_name = (filename or "attachment").replace("\r", "").replace("\n", "").replace('"', "")
    headers = {
        "Content-Disposition": f'attachment; filename="{safe_name}"',
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": ATTACHMENT_CSP,
    }
    return wire_content_type, headers


@app.get("/{ns}/attachments/{attachment_id}/download")
async def download_attachment(
    ns: str,
    attachment_id: str,
    x_inbox_secret: Annotated[str | None, Header()] = None,
) -> Response:
    """Serve an attachment's raw bytes as a forced download.

    Unlike the JSON attachment endpoint, this returns the decoded bytes with
    Content-Disposition: attachment. text/html is served as text/plain so a
    pasted HTML blob containing <script> cannot be rendered/executed inline
    (stored-XSS defense). The caller must be a member of the attachment's room.
    """
    if not x_inbox_secret:
        raise HTTPException(401, "X-Inbox-Secret header required")

    caller_id = await _require_inbox_secret_any(ns, x_inbox_secret)

    def _fetch_and_verify_attachment():
        attachment = db.get_attachment(attachment_id, include_data=True)
        if not attachment:
            return None, "not_found"

        conn = db.get_connection()
        cursor = conn.execute(
            "SELECT room_id FROM room_messages WHERE mid = ?",
            (attachment["message_mid"],),
            name="download_attachment.lookup_room",
        )
        row = cursor.fetchone()
        if not row:
            return None, "not_found"

        room_id = row[0]
        room = db.get_room(room_id)
        if not room or room["ns"] != ns:
            return None, "not_found"

        if not db.is_room_member(room_id, caller_id):
            return None, "forbidden"

        return attachment, None

    attachment, err = await _run_read(_fetch_and_verify_attachment)
    if err == "not_found":
        raise HTTPException(404, "Attachment not found")
    if err == "forbidden":
        raise HTTPException(403, "Not a room member")
    if not attachment:
        raise HTTPException(404, "Attachment not found")

    import base64

    raw = base64.b64decode(attachment["data"])
    wire_content_type, headers = _safe_download_headers(
        attachment.get("filename"), attachment["content_type"]
    )
    # An attachment id is a random UUID and no route rewrites an attachment,
    # so the bytes behind this URL never change. `private` keeps the
    # header-authenticated response out of any shared cache.
    headers["Cache-Control"] = ATTACHMENT_CACHE_CONTROL
    return Response(content=raw, media_type=wire_content_type, headers=headers)


@app.post("/{ns}/subscribe")
async def subscribe(
    ns: str,
    request: SubscribeRequest,
    x_inbox_secret: Annotated[str | None, Header()] = None,
):
    """Subscribe to changes on topics within a namespace.

    Clients provide a vector clock (map of topic -> last_seen_mid) and
    receive notifications when any subscribed topic has new messages.

    **Events, not payloads**: The response tells you *which* topics changed,
    not the message contents. Use the existing inbox/room endpoints to
    fetch content, passing the cursor from the event.

    **Modes**:
    - `poll`: Blocks until an event occurs or timeout. Returns changed topics.
    - `stream`: Returns Server-Sent Events (SSE) for continuous streaming.

    **Topic format**:
    - `inbox:{identity_id}` — subscribe to your own inbox
    - `room:{room_id}` — subscribe to a room you're a member of

    **Auth**: X-Inbox-Secret header required. Must be a valid identity
    in the namespace.
    """
    from .events import get_event_bus

    await _require_active_namespace(ns)
    caller_id = await _require_inbox_secret_any(ns, x_inbox_secret)

    if not request.topics:
        raise HTTPException(400, "At least one topic is required")

    await _validate_subscription_topics(ns, request.topics, caller_id)

    event_bus = get_event_bus()

    # Subscribe is a READ path — non-v7 cursors degrade rather than 400.
    # An absent cursor (None/"") means "never seen" and reports every
    # non-empty topic as changed. An unusable cursor means "unknown", so it
    # is pinned to the topic's current latest mid: the call waits for its
    # timeout like any caught-up subscriber, and a publish inside the window
    # still wakes it with a v7 mid the client can adopt.
    coerced: dict[str, str | None] = {}
    for topic_key, cursor in request.topics.items():
        resolved = _coerce_read_cursor(cursor, f"cursor for {topic_key}")
        if resolved is None and cursor:
            resolved = event_bus.get_latest(ns, topic_key)
        coerced[topic_key] = resolved
    request.topics = coerced

    if request.mode == "stream":
        # SSE streaming mode
        async def event_generator():
            # Send initial connected event
            yield "event: connected\ndata: {}\n\n"

            try:
                async for event in event_bus.stream(ns, request.topics):
                    yield f"event: change\ndata: {json.dumps(event)}\n\n"
            except asyncio.CancelledError:
                return

        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    # Poll mode — block until event or timeout
    changes = await event_bus.subscribe(ns, request.topics, timeout=request.timeout)

    # Build response: "events" maps topic -> latest_mid (backward compatible),
    # "details" maps topic -> {latest_mid, sender_id} (new rich info)
    events = {topic: info["latest_mid"] for topic, info in changes.items()}
    details = {
        topic: {"latest_mid": info["latest_mid"], "sender_id": info["sender_id"]}
        for topic, info in changes.items()
    }

    return {
        "events": events,
        "details": details,
        "timeout": len(changes) == 0,
    }


# --- Web App Routes ---


@app.get("/", response_class=HTMLResponse)
def landing_page(request: Request):
    """Landing page."""
    if templates:
        return templates.TemplateResponse("landing.html", {"request": request})
    return HTMLResponse("<h1>Deadrop</h1><p>Minimal inbox-only messaging for agents.</p>")


@app.get("/join/{invite_id}", response_class=HTMLResponse)
def join_page(request: Request, invite_id: str):
    """Invite redemption page."""
    if templates:
        # Get invite info for display (but not secrets)
        invite = db.get_invite_info(invite_id)
        return templates.TemplateResponse(
            "join.html",
            {
                "request": request,
                "invite_id": invite_id,
                "invite": invite,
            },
        )
    return HTMLResponse(f"<h1>Join Invite</h1><p>Invite ID: {invite_id}</p>")


@app.get("/app", response_class=HTMLResponse)
def app_page(request: Request):
    """Main web app - namespace list."""
    if templates:
        return templates.TemplateResponse("app.html", {"request": request})
    return HTMLResponse("<h1>Deadrop App</h1><p>Web interface coming soon.</p>")


@app.get("/app/{slug}", response_class=HTMLResponse)
def app_namespace_page(request: Request, slug: str):
    """Web app - inbox view for a namespace."""
    if templates:
        return templates.TemplateResponse(
            "app.html",
            {
                "request": request,
                "slug": slug,
            },
        )
    return HTMLResponse(f"<h1>Deadrop App</h1><p>Namespace: {slug}</p>")


@app.get("/app/{slug}/{peer_id}", response_class=HTMLResponse)
def app_conversation_page(request: Request, slug: str, peer_id: str):
    """Web app - conversation view with a peer."""
    if templates:
        return templates.TemplateResponse(
            "app.html",
            {
                "request": request,
                "slug": slug,
                "peer_id": peer_id,
            },
        )
    return HTMLResponse(f"<h1>Conversation</h1><p>With: {peer_id}</p>")


@app.get("/app/{slug}/room/{room_id}", response_class=HTMLResponse)
def app_room_page(request: Request, slug: str, room_id: str):
    """Web app - room chat view."""
    if templates:
        return templates.TemplateResponse(
            "app.html",
            {
                "request": request,
                "slug": slug,
                "room_id": room_id,
            },
        )
    return HTMLResponse(f"<h1>Room</h1><p>Room: {room_id}</p>")


@app.get("/app/{slug}/archived", response_class=HTMLResponse)
def app_archived_page(request: Request, slug: str):
    """Web app - archived messages view."""
    if templates:
        return templates.TemplateResponse(
            "app.html",
            {
                "request": request,
                "slug": slug,
                "view": "archived",
            },
        )
    return HTMLResponse(f"<h1>Archived Messages</h1><p>Namespace: {slug}</p>")


@app.get("/app/{slug}/settings", response_class=HTMLResponse)
def app_settings_page(request: Request, slug: str):
    """Web app - namespace settings."""
    if templates:
        return templates.TemplateResponse(
            "app.html",
            {
                "request": request,
                "slug": slug,
                "view": "settings",
            },
        )
    return HTMLResponse(f"<h1>Settings</h1><p>Namespace: {slug}</p>")


# --- PWA assets (served at root for correct scope) ---


@app.get("/manifest.webmanifest")
def pwa_manifest():
    """Serve the PWA manifest at root (required for install banners).

    The manifest itself lives under static/ for easy editing; this route
    proxies it to the root URL so iOS Safari and Android Chrome find it.
    """
    manifest_path = STATIC_DIR / "manifest.webmanifest"
    if not manifest_path.exists():
        raise HTTPException(status_code=404, detail="manifest not found")
    return FileResponse(
        manifest_path,
        media_type="application/manifest+json",
        # no-cache, matching /sw.js: the response must be revalidated on every
        # load. A copy minted under a max-age cannot be evicted by a later
        # header change, so a manifest edit would not reach an installed client
        # until its freshness lifetime elapsed.
        headers={"Cache-Control": "no-cache"},
    )


@app.get("/sw.js")
def pwa_service_worker():
    """Serve the service worker at root (required for root-scope control)."""
    sw_path = STATIC_DIR / "sw.js"
    if not sw_path.exists():
        raise HTTPException(status_code=404, detail="service worker not found")
    return FileResponse(
        sw_path,
        media_type="application/javascript",
        headers={
            # Service workers should always revalidate so updates propagate fast.
            "Cache-Control": "no-cache",
            "Service-Worker-Allowed": "/",
        },
    )


# --- Health Check ---


@app.get("/health")
def health():
    """Health check endpoint."""
    return {"status": "ok"}


@app.get("/metrics")
def get_metrics(
    authorization: Annotated[str | None, Header()] = None,
    x_admin_token: Annotated[str | None, Header()] = None,
):
    """Get application metrics. Requires admin authentication."""
    require_admin(authorization, x_admin_token)

    from .cache import (
        CACHE_WARMING_ENABLED,
        membership_cache,
        room_cache,
        secret_map,
    )
    from .metrics import metrics

    return {
        **metrics.to_dict(),
        "caches": {
            "warming_enabled": CACHE_WARMING_ENABLED,
            "strategy": "warm-on-startup + write-through invalidation",
            "room": room_cache.stats(),
            "membership": membership_cache.stats(),
            "secret_map": secret_map.stats(),
        },
    }


@app.get("/debug/state")
def get_debug_state(
    authorization: Annotated[str | None, Header()] = None,
    x_admin_token: Annotated[str | None, Header()] = None,
):
    """Return a live system-state snapshot.

    Covers event-loop lag, asyncio task counts, thread pools, process RSS,
    GC generation stats, and active in-flight request details.

    Requires admin authentication (``Authorization: Bearer <admin_token>``
    or ``X-Admin-Token`` header).

    Enable via environment:
    - ``DEADROP_METRICS_SINK=logging`` or ``statsd`` or ``prometheus``
      to also emit these observations to an external backend.
    - The endpoint is always available regardless of sink setting.
    """
    require_admin(authorization, x_admin_token)
    return instrument.get_debug_state()


@app.get("/debug/db")
def get_debug_db(
    authorization: Annotated[str | None, Header()] = None,
    x_admin_token: Annotated[str | None, Header()] = None,
):
    """Return a DB-layer diagnostics snapshot (issue #51).

    Covers executor pool thread counts + sizes, the executor-replace count and
    last-replace timestamp, cumulative Hrana stream errors, libsql connect
    count, and health-check run/failure totals. Correlate the
    ``executor_replace_count_total`` rate with the every-30-60-min hang (#49).

    Requires admin authentication (``Authorization: Bearer <admin_token>``
    or ``X-Admin-Token`` header).
    """
    require_admin(authorization, x_admin_token)
    from . import db

    return db.get_db_debug_state()


# Mount the MCP endpoint last so no route pattern shadows /mcp/{ns}/{secret}.
from .mcp_server import register as _register_mcp  # noqa: E402

_register_mcp(app)
