import asyncio
import hmac
import json
import logging
import os
import sqlite3
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager, closing
from datetime import datetime, timezone

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, model_validator
from starlette.middleware.base import BaseHTTPMiddleware

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("escrow_worker")

# --- Environment & Runtime Configuration ---
FIREFLY_API = os.environ.get("FIREFLY_API", "http://localhost:5000/api/v1/namespaces/default")
ESCROW_API = f"{FIREFLY_API}/apis/escrow"
DB_PATH = os.environ.get("ESCROW_DB_PATH", "escrow_state.db")

OPERATOR_API_KEY = os.environ.get("ESCROW_API_KEY", "")
WEBHOOK_SECRET = os.environ.get("FIREFLY_WEBHOOK_SECRET", "")

RECONCILE_INTERVAL_SECONDS = int(os.environ.get("RECONCILE_INTERVAL_SECONDS", "60"))
MAX_DLQ_RETRIES = int(os.environ.get("MAX_DLQ_RETRIES", "5"))

RATE_LIMIT_REQUESTS = int(os.environ.get("RATE_LIMIT_REQUESTS", "60"))
RATE_LIMIT_WINDOW_SECONDS = int(os.environ.get("RATE_LIMIT_WINDOW_SECONDS", "60"))

MAX_API_BODY_BYTES = int(os.environ.get("MAX_API_BODY_BYTES", str(64 * 1024)))          # 64 KB
MAX_WEBHOOK_BODY_BYTES = int(os.environ.get("MAX_WEBHOOK_BODY_BYTES", str(256 * 1024)))  # 256 KB
TRUST_PROXY_HEADERS = os.environ.get("TRUST_PROXY_HEADERS", "true").lower() == "true"

# --- In-Memory Concurrency & Telemetry State ---
reconcile_lock = asyncio.Lock()
_request_buckets: dict[str, deque[float]] = defaultdict(deque)

reconcile_state = {
    "last_run_at": None,
    "last_success_at": None,
    "last_error": None,
    "last_stats": None,
    "total_cycles": 0,
}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# --- Reverse-Proxy Hardening & Authentication ---
class BodySizeLimitMiddleware(BaseHTTPMiddleware):
    """Rejects oversized payloads via Content-Length and chunked stream counting."""

    async def dispatch(self, request: Request, call_next):
        if request.method in ("POST", "PUT", "PATCH"):
            limit = (
                MAX_WEBHOOK_BODY_BYTES
                if request.url.path.startswith("/webhooks/")
                else MAX_API_BODY_BYTES
            )

            content_length = request.headers.get("content-length")
            if content_length is not None:
                try:
                    if int(content_length) > limit:
                        return JSONResponse(
                            status_code=413,
                            content={"detail": f"Payload exceeds {limit} byte limit"},
                        )
                except ValueError:
                    return JSONResponse(
                        status_code=400,
                        content={"detail": "Invalid Content-Length header"},
                    )

            body = await request.body()
            if len(body) > limit:
                return JSONResponse(
                    status_code=413,
                    content={"detail": f"Payload exceeds {limit} byte limit"},
                )

        return await call_next(request)


def get_real_client_ip(request: Request) -> str:
    """Resolves end-client IP when running behind trusted Nginx/Render proxies."""
    if TRUST_PROXY_HEADERS:
        forwarded_for = request.headers.get("x-forwarded-for")
        if forwarded_for:
            first_ip = forwarded_for.split(",")[0].strip()
            if first_ip:
                return first_ip
    return request.client.host if request.client else "unknown"


def require_operator_auth(
    request: Request,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> str:
    """Constant-time X-API-Key check + per-IP sliding-window rate limiter."""
    if not OPERATOR_API_KEY:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Server misconfigured: ESCROW_API_KEY not set",
        )

    if not x_api_key or not hmac.compare_digest(x_api_key, OPERATOR_API_KEY):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-API-Key",
        )

    client_ip = get_real_client_ip(request)
    now = time.monotonic()
    cutoff = now - RATE_LIMIT_WINDOW_SECONDS
    bucket = _request_buckets[client_ip]

    while bucket and bucket[0] < cutoff:
        bucket.popleft()

    if len(bucket) >= RATE_LIMIT_REQUESTS:
        retry_after = max(1, int(RATE_LIMIT_WINDOW_SECONDS - (now - bucket[0])))
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded",
            headers={"Retry-After": str(retry_after)},
        )

    bucket.append(now)
    return client_ip


def require_webhook_secret(
    x_webhook_secret: str | None = Header(default=None, alias="X-Webhook-Secret"),
) -> None:
    """Constant-time shared secret verification for incoming FireFly webhooks."""
    if not WEBHOOK_SECRET:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Server misconfigured: FIREFLY_WEBHOOK_SECRET not set",
        )

    if not x_webhook_secret or not hmac.compare_digest(x_webhook_secret, WEBHOOK_SECRET):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid webhook secret",
        )


# --- SQLite Persistence & Double-Entry Split Schema ---
def init_db() -> None:
    with closing(sqlite3.connect(DB_PATH)) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS escrows (
                escrow_id TEXT PRIMARY KEY,
                arbiter TEXT NOT NULL,
                amount TEXT NOT NULL,
                splits_json TEXT NOT NULL,
                status TEXT NOT NULL,
                last_tx_hash TEXT,
                error_detail TEXT,
                updated_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS escrow_payout_lines (
                escrow_id TEXT NOT NULL,
                recipient TEXT NOT NULL,
                bps INTEGER NOT NULL,
                paid_amount TEXT NOT NULL,
                tx_hash TEXT,
                settled_at TEXT NOT NULL,
                PRIMARY KEY (escrow_id, recipient)
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS webhook_dead_letters (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT,
                raw_payload TEXT NOT NULL,
                error_message TEXT NOT NULL,
                retry_count INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'PENDING_RETRY',
                created_at TEXT NOT NULL
            )
        """)
        conn.commit()


# --- Event Reconciliation & Recovery Engine ---
def apply_blockchain_event(bc_event: dict) -> tuple[str | None, str | None]:
    """Idempotently advances escrow state and records SplitPaid disbursement lines."""
    event_name = bc_event.get("name")
    output = bc_event.get("output", {})
    escrow_id = output.get("escrowId")
    tx_hash = bc_event.get("protocolId")

    valid_events = ("EscrowLocked", "SplitPaid", "EscrowReleased", "EscrowRefunded")
    if not escrow_id or event_name not in valid_events:
        return event_name, escrow_id

    with closing(sqlite3.connect(DB_PATH)) as conn:
        conn.execute("BEGIN IMMEDIATE")
        if event_name == "EscrowLocked":
            conn.execute(
                """
                UPDATE escrows
                SET status = 'LOCKED', last_tx_hash = ?, updated_at = ?
                WHERE escrow_id = ? AND status = 'LOCK_PENDING'
                """,
                (tx_hash, now_iso(), escrow_id),
            )
        elif event_name == "SplitPaid":
            recipient = output.get("recipient")
            bps = int(output.get("bps", 0))
            paid_amount = str(output.get("paidAmount", "0"))
            if recipient:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO escrow_payout_lines
                        (escrow_id, recipient, bps, paid_amount, tx_hash, settled_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (escrow_id, recipient, bps, paid_amount, tx_hash, now_iso()),
                )
        elif event_name == "EscrowReleased":
            conn.execute(
                """
                UPDATE escrows
                SET status = 'RELEASED', last_tx_hash = ?, updated_at = ?
                WHERE escrow_id = ? AND status IN ('LOCKED', 'RELEASE_PENDING')
                """,
                (tx_hash, now_iso(), escrow_id),
            )
        elif event_name == "EscrowRefunded":
            conn.execute(
                """
                UPDATE escrows
                SET status = 'REFUNDED', last_tx_hash = ?, updated_at = ?
                WHERE escrow_id = ? AND status IN ('LOCKED', 'REFUND_PENDING')
                """,
                (tx_hash, now_iso(), escrow_id),
            )
        conn.commit()

    return event_name, escrow_id


async def reconcile_pending_escrows() -> dict:
    """Sweeps escrows stuck in *_PENDING against FireFly's indexed events and operations."""
    with closing(sqlite3.connect(DB_PATH)) as conn:
        pending_rows = conn.execute(
            "SELECT escrow_id, status FROM escrows WHERE status LIKE '%_PENDING'"
        ).fetchall()

    if not pending_rows:
        return {"checked": 0, "reconciled": 0}

    reconciled_count = 0
    async with httpx.AsyncClient(timeout=15.0) as client:
        ev_resp = await client.get(
            f"{FIREFLY_API}/blockchainevents",
            params={"topic": "escrow-lifecycle", "limit": 200},
        )
        ev_resp.raise_for_status()
        events_by_escrow: dict[str, list[dict]] = {}
        for ev in ev_resp.json():
            eid = ev.get("output", {}).get("escrowId")
            if eid:
                events_by_escrow.setdefault(eid, []).append(ev)

        for escrow_id, current_status in pending_rows:
            matched_events = events_by_escrow.get(escrow_id, [])
            if matched_events:
                for ev in reversed(matched_events):
                    apply_blockchain_event(ev)
                reconciled_count += 1
                continue

            op_prefix = "lock-" if current_status == "LOCK_PENDING" else "release-"
            op_resp = await client.get(
                f"{FIREFLY_API}/operations",
                params={"input.idempotencyKey": f"{op_prefix}{escrow_id}", "limit": 1},
            )
            if op_resp.status_code == 200 and op_resp.json():
                op = op_resp.json()[0]
                if op.get("status") == "Failed":
                    with closing(sqlite3.connect(DB_PATH)) as conn:
                        conn.execute(
                            """
                            UPDATE escrows
                            SET status = 'FAILED', error_detail = ?, updated_at = ?
                            WHERE escrow_id = ?
                            """,
                            (op.get("error", "Operation failed on-chain"), now_iso(), escrow_id),
                        )
                        conn.commit()
                    reconciled_count += 1

    return {"checked": len(pending_rows), "reconciled": reconciled_count}


async def process_webhook_envelope(event: dict) -> dict:
    if event.get("type") != "blockchain_event_received":
        return {"ignored": True}

    event_id = event.get("reference")
    async with httpx.AsyncClient(timeout=10.0) as client:
        ev_resp = await client.get(f"{FIREFLY_API}/blockchainevents/{event_id}")
        ev_resp.raise_for_status()
        bc_event = ev_resp.json()

    event_name, escrow_id = apply_blockchain_event(bc_event)
    return {"received": True, "event": event_name, "escrow_id": escrow_id}


async def replay_dead_letters() -> dict:
    """Replays failed webhook payloads stored in webhook_dead_letters."""
    with closing(sqlite3.connect(DB_PATH)) as conn:
        dlq_rows = conn.execute(
            """
            SELECT id, raw_payload, retry_count
            FROM webhook_dead_letters
            WHERE status = 'PENDING_RETRY' AND retry_count < ?
            ORDER BY id ASC
            LIMIT 50
            """,
            (MAX_DLQ_RETRIES,),
        ).fetchall()

    if not dlq_rows:
        return {"checked": 0, "replayed": 0}

    replayed = 0
    for dlq_id, raw_payload, retry_count in dlq_rows:
        try:
            await process_webhook_envelope(json.loads(raw_payload))
            with closing(sqlite3.connect(DB_PATH)) as conn:
                conn.execute(
                    "UPDATE webhook_dead_letters SET status = 'RESOLVED' WHERE id = ?",
                    (dlq_id,),
                )
                conn.commit()
            replayed += 1
        except Exception as exc:
            next_retries = retry_count + 1
            next_status = (
                "DEAD_LETTER_EXHAUSTED" if next_retries >= MAX_DLQ_RETRIES else "PENDING_RETRY"
            )
            with closing(sqlite3.connect(DB_PATH)) as conn:
                conn.execute(
                    """
                    UPDATE webhook_dead_letters
                    SET retry_count = ?, status = ?, error_message = ?
                    WHERE id = ?
                    """,
                    (next_retries, next_status, str(exc), dlq_id),
                )
                conn.commit()

    return {"checked": len(dlq_rows), "replayed": replayed}


async def run_full_reconciliation() -> dict:
    if reconcile_lock.locked():
        return {"skipped": True, "reason": "Reconciliation already in progress"}

    async with reconcile_lock:
        reconcile_state["last_run_at"] = now_iso()
        reconcile_state["total_cycles"] += 1
        try:
            sweep_stats = await reconcile_pending_escrows()
            dlq_stats = await replay_dead_letters()
            result = {"pending_sweep": sweep_stats, "dead_letters": dlq_stats}

            reconcile_state["last_success_at"] = now_iso()
            reconcile_state["last_error"] = None
            reconcile_state["last_stats"] = result
            return result
        except Exception as exc:
            reconcile_state["last_error"] = str(exc)
            raise


async def background_reconcile_loop(stop_event: asyncio.Event) -> None:
    while not stop_event.is_set():
        try:
            stats = await run_full_reconciliation()
            if (
                stats.get("pending_sweep", {}).get("reconciled", 0) > 0
                or stats.get("dead_letters", {}).get("replayed", 0) > 0
            ):
                logger.info("Background reconciliation updated records: %s", stats)
        except Exception as exc:
            logger.warning("Background reconciliation cycle failed: %s", exc)

        try:
            await asyncio.wait_for(stop_event.wait(), timeout=RECONCILE_INTERVAL_SECONDS)
        except asyncio.TimeoutError:
            continue


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    stop_event = asyncio.Event()
    reconcile_task = asyncio.create_task(background_reconcile_loop(stop_event))
    logger.info("Escrow worker started (reconcile_interval=%ss)", RECONCILE_INTERVAL_SECONDS)
    try:
        yield
    finally:
        stop_event.set()
        await reconcile_task
        logger.info("Escrow worker shut down cleanly.")


app = FastAPI(title="FireFly Escrow Settlement Worker", lifespan=lifespan)
app.add_middleware(BodySizeLimitMiddleware)


# --- Request Schemas ---
class SplitInput(BaseModel):
    account: str = Field(..., pattern=r"^0x[a-fA-F0-9]{40}$")
    bps: int = Field(..., gt=0, le=10000)


class LockRequest(BaseModel):
    escrow_id: str = Field(..., min_length=1, max_length=128)
    arbiter: str = Field(..., pattern=r"^0x[a-fA-F0-9]{40}$")
    amount: str = Field(..., pattern=r"^[1-9][0-9]*$")
    splits: list[SplitInput] = Field(..., min_length=1, max_length=10)
    payer_signing_key: str | None = None

    @model_validator(mode="after")
    def validate_bps_sum(self):
        total_bps = sum(s.bps for s in self.splits)
        if total_bps != 10_000:
            raise ValueError(f"Split bps must sum to 10000 (got {total_bps})")
        return self


class ReleaseRequest(BaseModel):
    escrow_id: str = Field(..., min_length=1, max_length=128)
    signer_key: str | None = None


# --- Operator & Admin Endpoints ---
@app.post("/escrows/lock", status_code=202, dependencies=[Depends(require_operator_auth)])
async def lock_escrow(req: LockRequest):
    splits_serialized = [{"account": s.account, "bps": str(s.bps)} for s in req.splits]

    with closing(sqlite3.connect(DB_PATH)) as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT status FROM escrows WHERE escrow_id = ?", (req.escrow_id,)
        ).fetchone()
        if row:
            return {"escrow_id": req.escrow_id, "status": row[0]}

        conn.execute(
            """
            INSERT INTO escrows (escrow_id, arbiter, amount, splits_json, status, updated_at)
            VALUES (?, ?, ?, ?, 'LOCK_PENDING', ?)
            """,
            (req.escrow_id, req.arbiter, req.amount, json.dumps(splits_serialized), now_iso()),
        )
        conn.commit()

    payload = {
        "input": {
            "escrowId": req.escrow_id,
            "arbiter": req.arbiter,
            "amount": req.amount,
            "splits": splits_serialized,
        },
        "options": {"idempotencyKey": f"lock-{req.escrow_id}"},
    }
    if req.payer_signing_key:
        payload["key"] = req.payer_signing_key

    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.post(f"{ESCROW_API}/invoke/lockEscrow", json=payload)
        if resp.status_code >= 400:
            raise HTTPException(status_code=502, detail=resp.text)

    return {"escrow_id": req.escrow_id, "status": "LOCK_PENDING"}


@app.post("/escrows/release", status_code=202, dependencies=[Depends(require_operator_auth)])
async def release_escrow(req: ReleaseRequest):
    with closing(sqlite3.connect(DB_PATH)) as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT status FROM escrows WHERE escrow_id = ?", (req.escrow_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Escrow not found")
        if row[0] != "LOCKED":
            return {"escrow_id": req.escrow_id, "status": row[0]}

        conn.execute(
            "UPDATE escrows SET status = 'RELEASE_PENDING', updated_at = ? WHERE escrow_id = ?",
            (now_iso(), req.escrow_id),
        )
        conn.commit()

    payload = {
        "input": {"escrowId": req.escrow_id},
        "options": {"idempotencyKey": f"release-{req.escrow_id}"},
    }
    if req.signer_key:
        payload["key"] = req.signer_key

    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.post(f"{ESCROW_API}/invoke/releaseEscrow", json=payload)
        if resp.status_code >= 400:
            raise HTTPException(status_code=502, detail=resp.text)

    return {"escrow_id": req.escrow_id, "status": "RELEASE_PENDING"}


@app.get("/escrows/{escrow_id}", dependencies=[Depends(require_operator_auth)])
async def get_escrow_details(escrow_id: str):
    with closing(sqlite3.connect(DB_PATH)) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM escrows WHERE escrow_id = ?", (escrow_id,)
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Escrow not found")

        lines = conn.execute(
            """
            SELECT recipient, bps, paid_amount, tx_hash, settled_at
            FROM escrow_payout_lines
            WHERE escrow_id = ?
            """,
            (escrow_id,),
        ).fetchall()

    data = dict(row)
    data["splits"] = json.loads(data.pop("splits_json"))
    data["settled_payout_lines"] = [dict(line) for line in lines]
    return data


@app.post("/admin/reconcile", dependencies=[Depends(require_operator_auth)])
async def trigger_reconciliation():
    return await run_full_reconciliation()


@app.get("/status", dependencies=[Depends(require_operator_auth)])
async def get_worker_status():
    with closing(sqlite3.connect(DB_PATH)) as conn:
        escrow_rows = conn.execute(
            "SELECT status, COUNT(*) FROM escrows GROUP BY status"
        ).fetchall()
        escrow_counts = {st: cnt for st, cnt in escrow_rows}

        dlq_rows = conn.execute(
            "SELECT status, COUNT(*) FROM webhook_dead_letters GROUP BY status"
        ).fetchall()
        dlq_counts = {st: cnt for st, cnt in dlq_rows}

    pending_escrows = sum(
        cnt for st, cnt in escrow_counts.items() if st.endswith("_PENDING")
    )
    dlq_pending = dlq_counts.get("PENDING_RETRY", 0)
    dlq_exhausted = dlq_counts.get("DEAD_LETTER_EXHAUSTED", 0)

    firefly_reachable = False
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            ff_resp = await client.get(f"{FIREFLY_API}/status")
            firefly_reachable = ff_resp.status_code == 200
    except Exception:
        firefly_reachable = False

    loop_stale = True
    if reconcile_state["last_success_at"]:
        last_ok = datetime.fromisoformat(reconcile_state["last_success_at"])
        age_seconds = (datetime.now(timezone.utc) - last_ok).total_seconds()
        loop_stale = age_seconds > (RECONCILE_INTERVAL_SECONDS * 2.5)

    healthy = firefly_reachable and not loop_stale and dlq_exhausted == 0

    payload = {
        "status": "healthy" if healthy else "degraded",
        "timestamp": now_iso(),
        "firefly": {"api_url": FIREFLY_API, "reachable": firefly_reachable},
        "escrows": {"pending_total": pending_escrows, "by_status": escrow_counts},
        "dead_letter_queue": {
            "depth_pending_retry": dlq_pending,
            "exhausted_total": dlq_exhausted,
            "by_status": dlq_counts,
        },
        "reconciliation": {
            "interval_seconds": RECONCILE_INTERVAL_SECONDS,
            "in_progress": reconcile_lock.locked(),
            "stale": loop_stale,
            **reconcile_state,
        },
    }
    return JSONResponse(status_code=200 if healthy else 503, content=payload)


# --- FireFly Webhook Ingestion ---
@app.post("/webhooks/firefly", dependencies=[Depends(require_webhook_secret)])
async def firefly_webhook(request: Request):
    raw_body = await request.body()
    event = json.loads(raw_body)
    try:
        return await process_webhook_envelope(event)
    except Exception as exc:
        logger.error("Webhook failed, routing to dead-letter table: %s", exc)
        with closing(sqlite3.connect(DB_PATH)) as conn:
            conn.execute(
                """
                INSERT INTO webhook_dead_letters (event_id, raw_payload, error_message, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (event.get("reference"), raw_body.decode("utf-8"), str(exc), now_iso()),
            )
            conn.commit()
        return {"received": False, "queued_for_retry": True}

@app.get("/healthz", include_in_schema=False)
async def liveness_check():
    """Lightweight unauthenticated probe for Render load-balancer health checks."""
    try:
        with closing(sqlite3.connect(DB_PATH)) as conn:
            conn.execute("SELECT 1").fetchone()
        return {"ok": True}
    except Exception as exc:
        return JSONResponse(status_code=503, content={"ok": False, "detail": str(exc)})
