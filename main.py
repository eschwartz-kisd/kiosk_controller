import base64
import hashlib
import hmac
import json
import os
import time
from typing import Any, Dict, Optional

from fastapi import FastAPI, Header, HTTPException, Request, Response
from pydantic import BaseModel
from twilio.request_validator import RequestValidator
from twilio.rest import Client
from twilio.twiml.voice_response import VoiceResponse

app = FastAPI(title="Kiosk Caller")

# ---------------------------
# Config (Render Environment Variables)
# ---------------------------

TWILIO_ACCOUNT_SID = os.environ.get("TWILIO_ACCOUNT_SID", "")
TWILIO_AUTH_TOKEN = os.environ.get("TWILIO_AUTH_TOKEN", "")
TWILIO_FROM_NUMBER = os.environ.get("TWILIO_FROM_NUMBER", "")
TWILIO_TO_NUMBER = os.environ.get("TWILIO_TO_NUMBER", "")

# Your Render public base URL, e.g. "https://kiosk-caller.onrender.com"
PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "").rstrip("/")

# JSON map of kiosk_id -> secret
# Example:
# {"front-office-01":"supersecret1","front-office-02":"supersecret2"}
KIOSK_KEYS_JSON = os.environ.get("KIOSK_KEYS_JSON", "{}")
try:
    KIOSK_KEYS: Dict[str, str] = json.loads(KIOSK_KEYS_JSON)
except json.JSONDecodeError:
    KIOSK_KEYS = {}

# Optional: verify Twilio signatures on /twiml/checkin
VERIFY_TWILIO_SIGNATURES = os.environ.get("VERIFY_TWILIO_SIGNATURES", "true").lower() == "true"

# Request validity window for kiosk auth (seconds)
MAX_SKEW_SECONDS = int(os.environ.get("MAX_SKEW_SECONDS", "60"))

# Simple per-kiosk rate limit (server-side)
# Note: in-memory, so if you run multiple instances you’ll want Redis.
MIN_SECONDS_BETWEEN_CALLS = float(os.environ.get("MIN_SECONDS_BETWEEN_CALLS", "20"))
_last_call_time_by_kiosk: Dict[str, float] = {}


# ---------------------------
# Models
# ---------------------------

class StartCallBody(BaseModel):
    kiosk_id: str
    # Optional overrides (leave None to use env defaults)
    to_number: Optional[str] = None


# ---------------------------
# Helpers: kiosk HMAC auth
# ---------------------------

def _constant_time_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))

def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("utf-8").rstrip("=")

async def verify_kiosk_hmac(
    request: Request,
    kiosk_id: str,
    x_kiosk_timestamp: str,
    x_kiosk_signature: str
) -> None:
    secret = KIOSK_KEYS.get(kiosk_id)
    if not secret:
        raise HTTPException(status_code=401, detail="Unknown kiosk_id")

    try:
        ts = int(x_kiosk_timestamp)
    except Exception:
        raise HTTPException(status_code=401, detail="Bad kiosk timestamp")

    now = int(time.time())
    if abs(now - ts) > MAX_SKEW_SECONDS:
        raise HTTPException(status_code=401, detail="Stale request")

    body_bytes = await request.body()
    msg = f"{kiosk_id}.{ts}.".encode("utf-8") + body_bytes

    digest = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).digest()
    expected = _b64url(digest)

    if not _constant_time_eq(expected, x_kiosk_signature):
        raise HTTPException(status_code=401, detail="Bad signature")


def rate_limit(kiosk_id: str) -> None:
    now = time.time()
    last = _last_call_time_by_kiosk.get(kiosk_id, 0.0)
    if (now - last) < MIN_SECONDS_BETWEEN_CALLS:
        remaining = MIN_SECONDS_BETWEEN_CALLS - (now - last)
        raise HTTPException(status_code=429, detail=f"Rate limited. Try again in {remaining:.1f}s")
    _last_call_time_by_kiosk[kiosk_id] = now


# ---------------------------
# Endpoint: start call
# ---------------------------

@app.post("/api/start-checkin-call")
async def start_checkin_call(
    body: StartCallBody,
    request: Request,
    x_kiosk_timestamp: str = Header(...),
    x_kiosk_signature: str = Header(...),
):
    # Authenticate kiosk request
    await verify_kiosk_hmac(
        request=request,
        kiosk_id=body.kiosk_id,
        x_kiosk_timestamp=x_kiosk_timestamp,
        x_kiosk_signature=x_kiosk_signature,
    )

    # Server-side rate limiting (don’t rely only on the EXE)
    rate_limit(body.kiosk_id)

    if not (TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN and TWILIO_FROM_NUMBER and TWILIO_TO_NUMBER and PUBLIC_BASE_URL):
        raise HTTPException(status_code=500, detail="Server not configured")

    to_number = body.to_number or TWILIO_TO_NUMBER

    # Twilio reads TwiML from this URL to know what to do :contentReference[oaicite:2]{index=2}
    twiml_url = f"{PUBLIC_BASE_URL}/twiml/checkin"

    client = Client(TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN)
    call = client.calls.create(
        to=to_number,
        from_=TWILIO_FROM_NUMBER,
        url=twiml_url,
        method="POST",
    )

    return {"ok": True, "call_sid": call.sid}


# ---------------------------
# Endpoint: TwiML webhook (Twilio -> your server)
# ---------------------------

@app.post("/twiml/checkin")
async def twiml_checkin(request: Request, x_twilio_signature: Optional[str] = Header(None)):
    # Verify Twilio signature (recommended) :contentReference[oaicite:3]{index=3}
    if VERIFY_TWILIO_SIGNATURES:
        if not x_twilio_signature:
            raise HTTPException(status_code=403, detail="Missing Twilio signature")

        # Twilio signature validation depends on the exact URL Twilio requested.
        # Use your PUBLIC_BASE_URL (not request.url from proxy) to avoid mismatch issues.
        url = f"{PUBLIC_BASE_URL}/twiml/checkin"

        form = {}
        # Twilio usually sends application/x-www-form-urlencoded
        try:
            form = dict(await request.form())
        except Exception:
            # If it isn't a form, leave empty; signature validation may fail if unexpected.
            form = {}

        validator = RequestValidator(TWILIO_AUTH_TOKEN)
        if not validator.validate(url, form, x_twilio_signature):
            raise HTTPException(status_code=403, detail="Invalid Twilio signature")

    vr = VoiceResponse()
    vr.say("Check in started. Please wait for assistance.", voice="alice")
    # Optional: dial/forward to another number, queue, etc.
    # vr.dial("+1XXXXXXXXXX")

    xml = str(vr)
    return Response(content=xml, media_type="text/xml")
