from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Header, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

GHIDRA_HOME = Path(os.getenv("GHIDRA_HOME", "/opt/ghidra/current"))
ANALYZE_HEADLESS = GHIDRA_HOME / "support" / "analyzeHeadless"
SCRIPT_DIR = Path(__file__).parent / "scripts"
JOB_ROOT = Path(os.getenv("JOB_ROOT", "/tmp/ghidra-jobs"))
MAX_UPLOAD_BYTES = int(os.getenv("MAX_UPLOAD_BYTES", str(64 * 1024 * 1024)))
MAX_QUEUED_JOBS = int(os.getenv("MAX_QUEUED_JOBS", "4"))
MAX_UPLOADS_PER_HOUR = int(os.getenv("MAX_UPLOADS_PER_HOUR", "10"))
ANALYSIS_TIMEOUT = int(os.getenv("ANALYSIS_TIMEOUT_SECONDS", "180"))
JOB_RETENTION = int(os.getenv("JOB_RETENTION_SECONDS", "3600"))
API_KEY = os.getenv("API_KEY", "")
TOKEN_SECRET = os.getenv("TOKEN_SECRET", "")
CORS_ORIGINS = [x.strip() for x in os.getenv("CORS_ORIGINS", "http://localhost:3000").split(",") if x.strip()]

logger = logging.getLogger("ghidra.analysis")

app = FastAPI(title="Ghidra Headless Analysis API", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Content-Type", "X-API-Key", "Authorization"],
)

_jobs: dict[str, dict[str, Any]] = {}
_lock = threading.Lock()
_used_upload_nonces: dict[str, int] = {}
_upload_attempts: dict[str, list[float]] = {}
_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="ghidra-analysis")


class JobAccepted(BaseModel):
    id: str
    status: str


def _b64url_decode(value: str) -> bytes:
    if not value or len(value) > 4096 or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("Invalid base64url value.")
    padded = value + ("=" * (-len(value) % 4))
    return base64.b64decode(padded, altchars=b"-_", validate=True)


def _authorized(key: str | None, scope: str | None = None) -> bool:
    if API_KEY and key and hmac.compare_digest(API_KEY, key):
        return True
    if not TOKEN_SECRET or not key or not key.startswith("Bearer "):
        return False
    token = key[7:]
    parts = token.split(".")
    if len(parts) != 2:
        return False
    payload_part, signature_part = parts
    try:
        expected = hmac.new(TOKEN_SECRET.encode("utf-8"), payload_part.encode("ascii"), hashlib.sha256).digest()
        if not hmac.compare_digest(expected, _b64url_decode(signature_part)):
            return False
        payload = json.loads(_b64url_decode(payload_part))
        now = int(time.time())
        expiry = int(payload.get("exp", 0))
        nonce = str(payload.get("nonce", ""))
        if expiry <= now or expiry > now + 300 or not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", nonce):
            return False
        if scope is None or payload.get("scope") != scope:
            return False
        if scope == "upload":
            with _lock:
                for old_nonce, old_expiry in list(_used_upload_nonces.items()):
                    if old_expiry < now:
                        _used_upload_nonces.pop(old_nonce, None)
                if nonce in _used_upload_nonces:
                    return False
                _used_upload_nonces[nonce] = expiry
        return True
    except (ValueError, TypeError, json.JSONDecodeError, binascii.Error, UnicodeError):
        return False


def _require_auth(key: str | None, scope: str | None = None) -> None:
    if not _authorized(key, scope):
        raise HTTPException(status_code=401, detail="A valid API key or scoped token is required.")


def _check_upload_rate(client_ip: str) -> None:
    now = time.time()
    cutoff = now - 3600
    with _lock:
        for known_ip, known_attempts in list(_upload_attempts.items()):
            valid = [stamp for stamp in known_attempts if stamp > cutoff]
            if valid:
                _upload_attempts[known_ip] = valid
            else:
                _upload_attempts.pop(known_ip, None)
        attempts = _upload_attempts.get(client_ip, [])
        if len(attempts) >= MAX_UPLOADS_PER_HOUR:
            raise HTTPException(status_code=429, detail="Upload rate limit reached. Try again later.")
        attempts.append(now)
        _upload_attempts[client_ip] = attempts


def _clean_name(filename: str | None) -> str:
    name = Path(filename or "sample.bin").name
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name).strip("._")
    return name[:96] or "sample.bin"


def _cleanup_expired() -> None:
    cutoff = time.time() - JOB_RETENTION
    with _lock:
        expired = [
            job_id for job_id, job in _jobs.items()
            if job["updated_at"] < cutoff and job["status"] in {"completed", "failed"}
        ]
        for job_id in expired:
            _jobs.pop(job_id, None)
        terminal = sorted(
            ((job["updated_at"], job_id) for job_id, job in _jobs.items()
             if job["status"] in {"completed", "failed"}),
            reverse=True,
        )
        for _, job_id in terminal[8:]:
            _jobs.pop(job_id, None)


def _run_analysis(job_id: str, original_name: str, payload: bytes) -> None:
    workdir = Path(tempfile.mkdtemp(prefix=f"{job_id}-", dir=JOB_ROOT))
    try:
        input_dir = workdir / "input"
        project_dir = workdir / "project"
        input_dir.mkdir()
        project_dir.mkdir()
        sample = input_dir / _clean_name(original_name)
        output = workdir / "analysis.json"
        sample.write_bytes(payload)
        project_name = "Analysis_" + job_id.replace("-", "")[:16]
        command = [
            str(ANALYZE_HEADLESS), str(project_dir), project_name,
            "-import", str(sample),
            "-scriptPath", str(SCRIPT_DIR),
            "-postScript", "WebAnalysisExport.java", str(output),
            "-analysisTimeoutPerFile", str(ANALYSIS_TIMEOUT),
            "-max-cpu", "2",
            "-deleteProject",
        ]
        env = os.environ.copy()
        env["GHIDRA_HEADLESS_MAXMEM"] = os.getenv("GHIDRA_MAXMEM", "2G")
        env["JAVA_TOOL_OPTIONS"] = (env.get("JAVA_TOOL_OPTIONS", "") + " -Djava.awt.headless=true").strip()
        with _lock:
            if job_id not in _jobs:
                return
            _jobs[job_id].update(status="running", updated_at=time.time())
        log_path = workdir / "ghidra.log"
        with log_path.open("wb") as log_file:
            completed = subprocess.run(
                command, cwd=workdir, env=env,
                stdout=log_file, stderr=subprocess.STDOUT,
                timeout=ANALYSIS_TIMEOUT + 120, check=False,
            )
        log_tail = log_path.read_bytes()[-12000:].decode("utf-8", errors="replace")
        if completed.returncode != 0:
            if os.getenv("GHIDRA_DEBUG_LOGS") == "1":
                logger.error("Ghidra job %s exited %s. Diagnostic tail:\n%s", job_id, completed.returncode, log_tail[-8000:])
            raise RuntimeError("Ghidra analysis process failed.")
        if not output.is_file():
            diagnostic = ""
            if os.getenv("GHIDRA_DEBUG_LOGS") == "1":
                diagnostic = "\nHeadless log tail:\n" + log_tail[-8000:]
            if diagnostic:
                logger.error("Ghidra job %s produced no result. %s", job_id, diagnostic)
            raise RuntimeError("Ghidra completed without producing its structured result.")
        if output.stat().st_size > 16 * 1024 * 1024:
            raise RuntimeError("Analysis result exceeded the 16 MiB response limit.")
        result = json.loads(output.read_text(encoding="utf-8"))
        with _lock:
            if job_id in _jobs:
                _jobs[job_id].update(
                    status="completed", result=result, updated_at=time.time(),
                )
    except subprocess.TimeoutExpired:
        with _lock:
            if job_id in _jobs:
                _jobs[job_id].update(
                    status="failed", error="Analysis exceeded the hard execution timeout.",
                    updated_at=time.time(),
                )
    except Exception:
        logger.exception("Ghidra analysis job %s failed.", job_id)
        with _lock:
            if job_id in _jobs:
                _jobs[job_id].update(
                    status="failed",
                    error="Analysis failed. The engine could not produce a valid result.",
                    updated_at=time.time(),
                )
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


@app.on_event("startup")
def startup() -> None:
    JOB_ROOT.mkdir(parents=True, exist_ok=True)
    Path(os.getenv("HOME", "/tmp/ghidra-home")).mkdir(parents=True, exist_ok=True)


@app.get("/v1/capabilities")
def capabilities(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> dict[str, Any]:
    _require_auth(x_api_key)
    return {
        "engine": "Ghidra Headless",
        "version": "12.2",
        "analysis": ["auto-analysis", "functions", "symbols", "memory-blocks", "instructions", "decompilation"],
        "limits": {
            "maxUploadBytes": MAX_UPLOAD_BYTES,
            "analysisTimeoutSeconds": ANALYSIS_TIMEOUT,
            "maxQueuedJobs": MAX_QUEUED_JOBS,
            "resultMaxBytes": 16 * 1024 * 1024,
        },
        "persistence": "ephemeral",
    }


@app.get("/health")
def health() -> dict[str, Any]:
    engine_ready = ANALYZE_HEADLESS.is_file() and os.access(ANALYZE_HEADLESS, os.X_OK)
    config_ready = bool(API_KEY) and bool(TOKEN_SECRET)
    if not engine_ready or not config_ready:
        raise HTTPException(
            status_code=503,
            detail={
                "status": "not_ready",
                "engine_ready": engine_ready,
                "api_key_configured": bool(API_KEY),
                "token_secret_configured": bool(TOKEN_SECRET),
            },
        )
    return {
        "status": "ok",
        "engine": "Ghidra Headless",
        "ghidra_installed": True,
        "api_key_configured": True,
        "token_secret_configured": True,
    }


@app.post("/v1/analyses", response_model=JobAccepted, status_code=202)
async def create_analysis(
    request: Request,
    file: UploadFile = File(...),
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> JobAccepted:
    _require_auth(x_api_key or authorization, "upload")
    _cleanup_expired()
    if not ANALYZE_HEADLESS.is_file():
        raise HTTPException(status_code=503, detail="The Ghidra engine is not installed.")
    _check_upload_rate(request.client.host if request.client else "unknown")

    with _lock:
        active = sum(job["status"] in {"queued", "running"} for job in _jobs.values())
        if active >= MAX_QUEUED_JOBS:
            raise HTTPException(status_code=429, detail="Analysis queue is full. Try again later.")

    payload = bytearray()
    while True:
        chunk = await file.read(1024 * 1024)
        if not chunk:
            break
        payload.extend(chunk)
        if len(payload) > MAX_UPLOAD_BYTES:
            await file.close()
            raise HTTPException(
                status_code=413,
                detail=f"Upload exceeds the {MAX_UPLOAD_BYTES}-byte limit.",
            )
    await file.close()
    if not payload:
        raise HTTPException(status_code=400, detail="The uploaded file is empty.")

    job_id = str(uuid.uuid4())
    with _lock:
        active = sum(job["status"] in {"queued", "running"} for job in _jobs.values())
        if active >= MAX_QUEUED_JOBS:
            raise HTTPException(status_code=429, detail="Analysis queue is full. Try again later.")
        _jobs[job_id] = {
            "status": "queued", "created_at": time.time(), "updated_at": time.time()
        }
    try:
        _executor.submit(_run_analysis, job_id, file.filename or "sample.bin", bytes(payload))
    except RuntimeError:
        with _lock:
            _jobs.pop(job_id, None)
        raise HTTPException(status_code=503, detail="The analysis worker is unavailable. Try again later.")
    return JobAccepted(id=job_id, status="queued")


@app.get("/v1/analyses/{job_id}")
def get_analysis(
    job_id: str,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> dict[str, Any]:
    _require_auth(x_api_key or authorization, f"read:{job_id}")
    _cleanup_expired()
    try:
        uuid.UUID(job_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="Analysis job not found.")
    with _lock:
        job = _jobs.get(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Analysis job not found or expired.")
        response = {"id": job_id, "status": job["status"]}
        for key in ("result", "error"):
            if key in job:
                response[key] = job[key]
        return response


@app.delete("/v1/analyses/{job_id}", status_code=204)
def delete_analysis(
    job_id: str,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> None:
    _require_auth(x_api_key or authorization, f"delete:{job_id}")
    _cleanup_expired()
    try:
        uuid.UUID(job_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="Analysis job not found.")
    with _lock:
        job = _jobs.get(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Analysis job not found or expired.")
        if job["status"] in {"queued", "running"}:
            raise HTTPException(status_code=409, detail="An active analysis cannot be deleted yet.")
        _jobs.pop(job_id, None)
