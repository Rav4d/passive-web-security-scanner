import asyncio

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

from checks import (
    check_cookies,
    check_exposed_files,
    check_https,
    check_info_leaks,
    check_security_headers,
    check_ssl_certificate,
    scores,
)
from safety import is_safe_url

app = FastAPI(title="Passive Web Security Scanner")

limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173", "http://127.0.0.1:5173",
        "http://localhost:5174", "http://127.0.0.1:5174",
        "http://localhost:5175", "http://127.0.0.1:5175",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class ScanRequest(BaseModel):
    """Request payload for scanning a target website."""

    url: str


class UnsafeTargetError(Exception):
    """Raised when a request would go to an address we refuse to scan."""


async def block_unsafe_requests(request: httpx.Request) -> None:
    """Runs before every outgoing request, including redirects."""
    # is_safe_url does a blocking DNS lookup, so run it in a worker thread.
    safe = await asyncio.to_thread(is_safe_url, str(request.url))
    if not safe:
        raise UnsafeTargetError(str(request.url))


def normalize_url(raw_url: str) -> str:
    """Ensure the target URL includes a scheme so httpx can request it."""
    cleaned = raw_url.strip()
    if not cleaned:
        raise HTTPException(status_code=400, detail="URL cannot be empty.")
    if not cleaned.startswith(("http://", "https://")):
        return f"https://{cleaned}"
    return cleaned


async def collect_findings(client: httpx.AsyncClient, response: httpx.Response) -> list[dict]:
    """Run all passive security checks and return the combined findings list."""
    findings = check_security_headers(response.headers)
    findings.append(check_https(response.url))
    findings.append(check_cookies(response.headers))
    findings.append(check_info_leaks(response.headers))
    # Pass the existing client so exposed-file checks reuse the connection pool.
    findings.append(await check_exposed_files(client, response.url))
    findings.append(check_ssl_certificate(response.url))
    return findings


@app.get("/")
def home() -> dict:
    """Health check endpoint confirming the scanner API is running."""
    return {"message": "Scanner is running"}


@app.post("/scan")
@limiter.limit("10/minute")
async def scan(request: Request, payload: ScanRequest) -> dict:
    """Passively scan a target URL and return a score, grade, and findings."""
    target_url = normalize_url(payload.url)

    try:
        async with httpx.AsyncClient(
            timeout=10,
            follow_redirects=True,
            max_redirects=5,
            event_hooks={"request": [block_unsafe_requests]},
        ) as client:
            response = await client.get(target_url)
            findings = await collect_findings(client, response)
    except UnsafeTargetError:
        raise HTTPException(
            status_code=400,
            detail="That address can't be scanned.",
        )
    except httpx.RequestError as exc:
        raise HTTPException(
            status_code=400,
            detail=f"Could not reach that website: {exc}",
        ) from exc

    result = scores(findings)

    return {
        "url": str(response.url),
        "status_code": response.status_code,
        "score": result["score"],
        "grade": result["grade"],
        "findings": findings,
    }