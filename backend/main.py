from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
import httpx
from pydantic import BaseModel

from checks import (
    check_cookies,
    check_exposed_files,
    check_https,
    check_info_leaks,
    check_security_headers,
    check_ssl_certificate,
    scores,
)

app = FastAPI(title="Passive Web Security Scanner")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:5174",
        "http://127.0.0.1:5174",
        "http://localhost:5175",
        "http://127.0.0.1:5175",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class ScanRequest(BaseModel):
    """Request payload for scanning a target website."""

    url: str


def normalize_url(raw_url: str) -> str:
    """Ensure the target URL has a valid scheme and hostname before scanning."""
    cleaned = raw_url.strip()
    if not cleaned:
        raise HTTPException(
            status_code=400,
            detail="Please enter a website address to scan.",
        )

    if any(char.isspace() for char in cleaned):
        raise HTTPException(
            status_code=400,
            detail="Website address cannot contain spaces.",
        )

    if "://" in cleaned:
        scheme, rest = cleaned.split("://", 1)
        if scheme.lower() not in ("http", "https"):
            raise HTTPException(
                status_code=400,
                detail="Only http:// and https:// website addresses are supported.",
            )
        cleaned = f"{scheme.lower()}://{rest}"
    else:
        cleaned = f"https://{cleaned}"

    parsed = httpx.URL(cleaned)
    if not parsed.host or "." not in parsed.host:
        raise HTTPException(
            status_code=400,
            detail="Please enter a valid domain name or URL (for example, example.com).",
        )

    return str(parsed)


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
async def scan(request: ScanRequest) -> dict:
    """Passively scan a target URL and return a score, grade, and findings."""
    target_url = normalize_url(request.url)

    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=True) as client:
            response = await client.get(target_url)
            findings = await collect_findings(client, response)
    except httpx.TimeoutException as exc:
        raise HTTPException(
            status_code=400,
            detail="The website took too long to respond (timed out). Please check the address and try again.",
        ) from exc
    except httpx.InvalidURL as exc:
        raise HTTPException(
            status_code=400,
            detail="That website address is not valid. Please check the formatting and try again.",
        ) from exc
    except httpx.RequestError as exc:
        raise HTTPException(
            status_code=400,
            detail="Could not reach that website. Check that the domain exists, is online, and allows normal web requests.",
        ) from exc

    result = scores(findings)

    return {
        "url": str(response.url),
        "status_code": response.status_code,
        "score": result["score"],
        "grade": result["grade"],
        "findings": findings,
    }
