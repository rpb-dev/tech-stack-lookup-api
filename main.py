import time
import asyncio
import re
import httpx
from fastapi import FastAPI, HTTPException, Depends, Security
from fastapi.security import APIKeyHeader
from pydantic import BaseModel, field_validator
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from starlette.requests import Request
import ipaddress
import os
from techstack import detect_tech_stack, discover_subdomains

# ── Config ────────────────────────────────────────────────────────────────────
API_KEY = os.getenv("API_KEY", "changeme")
RATE_LIMIT = os.getenv("RATE_LIMIT", "60/minute")

# Blocked IP ranges (SSRF protection — private/loopback/link-local)
BLOCKED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
]

# ── Rate limiter ──────────────────────────────────────────────────────────────
limiter = Limiter(key_func=get_remote_address)

app = FastAPI(
    title="Tech Stack Analyzer",
    description="Fingerprint the tech stack of any website via HTTP headers, HTML signals, and cookies.",
    version="2.0.0",
)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# ── Auth ──────────────────────────────────────────────────────────────────────
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=True)

def require_api_key(key: str = Security(api_key_header)):
    if key != API_KEY:
        raise HTTPException(status_code=403, detail="Invalid API key")
    return key

# ── SSRF guard ────────────────────────────────────────────────────────────────
def check_ssrf(hostname: str):
    import socket
    try:
        ip = ipaddress.ip_address(socket.gethostbyname(hostname))
        for net in BLOCKED_NETWORKS:
            if ip in net:
                raise HTTPException(status_code=400, detail=f"Blocked: {ip} is a private/internal address")
    except socket.gaierror:
        raise HTTPException(status_code=400, detail=f"Could not resolve host: {hostname}")


# ── Domain validation ─────────────────────────────────────────────────────────
DOMAIN_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$"
)


# ── Schemas ───────────────────────────────────────────────────────────────────
class AnalyzeRequest(BaseModel):
    domain: str
    timeout: float = 10.0
    max_subdomains: int = 50
    concurrency: int = 10

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, v):
        v = v.strip().lower().removeprefix("http://").removeprefix("https://").rstrip("/")
        if not DOMAIN_RE.match(v):
            raise ValueError("Invalid domain name")
        return v

    @field_validator("timeout")
    @classmethod
    def validate_timeout(cls, v):
        if not (1.0 <= v <= 30):
            raise ValueError("timeout must be between 1 and 30 seconds")
        return v

    @field_validator("max_subdomains")
    @classmethod
    def validate_max_subdomains(cls, v):
        if not (1 <= v <= 200):
            raise ValueError("max_subdomains must be between 1 and 200")
        return v

    @field_validator("concurrency")
    @classmethod
    def validate_concurrency(cls, v):
        if not (1 <= v <= 20):
            raise ValueError("concurrency must be between 1 and 20")
        return v


# ── Routes ────────────────────────────────────────────────────────────────────
@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/analyze")
@limiter.limit("10/minute")
async def analyze_domain(
    req: AnalyzeRequest,
    request: Request,
    _key: str = Depends(require_api_key),
):
    """
    Discover subdomains for a domain via Certificate Transparency logs (crt.sh),
    then fingerprint the tech stack of each live subdomain concurrently.

    - Tries HTTPS first, falls back to HTTP per subdomain.
    - Live results and unreachable targets are returned separately.
    """
    overall_start = time.perf_counter()

    # SSRF check on the root domain
    check_ssrf(req.domain)

    # 1. Discover subdomains via crt.sh CT logs
    subdomains = await discover_subdomains(req.domain, timeout=req.timeout)

    # Include the root domain; deduplicate; cap at max_subdomains
    all_targets = list(dict.fromkeys([req.domain] + subdomains))[: req.max_subdomains]

    # 2. Fingerprint each target concurrently
    sem = asyncio.Semaphore(req.concurrency)

    async def analyze_target(subdomain: str):
        async with sem:
            try:
                check_ssrf(subdomain)
            except HTTPException as e:
                return {"subdomain": subdomain, "error": e.detail}

            for scheme in ("https", "http"):
                url = f"{scheme}://{subdomain}"
                try:
                    result = await detect_tech_stack(url, timeout=req.timeout)
                    return result.dict()
                except httpx.TimeoutException:
                    return {"subdomain": subdomain, "error": "Request timed out"}
                except httpx.RequestError:
                    continue

            return {"subdomain": subdomain, "error": "Unreachable"}

    results = await asyncio.gather(*[analyze_target(t) for t in all_targets])

    live = [r for r in results if "error" not in r]
    unreachable = [r for r in results if "error" in r]

    return {
        "domain": req.domain,
        "subdomains_discovered": len(subdomains),
        "targets_checked": len(all_targets),
        "live": len(live),
        "elapsed_ms": round((time.perf_counter() - overall_start) * 1000, 2),
        "results": live,
        "unreachable": unreachable,
    }
