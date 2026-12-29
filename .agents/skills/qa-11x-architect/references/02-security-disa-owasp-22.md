# 🔐 The 22 Canonical Security Patterns (DISA ASD STIG V6R5 + OWASP ASVS 5.0 / MASVS v2.1)

> **OUTPUT LANGUAGE & DYNAMIC MIRRORING:** Respond in **user's prompt language** (unless `AGENTS.md` fixes it); docs/commits match `README.md`/`CHANGELOG.md` (Spec 19; `.agents/**` English).

This reference provides the comprehensive compliance matrix and tactical implementation blueprints for the **22 canonical security patterns** mandated across all 11X architectures.

---

## 1. Compliance Matrix: 22 Security Controls

| # | Security Pattern Name | DISA ASD STIG V6R5 IDs | OWASP Reference | Core Mandate / Guardrail |
| :-: | :--- | :--- | :--- | :--- |
| **01** | Mass Assignment Prevention | `APSC-DV-002520` | OWASP API3:2023 | Pydantic `extra="forbid"`; separate write DTO from DB model. |
| **02** | Anti-CSWSH Origin Defense | `APSC-DV-002560` | OWASP WebSockets | Verify HTTP `Origin` header; close unauthorized with code `4403`. |
| **03** | 422 Error Sanitization in Prod | `APSC-DV-002430` | OWASP ERR-1..6 | Log validation details internally; return opaque generic error to client. |
| **04** | Strict Anti-SSRF with Pre-DNS | `APSC-DV-002520` | OWASP API7:2023 | Resolve DNS first; forbid private, loopback, link-local, and container IPs. |
| **05** | Safe Parameterized Dynamic SQL | `APSC-DV-002510` | OWASP SQLi | Use SQLAlchemy `:bind_params`; strictly allowlist dynamic column names. |
| **06** | File Upload Quotas & Anti-DoS | `APSC-DV-002485` | OWASP FM 1-5 | Enforce 10MB limit with chunked stream counting; block OOM attacks. |
| **07** | Reverse Proxy Header Integrity | `APSC-DV-002440` | OWASP SC 8-11 | Nginx must forward `X-Forwarded-For`, `X-Forwarded-Proto`, and sanitize Host. |
| **08** | Decoupled Anti-CSRF Middleware | `APSC-DV-002560` | OWASP CSRF | HMAC double-submit cookie pattern; bypass only for Bearer token auth. |
| **09** | Frontend XSS & Prototype Defense | `APSC-DV-002530` | OWASP XSS | `Object.freeze()` configs; forbid unsanitized `v-html` / `dangerouslySetInnerHTML`. |
| **10** | Refresh Token Concurrency Grace | `APSC-DV-002270` | OWASP SM 1-9 | Allow 5-second grace window for simultaneous in-flight token rotations. |
| **11** | Tenant-Isolated Idempotency Keys | `APSC-DV-002560` | OWASP API4:2023 | Key schema: `idemp:{tenant_id}:{user_id}:{key}`; return cached response. |
| **12** | Hide API Docs in Production | `APSC-DV-002430` | OWASP SC-11 | Disable `/docs`, `/redoc`, and `openapi.json` when `APP_ENV=production`. |
| **13** | Shift-Left Lockfile CVE Audit | `APSC-DV-001430` | OWASP A06:2021 | Audit dependencies (`pip-audit`, `pnpm audit`); block Critical/High. |
| **14** | Concurrent Sessions & Full Purge | `APSC-DV-000010/70/80` | OWASP SM 1-19 | Max 2 sessions; 10m/15m idle timeouts; purge local/session/IndexedDB/cache on logout. |
| **15** | Lockout & Constant-Time Auth | `APSC-DV-000290..580` | OWASP A 1-20 | 3-fail/15m lockout; dummy Argon2id hash; 15-char password; 72h temp account. |
| **16** | Unicode NFKC & Anti-Command Inj | `APSC-DV-002510..2530` | OWASP CEC/SFL-9 | Normalize to NFKC *before* validation; forbid `shell=True`; use absolute paths. |
| **17** | Anti-XXE & Magic-Bytes Validation | `APSC-DV-002390/2485` | OWASP VSD/FV | `resolve_entities=False`; JSON+HMAC; verify file magic bytes; indexed paths. |
| **18** | Immutable Audit & 75% Alert | `APSC-DV-000650..1370` | OWASP SL/SLD | Strip CR/LF; `seq_num BIGINT` + `pg_advisory_xact_lock` WORM hash-chain; 75% disk alert. |
| **19** | FIPS 140-3 & Secret Zeroization | `APSC-DV-002010..2230` | OWASP MM 1-9 | AES-256-GCM; zero memory buffers (`bytearray`); scrub credentials on export. |
| **20** | OSHP Headers & Fail-Secure Init | `APSC-DV-002310..2770` | OWASP OSHP/SC | HSTS, CSP, nosniff, DENY; drop Server headers; startup crypto self-test; fail-closed HTTP `401`/`403` & timeout reactive fallbacks (`SEC-FAIL-CLOSED-HTTP`). |
| **21** | OWASP API Top 10 & Anti-Mining | `APSC-DV-000450/460` | OWASP API 2023 | BOLA/BOPLA tenant guards; max 100/page; rate-limit datamining; 5s/64KB 3P API cap. |
| **22** | CycloneDX SBOM & Code Threat Mod | `APSC-DV-001430/3230` | OWASP SBOM | Generate signed CycloneDX SBOM; maintain `pytm` threat models; pin `.github/workflows/*.yml` actions to 40-char SHA (`SEC-CI-ACTION-REF`). |

---

## 2. Tactical Code Blueprints

### Pattern 01: Mass Assignment Prevention (Pydantic v2)
```python
from pydantic import BaseModel, ConfigDict, EmailStr

class UserCreateDTO(BaseModel):
    model_config = ConfigDict(extra="forbid")  # Rejects unexpected properties with 422
    username: str
    email: EmailStr
    password: str
```

### Pattern 02: Anti-CSWSH Origin & Sec-Fetch-Site Check (FastAPI)
```python
from fastapi import WebSocket

@app.websocket("/ws/telemetry")
async def secure_ws(websocket: WebSocket):
    origin = websocket.headers.get("origin")
    sec_fetch_site = websocket.headers.get("sec-fetch-site")
    allowed_sites = {"same-origin", "same-site", "none"}
    if not origin or origin not in settings.ALLOWED_ORIGINS or (
        sec_fetch_site is not None and sec_fetch_site not in allowed_sites
    ):
        await websocket.close(code=4403, reason="Unauthorized origin")
        return
    await websocket.accept()
```

### Pattern 04: Anti-SSRF Pre-DNS Check (Pinned IP & Zero Redirects)
```python
from dataclasses import dataclass
import ipaddress, socket
from urllib.parse import urlparse
import httpx

FORBIDDEN_HOSTS = {"localhost", "api", "postgres", "keydb", "redis"}

@dataclass(frozen=True)
class PinnedTarget:
    scheme: str
    hostname: str
    pinned_ip: str
    port: int
    path_and_query: str

def resolve_safe_outgoing_target(url_str: str) -> PinnedTarget:
    parsed = urlparse(url_str.strip())
    if parsed.scheme not in ("http", "https") or parsed.username or parsed.password:
        raise ValueError("Invalid URL scheme or embedded credentials")
    hostname = (parsed.hostname or "").rstrip(".").lower()
    if not hostname or hostname in FORBIDDEN_HOSTS:
        raise ValueError("Target host is prohibited")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    if not addr_info:
        raise ValueError("Target host could not be resolved")
    pinned_ip: str | None = None
    for _, _, _, _, sockaddr in addr_info:
        raw_ip = ipaddress.ip_address(sockaddr[0].split("%", 1)[0])
        ip = raw_ip.ipv4_mapped if isinstance(raw_ip, ipaddress.IPv6Address) and raw_ip.ipv4_mapped else raw_ip
        if not ip.is_global or ip.is_multicast or ip.is_unspecified:
            raise ValueError("Target resolves to non-global/restricted IP space")
        pinned_ip = pinned_ip or str(ip)
    assert pinned_ip is not None
    path_q = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
    return PinnedTarget(parsed.scheme, hostname, pinned_ip, port, path_q)

async def fetch_pinned_safe(url_str: str) -> httpx.Response:
    target = resolve_safe_outgoing_target(url_str)
    ip_host = f"[{target.pinned_ip}]" if ":" in target.pinned_ip else target.pinned_ip
    pinned_url = f"{target.scheme}://{ip_host}:{target.port}{target.path_and_query}"
    # Pin connection to validated IP + preserve Host/TLS SNI + disable redirects (prevents DNS rebinding TOCTOU)
    async with httpx.AsyncClient(follow_redirects=False, timeout=10.0) as client:
        return await client.get(
            pinned_url,
            headers={"Host": target.hostname},
            extensions={"sni_hostname": target.hostname},
        )
```

### Pattern 12: Hide API Docs in Production & Controlled L05 Schemathesis Fuzzing (`SEC-07`)
```python
import os
from fastapi import FastAPI

# Default False in production; enabled explicitly only in dev or ephemeral L05 Schemathesis QA container
_DOCS = os.getenv("ENABLE_OPENAPI_DOCS", "false").lower() == "true" and os.getenv("APP_ENV") != "production"

app = FastAPI(
    title="Corporate API",
    docs_url="/docs" if _DOCS else None,
    redoc_url=None,
    openapi_url="/openapi.json" if _DOCS else None,
)
```

### Pattern 14: Role Timeouts & Secure Logout Purge
```typescript
// Client-side secure logout (Vue 3 / React)
export async function executeSecureLogoff(apiLogoutUrl: string): Promise<void> {
  try {
    await fetch(apiLogoutUrl, { method: 'POST', credentials: 'include', headers: { 'Cache-Control': 'no-store' } });
  } finally {
    sessionStorage.clear();
    localStorage.clear();
    if ('indexedDB' in window && typeof indexedDB.databases === 'function') {
      const dbs = await indexedDB.databases();
      await Promise.all(
        dbs.map((db) =>
          db.name
            ? new Promise<void>((resolve) => {
                const req = indexedDB.deleteDatabase(db.name!);
                req.onsuccess = req.onerror = req.onblocked = () => resolve();
              })
            : Promise.resolve()
        )
      );
    }
    if ('caches' in window) {
      const keys = await caches.keys();
      await Promise.all(keys.map(k => caches.delete(k)));
    }
  }
}
```

### Pattern 15: Constant-Time Anti-Enumeration & Fixed-Window Lua Lockout (Non-Blocking Argon2id)
```python
import anyio
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)
DUMMY_ARGON2_HASH = ph.hash("ConstantTime_Dummy_Secret_2026!@#")
_ATOMIC_INCR_EXPIRE_LUA = (
    "local c = redis.call('INCR', KEYS[1]); "
    "if c == 1 or redis.call('TTL', KEYS[1]) == -1 then "
    "redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1])); end; return c"
)
_AUTH_ERR_MSG = "Invalid credentials or account temporarily locked."

async def verify_auth_constant_time(redis, user_record: dict | None, password: str, username: str) -> bool:
    fail_key = f"auth_fail:{username}"
    if int(await redis.get(fail_key) or 0) >= 3:
        try:
            await anyio.to_thread.run_sync(ph.verify, DUMMY_ARGON2_HASH, password)
        except VerifyMismatchError:
            pass
        raise PermissionError(_AUTH_ERR_MSG)
    target_hash = user_record["password_hash"] if user_record else DUMMY_ARGON2_HASH
    try:
        await anyio.to_thread.run_sync(ph.verify, target_hash, password)
        valid = user_record is not None
    except VerifyMismatchError:
        valid = False
    if not valid:
        await redis.eval(_ATOMIC_INCR_EXPIRE_LUA, 1, fail_key, 900)
        raise PermissionError(_AUTH_ERR_MSG)
    await redis.delete(fail_key)
    return True
```

### Pattern 16: Unicode NFKC Canonicalization
```python
import unicodedata

def canonicalize_nfkc_text(raw_value: str, max_length: int = 256) -> str:
    normalized = unicodedata.normalize("NFKC", raw_value).strip()
    if len(normalized) > max_length:
        raise ValueError("Input exceeds maximum length")
    if any(ord(c) < 32 or ord(c) == 127 for c in normalized):
        raise ValueError("Illegal control characters detected")
    return normalized
```

### Pattern 18: Deterministic WORM Audit Hash-Chain (`seq_num` + `pg_advisory_xact_lock`)
```python
# Never order hash-chained audit logs solely by created_at DESC (vulnerable to clock ties & race conditions).
# Pair a monotonic BIGINT sequence (seq_num) with pg_advisory_xact_lock and in-session hash tracking:
# Register @event.listens_for(AsyncSession.sync_session_class, "after_transaction_end") to pop("_in_tx_audit_hashes", None) on commit/rollback.
await session.execute(text("SELECT pg_advisory_xact_lock(hashtext(:k))"), {"k": f"audit:{tenant_id}"})
tx_hashes: dict[str, str] = session.sync_session.info.setdefault("_in_tx_audit_hashes", {})
prev_hash = tx_hashes.get(str(tenant_id))
if not prev_hash:
    res = await session.execute(
        select(AuditLog.record_sha256_hash)
        .where(AuditLog.tenant_id == tenant_id)
        .order_by(AuditLog.seq_num.desc())
        .limit(1)
    )
    prev_hash = res.scalar_one_or_none() or ("0" * 64)
# After computing record_sha256_hash and session.add(entry):
tx_hashes[str(tenant_id)] = record_sha256_hash
await session.flush()
```

### Pattern 19: Cryptographic Memory Zeroization
```python
from contextlib import contextmanager

@contextmanager
def ephemeral_secret_buffer(secret_bytes: bytes):
    buf = bytearray(secret_bytes)
    try:
        yield buf
    finally:
        for i in range(len(buf)):
            buf[i] = 0  # Zero out memory on exit
```

### Pattern 20: OWASP OSHP Secure Headers Middleware
```python
from starlette.middleware.base import BaseHTTPMiddleware
from fastapi import Request, Response

class OWASPSecureHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next) -> Response:
        response: Response = await call_next(request)
        response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'; upgrade-insecure-requests"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
        for header in ("Server", "X-Powered-By"):
            if header in response.headers:
                del response.headers[header]
        return response
```

### PHP 8.2–8.5 Reference Snippets (NFKC, AES-256-GCM + `sodium_memzero`, Constant-Time Argon2id)
```php
<?php

declare(strict_types=1);

// Pattern 16: Unicode NFKC Canonicalization (ext-intl)
function canonicalizeNfkcText(string $rawValue, int $maxLength = 256): string
{
    $normalized = \Normalizer::normalize($rawValue, \Normalizer::FORM_KC);
    if ($normalized === false) {
        throw new \InvalidArgumentException('Invalid UTF-8 sequence');
    }
    $trimmed = trim($normalized);
    if (mb_strlen($trimmed, 'UTF-8') > $maxLength || preg_match('/[\x00-\x1F\x7F]/u', $trimmed) === 1) {
        throw new \InvalidArgumentException('Input fails length or ASCII control character guard');
    }
    return $trimmed;
}

// Pattern 19: AES-256-GCM + Memory Secret Zeroization (ext-openssl + ext-sodium)
function encryptVaultSecret(string $plaintext, string &$rawKey32Bytes, string $aad): string
{
    try {
        $iv = random_bytes(12);
        $tag = '';
        $ciphertext = openssl_encrypt($plaintext, 'aes-256-gcm', $rawKey32Bytes, OPENSSL_RAW_DATA, $iv, $tag, $aad, 16);
        if ($ciphertext === false) {
            throw new \RuntimeException('AES-256-GCM encryption failed');
        }
        return base64_encode($iv . $tag . $ciphertext);
    } finally {
        sodium_memzero($rawKey32Bytes);
    }
}
```

### Addendum (`SEC-16` / UAT Rule #8): Multi-Step Pre-Auth & Ephemeral Challenge Continuity (`APSC-DV-000530`, `APSC-DV-002270`, `APSC-DV-002560`, OWASP ASVS 5.0 V6.2)
Multi-step unauthenticated flows (`POST /auth/login` returning `mfa_enrollment_required` / `mfa_challenge` / `password_change_required`, followed by `POST /auth/mfa/enroll`, `POST /auth/mfa/verify`, or WebAuthn ceremonies) MUST satisfy 4 compensatory controls and 1 anti-silo continuity invariant:
1. **Opaque CSPRNG Challenge (`>= 128-bit`) & Origin Guard:** Generate `challenge_id = secrets.token_urlsafe(32)` (`>= 16` raw bytes) sent only in JSON body or custom header (never URL query strings) and validate `Origin` / `Sec-Fetch-Site` on pre-auth `POST` endpoints.
2. **Atomic Single-Use Consumption (`GETDEL` / Lua) or Scoped Pre-Auth Idempotency:** Consume challenges atomically (`await redis.getdel(f"preauth:challenge:{challenge_id}")` or Lua compare-and-delete) or scope idempotency keys as `idemp:preauth:{challenge_id}:{key}` to prevent double-enrollment race conditions.
3. **Strict `TTL <= 300s` & Max-Attempt Purge (`APSC-DV-000530`):** Enforce `ex=300` (5 minutes max) and purge the challenge immediately after `3–5` invalid OTP/assertion attempts.
4. **Symmetric `PREAUTH_PUBLIC_ROUTES` Allowlist & Unmocked Continuity Test:** Share an explicit `PREAUTH_PUBLIC_ROUTES` constant across backend `CSRF`/`Idempotency` middlewares (when excluded prior to JWT issuance) and the frontend HTTP `401` interceptor (never firing `/auth/refresh` or authenticated telemetry when no session exists). Always verify `POST /auth/login` -> `POST /auth/mfa/*` in a **single continuous test** backed by the same in-memory/live KeyDB/Redis instance without intermediate mocks or manual `redis.set(...)` seeding.

```python
from collections.abc import Callable
import secrets
from fastapi import HTTPException, Request

PREAUTH_TTL_SECONDS = 300
MAX_PREAUTH_ATTEMPTS = 3

async def issue_preauth_challenge(redis, user_id: str, tenant_id: str, purpose: str) -> str:
    challenge_id = secrets.token_urlsafe(32)  # 256-bit CSPRNG token
    await redis.hset(
        f"preauth:challenge:{challenge_id}",
        mapping={"user_id": user_id, "tenant_id": tenant_id, "purpose": purpose, "attempts": "0"},
    )
    await redis.expire(f"preauth:challenge:{challenge_id}", PREAUTH_TTL_SECONDS)
    return challenge_id

async def consume_preauth_challenge_atomic(
    redis,
    request: Request,
    challenge_id: str,
    otp_code: str,
    verify_otp: Callable[[dict[str, str], str], bool],
) -> dict[str, str]:
    origin = request.headers.get("origin")
    sec_site = request.headers.get("sec-fetch-site")
    # Fail-closed: require at least one valid browser context header (no default "same-origin")
    if origin is None and sec_site is None:
        raise HTTPException(status_code=403, detail="Missing Origin/Sec-Fetch-Site context")
    if (sec_site is not None and sec_site not in ("same-origin", "same-site")) or (
        origin is not None and origin not in settings.ALLOWED_ORIGINS
    ):
        raise HTTPException(status_code=403, detail="Cross-site pre-auth request blocked")
    key = f"preauth:challenge:{challenge_id}"
    raw_peek = await redis.hgetall(key)
    if not raw_peek:
        raise HTTPException(status_code=401, detail="Challenge expired or already consumed")
    challenge = {
        (k.decode() if isinstance(k, bytes) else k): (v.decode() if isinstance(v, bytes) else v)
        for k, v in raw_peek.items()
    }
    if not verify_otp(challenge, otp_code):
        fail_lua = (
            "if redis.call('EXISTS', KEYS[1]) == 0 then return -1 end; "
            "local n = redis.call('HINCRBY', KEYS[1], 'attempts', 1); "
            "if n >= tonumber(ARGV[1]) then redis.call('DEL', KEYS[1]); end; return n"
        )
        await redis.eval(fail_lua, 1, key, MAX_PREAUTH_ATTEMPTS)
        raise HTTPException(status_code=401, detail="Invalid verification code")
    # Atomic single-use read + delete via Lua (prevents concurrent replay)
    lua = "local d = redis.call('HGETALL', KEYS[1]); if #d > 0 then redis.call('DEL', KEYS[1]); end; return d"
    raw = await redis.eval(lua, 1, key)
    if not raw:
        raise HTTPException(status_code=401, detail="Challenge expired or already consumed")
    it = iter(raw)
    return {k.decode() if isinstance(k, bytes) else k: v.decode() if isinstance(v, bytes) else v for k, v in zip(it, it)}
```

### Addendum (`SEC-WS-PUBSUB-01`): Multi-Tenant WebSocket & KeyDB/Redis PubSub Isolation (`OWASP API3/API4`, `APSC-DV-000460`)
- Never subscribe WebSocket hubs or dispatch broadcast loops (`pubsub.subscribe`, `ws_manager.broadcast`) across shared/global channels without tenant scoping.
- Prefix PubSub channels with tenant identifiers (`f"ws:{tenant_id}:events"`) and verify subscriber `tenant_id` / `org_id` membership before forwarding frames (audited statically by `SEC-WS-PUBSUB-01`, exemptible with `# sec-ws-pubsub-ok`).

### Addendum (`v3.19.0`): OWASP ASVS 5.0, MASVS v2.1, Unicode Smuggling (`SEC-17`), CI `zizmor`, RSC & Mobile (`45` Static Rules)
- **OWASP ASVS v5.0 Modernization:** Enforce universal `Sec-Fetch-Site` + CSRF tokens on state-changing browser requests, adopt Passkeys/WebAuthn FIDO2 phishing-resistant MFA for ASVS Level 3, and recommend CSP `require-trusted-types-for 'script'` (advisory, non-blocking in `SEC-08`).
- **`SEC-17` (`CRITICAL`):** Blocks Trojan Source BiDi controls (`U+202A..U+202E`, `U+2066..U+2069`), hidden Unicode Tag ASCII runs (`U+E0000..U+E007F`), Variation Selector smuggling (`U+E0100..U+E01EF` or consecutive `>= 2` `U+FE00..U+FE0F`, allowing single standard emoji `U+FE0E`/`U+FE0F`), and `.mcp.json` / `mcp_config.json` plaintext tokens, unpinned `npx`, or tool-poisoning directives.
- **CI/CD Hardening (`zizmor` parity):** `SEC-CI-INJECT-01` (`CRITICAL`, untrusted `${{ github.head_ref / github.event.* }}` in `run:` — route through `env:`), `SEC-CI-PR-TARGET-01` (`CRITICAL`, `pull_request_target` + head checkout pwn-request), and `SEC-CI-ARTIPACKED-01` (`MEDIUM`, blocking in `enterprise`, missing `persist-credentials: false` on `actions/checkout`).
- **Full-Stack RSC (`SEC-RSC-01`, `MEDIUM`/`HEURISTIC`, `HIGH` in Vibe-Rescue):** `'use server'` exported Server Actions require strict schema validation (`Zod`/`Valibot`/`ArkType`) and session/role DAL guards (exempting session checks only for pre-auth `login*`/`register*` actions while still enforcing schema validation); strip external `x-middleware-subrequest` headers (`CVE-2025-29927`).
- **Mobile MASVS v2.1 / MASTG v2 (`SEC-MOB-01`, `HIGH`):** Blocks `android:usesCleartextTraffic="true"`, iOS `NSAllowsArbitraryLoads <true/>`, Capacitor `cleartext: true`, WebView `setAllowUniversalAccessFromFileURLs(true)` / `setAllowFileAccessFromFileURLs(true)`, and plaintext credentials in `AsyncStorage` / `SharedPreferences`.
- **Polyglot `SEC-07` (`HIGH`):** Flags Spring Boot `management.endpoints.web.exposure.include=*` (`env`/`heapdump`) outside test profiles and Go `http.ListenAndServe` / `ListenAndServeTLS` without `http.Server{ReadHeaderTimeout}`.
- **Supply Chain Cooldown (`24h`) & OpenVEX/SLSA:** Adopt `minimumReleaseAge: 1440` (`pnpm-workspace.yaml`), `exclude-newer = "24 hours"` (`[tool.uv]`), `.openvex.json` (`--vex`), and conditional OIDC `npm publish --provenance`.

### Addendum (`v3.29.x`): Python CLI SAST Hardening & Generated Static-Site Bundle Scoping (Canonical `48` Static Rules)
- **`SEC-03` (Python `git` Subprocess Option/Protocol Injection):** Flags `subprocess.{run,Popen,check_output,check_call,call}` invoking `git` (`clone|fetch|ls-remote|checkout|diff|log|show|archive|push|pull|add|rm|mv|reset`) with dynamic arguments lacking the literal `"--"` separator (risk of `--upload-pack` injection) or `ext::`/`fd::` protocols without `-c protocol.ext.allow=never`.
- **`SEC-04` (Python `urllib`/`http.client` Pagination SSRF & Symlink-Safe Credential Reads):** Flags `urllib.request`/`http.client` pagination loops following `Link`/`next`/`Location` without same-origin (`netloc`) and link-local/metadata IP guards (`169.254.0.0/16`, `fd00:ec2::254`, `is_link_local`/`is_private`), plus sensitive token/credential file reads (`open()`/`Path.read_text()`/`read_bytes()` on `.netrc`, `tokens.json`, `credentials.json`, etc.) lacking `O_NOFOLLOW` or `is_symlink()`.
- **`SEC-12` (Fail-Open Python Boolean Coercion):** Flags `bool(mapping.get("<key>"))` in TOML/JSON/config modules or security toggles (where `"false"`/`"0"` evaluate to `True`) lacking explicit `isinstance(..., bool)` validation.
- **Static-Site Generated Bundle Scoping (`SEC-06` Anti-FP):** Excludes `site/` and `_site/` (`CANONICAL_IGNORED_DIRS`) plus untracked gitignored generated/minified bundles (`*.min.{js,mjs,cjs,css}`, `*.bundle.{js,mjs}`, `assets/{javascripts,stylesheets}/*.{js,mjs,css}`) from SAST scanning while keeping tracked source files audited.
