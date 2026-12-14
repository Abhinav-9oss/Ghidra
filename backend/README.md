# Ghidra Headless API

This optional backend runs the official Ghidra 12.2 Headless Analyzer in a separate container. It is not a Vercel Function: the engine needs a full JDK 25 runtime, native libraries, substantial memory, and disk for its distribution and temporary analysis projects.

## Requirements

- Docker Engine + Docker Compose.
- 6 GB memory available to the container (Ghidra documents 4 GB minimum).
- A private API key and an explicit CORS origin list.

## Start

From the repository root:

~~~bash
export GHIDRA_API_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
export GHIDRA_TOKEN_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
export GHIDRA_CORS_ORIGINS="https://ghidra-site-ten.vercel.app"
docker compose up --build -d
~~~

The first build downloads the official 12.2 public release archive and verifies its SHA-256 digest before extraction. It is a large download. The service listens only on 127.0.0.1:8000 by default; place an authenticated HTTPS reverse proxy in front before exposing it to a network. Keep both generated secrets private. The API key is for server-side administration; the token secret signs short-lived, scope-limited browser tokens.

## API

The capabilities endpoint requires the X-API-Key header. Analysis upload/status/delete endpoints accept either that administrative key or a short-lived scoped bearer token signed by TOKEN_SECRET. The public website obtains scoped tokens through its same-origin Vercel function, so the administrative key and signing secret are never sent to the browser.

- GET /health — readiness check; returns HTTP 200 only when the executable Ghidra engine and both server secrets are configured. Configuration status is reported as booleans only.
- GET /v1/capabilities — authenticated engine version, feature list, and configured limits.
- POST /v1/analyses — multipart field file; returns HTTP 202 and a job ID.
- GET /v1/analyses/{id} — queued/running/completed/failed status and structured results.
- DELETE /v1/analyses/{id} — remove a completed or failed result.

The default upload limit is 64 MiB, analysis timeout 180 seconds, one analysis at a time, 10 uploads per client address per hour, and result limit 16 MiB. Temporary input and project files are deleted after processing. Job results are held in memory and expire after one hour; this initial backend does not claim durable project storage.

The exporter returns bounded memory-block, function, symbol, instruction, and decompiler data. It does not expose arbitrary Ghidra scripting or command execution through the API.

## Security model

- Ghidra is invoked with a fixed argument array (no shell interpolation).
- Uploaded files are never executed by the API.
- File names are reduced to a safe basename; server paths are generated independently.
- Uploads and result payloads have explicit limits.
- A single worker prevents concurrent memory exhaustion.
- API-key authentication is mandatory for capabilities; short-lived HMAC-SHA256 bearer tokens are scoped to one upload or one job's status/deletion.
- Upload tokens are single-use, expire after 120 seconds, use bounded strict base64url parsing, and are validated with constant-time signature comparison.
- The compose port is loopback-only by default, and the analysis container is attached to an internal network without outbound internet access.
- Container runs as a non-root user, read-only root filesystem, dropped Linux capabilities, no-new-privileges, bounded memory/CPU/PIDs, and temporary filesystem.
- Do not expose this service publicly without HTTPS, rate limiting, key rotation, monitoring, and persistent storage design.

## Version and compatibility

Ghidra 12.2 requires JDK 25. The image pins the public release archive and validates its published SHA-256 before use. Review upstream security advisories and upgrade the pinned release deliberately.

## Connect the public Vercel website

After hosting this API behind a public HTTPS reverse proxy, configure these Vercel project environment variables (Production and Preview as appropriate):

- GHIDRA_ENGINE_URL — public HTTPS base URL of the backend, without a trailing slash.
- GHIDRA_API_KEY — same value as the backend API_KEY.
- GHIDRA_TOKEN_SECRET — same value as the backend TOKEN_SECRET.

On the backend, set CORS_ORIGINS to the exact website origin(s), API_KEY to a long random secret, and TOKEN_SECRET to a different long random secret. The browser UI checks the same-origin /api/engine route, obtains short-lived scoped tokens from /api/engine-token, then uploads directly to the configured backend. The administrative API key and token-signing secret are never exposed to browser JavaScript. Do not configure a public backend without HTTPS and reverse-proxy rate limiting.

This backend and UI integration are implemented in this branch, but the backend is not hosted and the Vercel environment variables are not configured. The Full Ghidra tab therefore remains unavailable on the public deployment until a suitable runtime is provisioned. This is not a claim of full desktop-Ghidra parity.
