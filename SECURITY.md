# Security Policy & Threat Model

## Threat Model

Synthesizing executable Model Context Protocol (MCP) tools directly from observed web traffic introduces four primary security risks:

1. **Credential Leakage into LLM Context:** Raw `Authorization`, `Cookie`, API keys, or HTTP/2 `:path` query tokens can be exposed in tool schemas, audit logs, or model context.
2. **Automated PII Exfiltration:** Unauthenticated endpoints returning sensitive user records (`email`, `phone`, `ssn`, etc.) become trivial data-dump tools if registered indiscriminately.
3. **Server-Side Request Forgery (SSRF):** An agent manipulating path/query arguments or following HTTP redirects could pivot into `127.0.0.1`, RFC1918 private networks, or cloud metadata endpoints (`169.254.169.254`).
4. **Unintended State Mutation & Indirect Prompt Injection:** Unrestricted `POST`/`PUT`/`PATCH`/`DELETE` tools or raw upstream responses can alter external state or inject adversarial instructions into the model's context window.

---

## Defensive Controls

### 1. Passive Security Gate (`SEC-01` – `SEC-04`)

Every normalized endpoint is evaluated by `src/layer3-security/rule-engine.ts` before any MCP tool is registered:

| Rule ID | Severity | Disposition | Condition & Enforcement |
| :--- | :--- | :--- | :--- |
| **SEC-01** | `CRITICAL` | `BLOCKED` | Credentials, API keys, or high-entropy tokens passed in URL query parameters (`?api_key=`, `?token=`, etc.). Blocked from tool registration and proxy execution. |
| **SEC-02** | `HIGH` | `BLOCKED` | Unauthenticated `HTTP 200` JSON responses exposing sensitive PII fields (`ssn`, `email`, `phone`, `password`, `credit_card`, etc.). Blocked from tool registration and proxy execution. |
| **SEC-03** | `MEDIUM` | `REVIEW` | Permissive CORS (`Access-Control-Allow-Origin: *` paired with credentials) or missing `Cache-Control: no-store` on sensitive responses. Surfaced in `audit://findings` and `audit://summary`. |
| **SEC-04** | `POLICY` | `REVIEW` | State-mutating HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`) and GraphQL mutations. Annotated with `destructiveHint: true` for host-level human approval and logged to `audit://approvals`. |

### 2. Off-LLM Credential Vault (`src/layer4-hardening/credential-vault.ts`)

- Captured `Authorization`, `Cookie`, `X-API-Key`, and `X-Auth-Token` headers are stripped and masked as `[REDACTED]` during Layer 1 ingestion (`har-parser.ts`).
- Raw session credentials are stored strictly in server memory keyed by target origin (`Map<origin, Record<string, string>>`) and injected only when executing an approved proxy request.

### 3. DNS-Pinned SSRF Guard (`src/layer4-hardening/ssrf-guard.ts`)

- Enforces an explicit allowlist of audited target origins.
- Resolves DNS records via `node:dns/promises` and blocks loopback (`127.0.0.0/8`, `::1`), RFC1918 private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local/cloud metadata (`169.254.0.0/16`), and IPv6 local/mapped ranges.
- Pins outbound HTTP/HTTPS sockets directly to the validated IP address to prevent DNS rebinding, and re-validates every manual redirect hop (`301`/`302`/`303`/`307`/`308`).
- Localhost targets require explicit opt-in (`ALLOW_LOCALHOST_TARGET=true`).

### 4. Upstream Response Sanitizer & Approval Audit Trail

- `src/layer4-hardening/response-sanitizer.ts` strips `Set-Cookie` and auth headers from upstream responses, truncates payloads exceeding `MAX_RESPONSE_CHARS`, escapes closing boundary tags, and wraps output in `<untrusted_api_response>` tags.
- `src/layer4-hardening/approval-log.ts` records every executed `destructiveHint` mutation (timestamp, tool name, method, path template, redacted arguments, and HTTP status) under `audit://approvals`.

### 5. Ephemeral Sandbox Isolation (`src/layer1-capture/sandcovery-capture.ts`)

- Live URL discovery runs inside short-TTL remote Sandcovery containers (`ttl_seconds`, default `120s`) with guaranteed `destroy()` teardown inside a `finally` block.