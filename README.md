# NetRE-Sec MCP

**Passive API Reverse-Engineering & Pre-Execution Security Gating MCP Server**

NetRE-Sec MCP converts observed web application traffic (offline HAR 1.2 captures or ephemeral Sandcovery browser sandboxes) into typed, security-hardened [Model Context Protocol (MCP)](https://modelcontextprotocol.io) tools—blocking credential leaks, unauthenticated PII exposure, SSRF vectors, and unapproved state mutations before an AI agent can call them.

---

## Why NetRE-Sec MCP? (Before vs. After)

Naive API-to-MCP generators blindly turn raw traffic captures into callable LLM tools. Running `npm run demo:before` against our sample capture demonstrates five critical exposures that NetRE-Sec eliminates:

| Dimension | Naive Generator (`demo:before`) | NetRE-Sec MCP (`after`) |
| :--- | :--- | :--- |
| **Exposed Tools** | `7` raw tools (including static `.js` noise & duplicate ID routes) | `3` clustered, verified tools (`get_api_products`, `get_api_products_by_id`, `post_api_orders`) |
| **Session Secrets** | Live `Bearer` token leaked directly in `POST /api/orders` schema | **Off-LLM Credential Vault**: `Authorization` & `Cookie` headers stored server-side and masked as `[REDACTED]` |
| **URL Query Keys** | `GET /api/report?api_key=sk_live_test123` exposed in plaintext | **SEC-01 (`CRITICAL / BLOCKED`)**: Blocked from tool registration and execution |
| **Unauthenticated PII** | `GET /api/users/export` exposing user emails & SSNs exposed to LLM | **SEC-02 (`HIGH / BLOCKED`)**: Blocked from tool registration and execution |
| **State Mutations** | `POST /api/orders` executable with zero user confirmation | **SEC-04 (`POLICY / REVIEW`)**: Annotated with `destructiveHint: true` + logged to `audit://approvals` |
| **Prompt Injection** | Raw upstream JSON returned directly to model context | **Response Sanitizer**: Sensitive headers stripped, payload truncated, wrapped in `<untrusted_api_response>` tags |

---

## 4-Layer Architecture

```text
  [Target Origin /.well-known/mcp] ──(1. Inbound Discovery Check)──┐
                                                                    ▼
  [HAR 1.2 File / Sandcovery Sandbox] ──► Layer 1: Capture & Ingestion (CapturedExchange[])
                                                  │
                                                  ▼
                                          Layer 2: URL Clustering, GraphQL Split & Zod Schema Synthesis
                                                  │
                                                  ▼
                                          Layer 3: Passive Security Gate (SEC-01 .. SEC-04)
                                           ├── BLOCKED (SEC-01 / SEC-02) ──► audit://findings & audit://summary
                                           └── ALLOWED / REVIEW ───────────► Dynamic MCP Tools + destructiveHint
                                                  │
                                                  ▼
                                          Layer 4: Hardened Proxy (CredentialVault + DNS/IP SSRF Guard + Sanitizer)
                                                  │
                                                  ▼
                                          [Audited Upstream API] ──────────► audit://approvals