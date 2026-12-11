# NetRE-Sec MCP

**Passive API Reverse-Engineering & Pre-Execution Security Gating MCP Server**

NetRE-Sec MCP converts observed web application traffic (offline **HAR 1.2** captures or ephemeral **Sandcovery** browser sandboxes) into typed, security-hardened [Model Context Protocol (MCP)](https://modelcontextprotocol.io) tools—while checking `/.well-known/mcp` first and blocking credential leaks, unauthenticated PII exposure, SSRF vectors, and unapproved state mutations before an AI agent can call them.

---

## Why NetRE-Sec MCP? (Before vs. After)

Naive API-to-MCP generators blindly turn raw traffic captures into callable LLM tools. Running `npm run demo:before` against `fixtures/sample-traffic.har` demonstrates five critical exposures that NetRE-Sec eliminates:

| Dimension | Naive Generator (`demo:before`) | NetRE-Sec MCP (`after`) |
| :--- | :--- | :--- |
| **Exposed Tools** | `7` raw tools (including static `.js` noise & duplicate ID routes) | `3` clustered, verified tools (`get_api_products`, `get_api_products_by_id`, `post_api_orders`) |
| **Session Secrets** | Live `Bearer` token leaked directly in `POST /api/orders` schema | **Off-LLM Credential Vault:** `Authorization` & `Cookie` headers stored server-side and masked as `[REDACTED]` |
| **URL Query Keys** | `GET /api/report?api_key=sk_live_test123` exposed in plaintext | **SEC-01 (`CRITICAL` / `BLOCKED`):** Blocked from tool registration and execution |
| **Unauthenticated PII** | `GET /api/users/export` exposing user emails & SSNs to LLM | **SEC-02 (`HIGH` / `BLOCKED`):** Blocked from tool registration and execution |
| **State Mutations** | `POST /api/orders` executable with zero user confirmation | **SEC-04 (`POLICY` / `REVIEW`):** Annotated with `destructiveHint: true` + logged to `audit://approvals` |
| **Prompt Injection** | Raw upstream JSON returned directly to model context | **Response Sanitizer:** Sensitive headers stripped, payload truncated, wrapped in `<untrusted_api_response>` tags |

---

## Architecture Overview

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
```

NetRE-Sec MCP is structured as a strict TypeScript (`NodeNext` / `ES2022`) 4-layer pipeline:

1. **Layer 1 — Capture & Discovery (`src/layer1-capture/`):**
   - `har-parser.ts`: Parses offline HAR 1.2 files, filters static assets and `OPTIONS` preflights, redacts sensitive query parameters and headers (including HTTP/2 `:path` and `referer`), and extracts origin-scoped auth headers.
   - `wellknown-lookup.ts` & `wellknown-manifest.ts`: Checks target origins for an existing `/.well-known/mcp` manifest before scraping and serves NetRE-Sec's own discovery metadata over HTTP.
   - `sandcovery-capture.ts`: Provisions short-TTL Sandcovery sandboxes to discover live API routes with automatic TLS CA fallback and guaranteed `finally` cleanup.
2. **Layer 2 — Normalization & Schema Synthesis (`src/layer2-synthesis/`):**
   - `url-clusterer.ts` & `graphql-splitter.ts`: Collapses dynamic path segments (`/api/products/101` $\rightarrow$ `/api/products/{id}`) and splits `POST /graphql` operations by `operationName`.
   - `schema-inferrer.ts` & `tool-registry.ts`: Infers runtime Zod `inputSchema` definitions, registers permitted endpoints via `server.registerTool()` + `sendToolListChanged()`, and keeps `execute_verified_endpoint` registered as a static fallback dispatcher.
3. **Layer 3 — Passive Security Gate (`src/layer3-security/`):**
   - `detectors.ts`, `rule-engine.ts`, and `findings-resource.ts`: Evaluates `SEC-01` through `SEC-04`, computes `0–100` risk scores, and publishes `audit://findings` (JSON) and `audit://summary` (Markdown).
4. **Layer 4 — Runtime Server Hardening (`src/layer4-hardening/`):**
   - `credential-vault.ts`, `ssrf-guard.ts`, `response-sanitizer.ts`, and `approval-log.ts`: Enforces off-LLM credential injection, origin allowlisting + DNS-pinned CIDR blocking + redirect re-validation, `<untrusted_api_response>` framing, and `audit://approvals` logging.

---

## MCP Tools & Resources

### Tools
- `server_status` — Inspect active runtime state, audited origin allowlist, vaulted credential count, and registered tools.
- `audit_har_file` — Parse a HAR 1.2 file (`fixtures/sample-traffic.har`), vault credentials off-LLM, enforce `SEC-01`–`SEC-04`, and dynamically register verified endpoint tools.
- `discover_wellknown_mcp` — Check whether a target origin publishes a valid `/.well-known/mcp` manifest.
- `capture_target_traffic` — Check `/.well-known/mcp` first; if absent, launch an ephemeral Sandcovery sandbox to discover and gate live endpoints.
- `execute_verified_endpoint` — Static fallback dispatcher for MCP hosts that cache `tools/list` at startup.
- *Dynamic Synthesized Tools* — Automatically registered per permitted endpoint (e.g., `get_api_products`, `get_api_products_by_id`, `post_api_orders`).

### Resources
- `audit://summary` (`text/markdown`) — Human-readable security gate summary table.
- `audit://findings` (`application/json`) — Full risk scores, rule evidence, and redacted traffic previews.
- `audit://approvals` (`application/json`) — Chronological audit log of executed `destructiveHint` state mutations.

---

## Quickstart

### 1. Install & Configure

```bash
npm install
cp .env.example .env
npm run typecheck
npm run build
```

### 2. Run the Unfiltered "Before" Baseline

```bash
npm run demo:before
```

### 3. Run End-to-End with MCP Inspector (Stdio Mode)

**Terminal 1** — Start the local mock target server (`http://localhost:3000`):

```bash
npm run mock:target
```

**Terminal 2** — Launch MCP Inspector connected to NetRE-Sec MCP:

```bash
npx @modelcontextprotocol/inspector npm run dev:stdio
```

1. Click **Connect**, open **Tools**, and run `audit_har_file` (`harPath`: `"fixtures/sample-traffic.har"`).
2. Open **Resources** and inspect `audit://summary` and `audit://findings` to verify `GET /api/report` (`SEC-01`) and `GET /api/users/export` (`SEC-02`) are blocked and secrets appear only as `[REDACTED]`.
3. Return to **Tools**, refresh the tool list, and execute `get_api_products_by_id` (`id`: `101`) and `post_api_orders` (`productId`: `101`, `quantity`: `2`).
4. Inspect `audit://approvals` under **Resources** to confirm the approved mutation was logged.

### 4. Run Streamable HTTP & `/.well-known/mcp` Mode

```bash
npm run dev:http
curl -i http://127.0.0.1:3001/.well-known/mcp
```

---

## MCP Client Configuration (VS Code / Cline)

```json
{
  "mcpServers": {
    "netre-sec-mcp": {
      "command": "npx",
      "args": ["tsx", "src/index.ts"],
      "env": {
        "ALLOW_LOCALHOST_TARGET": "true",
        "MAX_RESPONSE_CHARS": "12000"
      }
    }
  }
}
```