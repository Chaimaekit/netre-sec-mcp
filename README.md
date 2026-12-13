# NetRE-Sec MCP

**Passive API Reverse-Engineering & Pre-Execution Security Gating MCP Server**

NetRE-Sec MCP converts observed web application traffic—from offline HAR 1.2 recordings or ephemeral live browser sandboxes—into typed, security-hardened [Model Context Protocol (MCP)](https://modelcontextprotocol.io) tools. Before any synthesized endpoint is exposed to an AI agent, NetRE-Sec runs deterministic security gating (`SEC-01` through `SEC-04`), isolates captured session credentials off-LLM, enforces origin-locked SSRF protection, and wraps upstream responses against indirect prompt injection.

---

## Why NetRE-Sec MCP? (Before vs. After)

Naive API-to-MCP generators blindly turn raw network captures into callable LLM tools. Running `npm run demo:before` against `fixtures/sample-traffic.har` demonstrates the exposures that NetRE-Sec eliminates:

| Dimension | Naive Generator (`npm run demo:before`) | NetRE-Sec MCP (After) |
| :--- | :--- | :--- |
| **Exposed Tools** | 7 raw tools (including static `.js` noise & duplicate ID routes) | 3 clustered, verified tools (`get_api_products`, `get_api_products_by_id`, `post_api_orders`) |
| **Session Secrets** | Live `Bearer` token leaked directly inside `POST /api/orders` schema | **Off-LLM Credential Vault:** `Authorization`, `Cookie`, `x-api-key`, and `x-auth-token` stored server-side and masked as `[REDACTED]` |
| **URL Query Keys** | `GET /api/report?api_key=sk_live_test123` exposed in plaintext | **SEC-01 (CRITICAL / BLOCKED, Risk 95):** Blocked from tool registration and execution |
| **Unauthenticated PII** | `GET /api/users/export` exposing user emails & SSNs exposed to LLM | **SEC-02 (HIGH / BLOCKED, Risk 85):** Blocked from tool registration and execution |
| **CORS & Cache Hygiene** | Unchecked cross-origin and cache headers | **SEC-03 (MEDIUM / REVIEW, Risk 35):** Flags wildcard CORS with credentials or missing `Cache-Control: no-store` |
| **State Mutations** | `POST /api/orders` executable with zero user confirmation | **SEC-04 (POLICY / REVIEW, Risk 50):** Annotated with `destructiveHint: true` and logged to `audit://approvals` |
| **SSRF & Prompt Injection** | Raw upstream responses returned directly to model context | **SSRF Guard + Sanitizer:** Origin-locked DNS/IP pinning, sensitive header stripping, size truncation, and `<untrusted_api_response>` framing |

---

## 4-Layer Architecture

```text
  [Target Origin /.well-known/mcp] ──(1. Inbound Discovery Check)──┐
                                                                    ▼
  [HAR 1.2 File / BoxLite / Sandcovery] ─► Layer 1: Capture, Origin Filter & Secret Redaction
                                                  │  (CapturedExchange[] + ExtractedCredentials)
                                                  ▼
                                          Layer 2: URL Clustering, GraphQL Split & Zod Synthesis
                                                  │  (NormalizedEndpoint[] + inputSchema)
                                                  ▼
                                          Layer 3: Passive Security Gate (SEC-01 .. SEC-04)
                                           ├── BLOCKED (SEC-01 / SEC-02) ──► audit://findings & audit://summary
                                           └── ALLOWED / REVIEW ───────────► Dynamic MCP Tools + destructiveHint
                                                  │
                                                  ▼
                                          Layer 4: Hardened Proxy (CredentialVault + SSRF Guard + Sanitizer)
                                                  │
                                                  ▼
                                          [Audited Upstream API] ──────────► audit://approvals
```

### Layer Breakdown

1. **Layer 1 — Capture, Discovery & Secret Redaction (`src/layer1-capture/`)**
   * `wellknown-lookup.ts`: Checks `<origin>/.well-known/mcp` (4-second timeout + Zod schema validation) before launching live capture so domains publishing an official MCP server are discovered without redundant scraping.
   * `wellknown-manifest.ts`: Builds the outbound `GET /.well-known/mcp` capability and security-policy manifest served over Streamable HTTP.
   * `har-parser.ts`: Parses offline HAR 1.2 recordings (`audit_har_file`), filters static assets and `OPTIONS` preflights, scrubs sensitive query parameters in URLs and HTTP/2 `:path`/`referer` headers as `[REDACTED]`, and extracts vaultable credentials.
   * `boxlite-capture.ts`: Provisions an ephemeral `node:22-alpine` Chromium microVM on BoxLite Cloud when `BLK_API_KEY` is configured, intercepts live first-party `xhr`/`fetch`/`application/json` traffic (skipping third-party analytics/ad domains by default), vaults credentials off-LLM, and destroys the microVM in `finally`.
   * `sandcovery-capture.ts`: Fallback ephemeral sandbox provider (`SANDCOVERY_API_KEY`) with automatic short-TTL teardown.

2. **Layer 2 — Normalization & Schema Synthesis (`src/layer2-synthesis/`)**
   * `url-clusterer.ts`: Collapses dynamic URL path segments—numeric IDs, UUIDs, Mongo ObjectIds, prefixed IDs, and long opaque base64/alphanumeric tokens ($\ge 24$ chars)—into parameterized templates (e.g., `/api/products/{id}`).
   * `graphql-splitter.ts`: Splits multiplexed `POST /graphql` exchanges by `operationName` and distinguishes queries from mutations.
   * `schema-inferrer.ts`: Infers parameter locations (`path`, `query`, `body`) and merged primitive types across observed exchanges to build runtime Zod `inputSchema` definitions.
   * `tool-registry.ts`: Registers `ALLOWED` and `REVIEW` endpoints dynamically via `server.registerTool()` and emits `notifications/tools/list_changed`.

3. **Layer 3 — Passive Security Gate & Risk Scoring (`src/layer3-security/`)**
   * `detectors.ts` & `rule-engine.ts`: Evaluates every normalized endpoint deterministically against `SEC-01` (Risk `95`), `SEC-02` (Risk `85`), `SEC-04` (Risk `50`, `destructiveHint: true`), and `SEC-03` (Risk `35`), assigning `ALLOWED`, `REVIEW`, or `BLOCKED`.
   * `findings-resource.ts`: Publishes the Markdown scorecard at `audit://summary` alongside the structured JSON report at `audit://findings`.

4. **Layer 4 — Server Hardening & Audit Trail (`src/layer4-hardening/`)**
   * `credential-vault.ts`: Origin-scoped in-memory vault (`Map<origin, Record<string, string>>`) that keeps captured `Authorization`, `Cookie`, `x-api-key`, and `x-auth-token` headers isolated from the LLM and injects them server-side only at execution time.
   * `ssrf-guard.ts`: Locks outbound proxy requests to audited origins, blocks private/loopback/link-local/metadata IP ranges (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.169.254`, `::1`), pins resolved IPs, and re-validates every hop on manual HTTP redirects.
   * `response-sanitizer.ts`: Strips sensitive response headers (`set-cookie`, `authorization`, `proxy-authorization`, `x-api-key`, `x-auth-token`), truncates oversized bodies to `MAX_RESPONSE_CHARS`, escapes nested closing tags, and wraps outputs in `<untrusted_api_response>` tags.
   * `approval-log.ts`: Records human-approved `SEC-04` mutating tool executions to `audit://approvals`.

---

## Project Structure

```text
netre-sec-mcp/
├── src/
│   ├── index.ts                              # Stdio MCP transport entrypoint (stderr-only logging)
│   ├── http-server.ts                        # Stateful Streamable HTTP (/mcp) + GET /.well-known/mcp
│   ├── server.ts                             # McpServer runtime factory, tools & audit resources
│   ├── types/
│   │   └── contracts.ts                      # Cross-layer TypeScript interfaces
│   ├── layer1-capture/
│   │   ├── boxlite-capture.ts                # Live ephemeral Chromium capture via BoxLite Cloud
│   │   ├── har-parser.ts                     # Offline HAR 1.2 ingestion & secret redaction
│   │   ├── sandcovery-capture.ts             # Ephemeral Sandcovery sandbox capture fallback
│   │   ├── wellknown-lookup.ts               # Inbound /.well-known/mcp discovery & Zod validation
│   │   └── wellknown-manifest.ts             # Outbound /.well-known/mcp manifest generator
│   ├── layer2-synthesis/
│   │   ├── graphql-splitter.ts               # GraphQL operationName splitter
│   │   ├── schema-inferrer.ts                # Cross-exchange parameter & Zod schema synthesis
│   │   ├── tool-registry.ts                  # Dynamic MCP tool registration & list_changed events
│   │   └── url-clusterer.ts                  # Numeric, UUID, prefixed & opaque token path clustering
│   ├── layer3-security/
│   │   ├── detectors.ts                      # SEC-01 through SEC-04 deterministic scanners
│   │   ├── findings-resource.ts              # audit://summary Markdown formatter & resource
│   │   └── rule-engine.ts                    # Risk scoring (0–100) & gate disposition engine
│   └── layer4-hardening/
│       ├── approval-log.ts                   # audit://approvals mutation audit trail
│       ├── credential-vault.ts               # Off-LLM origin-scoped credential isolation
│       ├── response-sanitizer.ts             # Header stripping, truncation & prompt boundary wrapper
│       └── ssrf-guard.ts                     # Origin allowlist, DNS/IP pinning & redirect guard
├── mock-target/
│   └── server.ts                             # Local test API (http://localhost:3000) with SEC-01..04 routes
├── fixtures/
│   └── sample-traffic.har                    # Sanitized HAR 1.2 capture for offline testing
├── demo/
│   └── naive-before.ts                       # Unfiltered API-to-MCP baseline comparison script
├── .env.example                              # Environment variable template
├── package.json
└── tsconfig.json
```

---

## Installation & Build

### Prerequisites

* **Node.js** `>= 20` (tested on Node.js v24) and **npm**

### Setup

```bash
git clone https://github.com/Chaimaekit/netre-sec-mcp
cd netre-sec-mcp
npm install
cp .env.example .env
npm run typecheck
npm run build
```

### Environment Variables (`.env`)

| Variable | Default | Description |
| :--- | :--- | :--- |
| `BLK_API_KEY` | *(optional)* | BoxLite Cloud API key (`app.boxlite.ai`). When set, `capture_target_traffic` uses an ephemeral BoxLite Chromium microVM. |
| `BOXLITE_REST_URL` | `https://app.boxlite.ai/api` | BoxLite Cloud REST API base URL. |
| `BOXLITE_PLAYWRIGHT_IMAGE` | `node:22-alpine` | Container image used for ephemeral BoxLite browser capture. |
| `SANDCOVERY_API_KEY` | *(optional)* | Fallback Sandcovery API key for ephemeral remote sandbox capture if `BLK_API_KEY` is unset. |
| `PORT` | `3001` | Port for the Streamable HTTP and `/.well-known/mcp` server (`npm run dev:http`). |
| `MAX_RESPONSE_CHARS` | `12000` | Maximum upstream response body length before truncation. |
| `ALLOW_LOCALHOST_TARGET` | `false` | Set to `true` only when testing proxy execution against local `mock-target` (`http://localhost:3000`). |

---

## Connecting to MCP Clients

### 1. VS Code (GitHub Copilot Agent Mode)

Open **MCP: Open User Configuration** (`%USERPROFILE%\.copilot\mcp-config.json` on Windows or `~/.copilot/mcp-config.json` on macOS/Linux) and add:

```json
{
  "mcpServers": {
    "netre-sec-mcp": {
      "tools": ["*"],
      "type": "stdio",
      "command": "node",
      "args": [
        "/absolute/path/to/netre-sec-mcp/dist/src/index.js"
      ],
      "env": {
        "BLK_API_KEY": "your_boxlite_api_key_here",
        "BOXLITE_REST_URL": "https://app.boxlite.ai/api",
        "BOXLITE_PLAYWRIGHT_IMAGE": "node:22-alpine",
        "MAX_RESPONSE_CHARS": "12000",
        "ALLOW_LOCALHOST_TARGET": "true"
      }
    }
  }
}
```

### 2. Claude Desktop / Cursor (`mcpServers`)

```json
{
  "mcpServers": {
    "netre-sec-mcp": {
      "command": "node",
      "args": ["/absolute/path/to/netre-sec-mcp/dist/src/index.js"],
      "env": {
        "BLK_API_KEY": "your_boxlite_api_key_here",
        "BOXLITE_REST_URL": "https://app.boxlite.ai/api",
        "BOXLITE_PLAYWRIGHT_IMAGE": "node:22-alpine",
        "MAX_RESPONSE_CHARS": "12000"
      }
    }
  }
}
```

### 3. MCP Inspector (Interactive Debugging)

```bash
npx @modelcontextprotocol/inspector npm run dev:stdio
```

### 4. Streamable HTTP & `/.well-known/mcp` Server

```bash
npm run dev:http
# Or using the compiled build:
node dist/src/http-server.js
```

* **Discovery Manifest:** `GET http://localhost:3001/.well-known/mcp` (returns JSON manifest with `X-Content-Type-Options: nosniff` and `Cache-Control: public, max-age=300`).
* **Stateful MCP Endpoint:** `POST / GET / DELETE http://localhost:3001/mcp` (tracks per-session state via `mcp-session-id` so synthesized tools and vaulted credentials persist across requests).

---

## MCP Tools & Resources Reference

### Tools

| Tool Name | Annotations | Description |
| :--- | :--- | :--- |
| `server_status` | `readOnlyHint: true` | Returns runtime version, `allowLocalhostTarget`, audited origin allowlist, vaulted credential count, active verified tools, and approved mutation count. |
| `audit_har_file` | `destructiveHint: false` | Parses a HAR 1.2 file (default: `fixtures/sample-traffic.har`), vaults session credentials off-LLM, runs `SEC-01..SEC-04` gating, and dynamically registers `ALLOWED` and `REVIEW` tools. |
| `capture_target_traffic` | `destructiveHint: false` | Checks `<targetUrl>/.well-known/mcp` first; if none exists, provisions an ephemeral BoxLite BrowserBox (or Sandcovery sandbox), captures live API exchanges, runs `SEC-01..SEC-04` gating, and registers verified tools. |
| `discover_wellknown_mcp` | `readOnlyHint: true` | Queries `<targetUrl>/.well-known/mcp` and validates whether the target domain already publishes a verified MCP manifest. |
| `execute_verified_endpoint` | `destructiveHint: true` | Static fallback dispatcher (`{ toolName, args }`) that executes any registered verified endpoint through the credential-vaulted, SSRF-guarded proxy for clients that cache `tools/list` at startup. |
| *`<synthesized_tools>`* | Dynamic (`destructiveHint: true` on `SEC-04`) | Endpoint-specific tools synthesized at runtime (e.g., `get_api_products_by_id`, `post_api_orders`) with inferred Zod input schemas. |

### Resources

| URI | MIME Type | Description |
| :--- | :--- | :--- |
| `audit://summary` | `text/markdown` | Human-readable Markdown risk scorecard and disposition table across all audited endpoints. |
| `audit://findings` | `application/json` | Full structured JSON audit report with rule IDs (`SEC-01..SEC-04`), risk scores, evidence, and `[REDACTED]` traffic previews. |
| `audit://approvals` | `application/json` | Chronological audit log of human-approved `SEC-04` state-mutating tool executions. |

---

## End-to-End Walkthroughs

### 1. Offline HAR Audit & Local Mock Target Demo

1. **Compare the naive baseline (`demo:before`):**
   ```bash
   npm run demo:before
   ```
2. **Start the local mock target API (`http://localhost:3000`):**
   ```bash
   npm run mock:target
   ```
3. **Audit `fixtures/sample-traffic.har` in your MCP client:**
   * Call `audit_har_file` with `{"harPath": "fixtures/sample-traffic.har"}`.
   * **Blocked (`SEC-01` & `SEC-02`):** `GET /api/report` (risk `95/100`) and `GET /api/users/export` (risk `85/100`) are excluded from tool registration.
   * **Registered:** `get_api_products` (risk `5`), `get_api_products_by_id` (risk `5`), and `post_api_orders` (risk `50`, `destructiveHint: true`).
4. **Execute verified tools & inspect audit resources:**
   * Call `get_api_products_by_id` with `{"id": 101}` $\rightarrow$ returns HTTP `200` wrapped in `<untrusted_api_response>`.
   * Approve and call `post_api_orders` with `{"productId": 101, "quantity": 2}` $\rightarrow$ injects the vaulted `Bearer` token server-side, returns HTTP `201 Created`, and logs the execution to `audit://approvals`.
   * Read `audit://summary` and `audit://findings` to verify all sensitive headers and query secrets are masked as `[REDACTED]`.

### 2. Live URL Capture & Audit

1. Ensure `BLK_API_KEY` (or `SANDCOVERY_API_KEY`) is configured in `.env`.
2. Call `capture_target_traffic` on an interactive web app that makes first-party API calls on load (for example, `{"targetUrl": "https://pokeapi.co/"}`).
3. NetRE-Sec checks `/.well-known/mcp`, spins up an ephemeral Chromium microVM, clusters discovered endpoints (e.g., `GET /api/v2/pokemon/{id}`), evaluates `SEC-01..SEC-04`, destroys the microVM, and registers callable tools.

---

## Available npm Scripts

| Script | Command | Purpose |
| :--- | :--- | :--- |
| `npm run dev:stdio` | `tsx src/index.ts` | Run the stdio MCP server directly in TypeScript. |
| `npm run dev:http` | `tsx src/http-server.ts` | Run the Streamable HTTP (`/mcp`) and `/.well-known/mcp` server. |
| `npm run mock:target` | `tsx mock-target/server.ts` | Start the local vulnerable test API on port `3000`. |
| `npm run demo:before` | `tsx demo/naive-before.ts` | Run the unfiltered baseline comparison script. |
| `npm run typecheck` | `tsc --noEmit` | Run strict TypeScript type-checking. |
| `npm run build` | `tsc` | Compile TypeScript into `dist/`. |

---
