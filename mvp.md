# NetRE-Sec MCP — Complete MVP Implementation Guide

**NetRE-Sec MCP** is a passive API reverse-engineering and pre-execution security gating server for the **Model Context Protocol (MCP)**. It ingests captured web traffic (HAR 1.2), clusters and synthesizes typed MCP tools at runtime, enforces deterministic security rules (`SEC-01` through `SEC-04`) before exposing any tool to an LLM, isolates session credentials off-LLM, and protects outbound proxy requests against SSRF and indirect prompt injection.

## End-to-End Architecture Overview

```
  HAR 1.2 Capture (fixtures/sample-traffic.har)
         │
         ▼
┌─────────────────────────────────────────────────────────────┐
│ Layer 1: Capture & Early Secret Redaction (har-parser.ts)   │
│  • Filters static assets & OPTIONS preflights               │
│  • Masks sensitive headers & query params as [REDACTED]     │
│  • Extracts origin-scoped auth headers for CredentialVault  │
└─────────────────────────────────────────────────────────────┘
         │  CapturedExchange[] + ExtractedCredentials
         ▼
┌─────────────────────────────────────────────────────────────┐
│ Layer 2: Normalization & Schema Synthesis                   │
│  • url-clusterer.ts: /products/101 & /202 -> /products/{id} │
│  • graphql-splitter.ts: splits /graphql by operationName    │
│  • schema-inferrer.ts: infers merged Zod v4 inputSchema     │
└─────────────────────────────────────────────────────────────┘
         │  NormalizedEndpoint[]
         ▼
┌─────────────────────────────────────────────────────────────┐
│ Layer 3: Passive Security Gate (detectors.ts, rule-engine)  │
│  • SEC-01 (Risk 95): Blocks secrets in URL query strings    │
│  • SEC-02 (Risk 85): Blocks unauthenticated PII responses   │
│  • SEC-03 (Risk 35): Flags permissive CORS / missing cache  │
│  • SEC-04 (Risk 50): Gates mutations with destructiveHint   │
└─────────────────────────────────────────────────────────────┘
         │  EndpointSecurityEvaluation[] & AuditReport
         ▼
┌─────────────────────────────────────────────────────────────┐
│ Layer 4: Hardened Execution & MCP Primitives                │
│  • DynamicToolRegistry: registers ALLOWED & REVIEW tools    │
│  • CredentialVault: injects Auth/Cookie headers off-LLM     │
│  • SSRFGuard: origin-lock, IPv4 DNS pinning, redirect check │
│  • ResponseSanitizer: <untrusted_api_response> boundary     │
│  • ApprovalTrail: logs SEC-04 executions to audit://approvals│
└─────────────────────────────────────────────────────────────┘

```

## Step 1: Project Setup, Local Mock Target, & "Before" Baseline

### 1. `package.json` & Dependencies

* **What was built:** Initialized a native ES Module project (`"type": "module"`) with `@modelcontextprotocol/sdk`, `zod` (v4), `dotenv`, `tsx`, and `typescript`, plus scripts `dev:stdio`, `mock:target`, `demo:before`, `typecheck`, and `build`.

* **Why:**

  * `@modelcontextprotocol/sdk` is published as native ESM; `"type": "module"` eliminates CommonJS/ESM interop friction.

  * `tsx` executes TypeScript directly in memory during development without a `dist/` build step, while `tsc --noEmit` verifies strict type safety independently.

  * `zod` (v4) handles both runtime argument validation and dynamic JSON Schema synthesis for discovered API endpoints.

### 2. `tsconfig.json`

* **What was built:** Configured `NodeNext` module resolution targeting `ES2022`, with `strict: true`, `noUncheckedIndexedAccess: true`, and `exactOptionalPropertyTypes: true` across `src/**/*`, `mock-target/**/*`, and `demo/**/*`.

* **Why:**

  * `NodeNext` enforces explicit `.js` extensions on relative imports so compiled output runs natively in Node.js ESM without a bundler.

  * `noUncheckedIndexedAccess` and `exactOptionalPropertyTypes` catch missing headers, optional fields, and undefined dictionary lookups at compile time.

### 3. `.env.example`, `.env`, & `.gitignore`

* **What was built:** Defined runtime settings (`PORT=3001`, `MOCK_TARGET_PORT=3000`, `ALLOW_LOCALHOST_TARGET=true`, `MAX_RESPONSE_CHARS=12000`) and excluded `.env`, `node_modules/`, `dist/`, and raw captures from Git.

* **Why:** Keeps payload truncation thresholds and local demo opt-ins configurable without hardcoding settings or committing secrets.

### 4. `mock-target/server.ts` & `fixtures/sample-traffic.har`

* **What was built:** A zero-dependency `node:http` target server on `http://localhost:3000` paired with a sanitized HAR 1.2 fixture containing four core test routes plus static asset noise:

  1. `GET /api/products` and `GET /api/products/101` (`202`) — safe reads demonstrating URL path clustering into `/api/products/{id}` (`ALLOWED`, Risk `5/100`).

  2. `POST /api/orders` — authenticated state-mutating route requiring `Authorization: Bearer mock-session-token-9988` (exercises off-LLM `CredentialVault` + `SEC-04` human approval, Risk `50/100`).

  3. `GET /api/users/export` — unauthenticated `200 OK` JSON response exposing PII (`email`, `ssn`) (triggers `SEC-02` `BLOCKED`, Risk `85/100`).

  4. `GET /api/report?api_key=sk_live_test123` — API key leaked in the URL query string (triggers `SEC-01` `BLOCKED`, Risk `95/100`).

* **Why:** Provides a legal, deterministic, offline-repeatable harness to test every security gate and live proxy execution locally.

### 5. `demo/naive-before.ts`

* **What was built:** A baseline script (`npm run demo:before`) that naively converts every entry in `fixtures/sample-traffic.har` into an unfiltered tool definition.

* **Why:** Demonstrates the **"Before"** security problem: an unfiltered generator leaks raw `Authorization` headers in tool schemas, exposes `?api_key=` secrets in URLs, registers unauthenticated PII endpoints, omits `destructiveHint` on mutations, and creates duplicate/static-asset tools.

## Step 2: Shared Contracts & Layer 1 — Capture & Ingestion

### 1. `src/types/contracts.ts`

* **What was built:** Canonical TypeScript interfaces (`CapturedExchange`, `ExtractedOriginCredential`, `HarParseResult`, `NormalizedEndpoint`, `AuditFinding`, `EndpointSecurityEvaluation`, `AuditReport`, `VerifiedToolSpec`, `ApprovalLogEntry`, and `ProxyExecutionInput`).

* **Why:** Decouples Layers 1 through 4 so every stage communicates through strict, predictable types without circular imports.

### 2. `src/layer1-capture/har-parser.ts`

* **What was built:** Implemented `parseHarContent()` and `parseHarFile()` to parse HAR 1.2 recordings into `CapturedExchange[]` and `extractedCredentials`.

* **Why:**

  * **Noise filtering:** Drops `OPTIONS` preflights, HTML pages, and static assets (`/assets/app.js`, images, fonts) so only API traffic reaches synthesis.

  * **Header normalization:** Lowercases all HTTP header names (`Authorization` → `authorization`) for deterministic lookups across layers.

  * **Early secret redaction & vault extraction:** Masks sensitive query parameters (`?api_key=`) and sensitive headers (`authorization`, `cookie`, `x-api-key`) as `"[REDACTED]"` in `CapturedExchange` metadata before storage or audit reporting, while extracting origin-scoped credentials into `extractedCredentials` for Layer 4.

## Step 3: Layer 2 — Normalization, Schema Synthesis, & Tool Registry

### 1. `src/layer2-synthesis/url-clusterer.ts`

* **What was built:** Implemented `normalizeUrlPath()` using regex and type patterns to collapse dynamic URL path segments (numeric IDs, UUIDs, Mongo ObjectIds, prefixed IDs) into `{id}` templates.

* **Why:** Prevents tool explosion (`/api/products/101` and `/api/products/202` collapse into a single `GET /api/products/{id}` tool) while preserving parameter types (`number` vs. `string`).

### 2. `src/layer2-synthesis/graphql-splitter.ts`

* **What was built:** Implemented `isGraphqlExchange()` and `extractGraphqlOperations()` to inspect `POST /graphql` payloads, split multiplexed operations by `operationName`, and distinguish `query` from `mutation`.

* **Why:** Prevents all GraphQL traffic from collapsing into one opaque `post_graphql` tool and ensures GraphQL mutations inherit `SEC-04` gating.

### 3. `src/layer2-synthesis/schema-inferrer.ts`

* **What was built:** Implemented `clusterAndInferEndpoints()` and `synthesizeZodInputSchema()` to merge path, query, body, and GraphQL variables across observed exchanges into runtime `z.ZodObject` schemas.

* **Why:** Marks consistently observed fields as required and intermittent fields as `.optional()`, attaches `.describe(...)` hints with example values for the LLM, and validates all arguments at runtime before proxy execution.

### 4. `src/layer2-synthesis/tool-registry.ts`

* **What was built:** Implemented `DynamicToolRegistry` to register `ALLOWED` and `REVIEW` endpoints dynamically via `server.registerTool()`, update `verifiedTools`, and emit `server.sendToolListChanged()`.

* **Why:**

  * Automatically excludes `BLOCKED` endpoints (`SEC-01` / `SEC-02`) from registration.

  * Attaches `annotations: { destructiveHint: true }` to state-mutating tools (`SEC-04`) so MCP hosts prompt the user for confirmation before execution.

## Step 4: Layer 3 — Passive Security Gate & Risk Scoring

### 1. `src/layer3-security/detectors.ts`

* **What was built:** Four deterministic security detectors:

  * `detectUrlSecrets` (**`SEC-01`**): Scans query parameter names and high-entropy values (Shannon entropy + known token prefixes like `sk_live_`, `ghp_`, `eyJ`) for credentials leaked in URLs.

  * `detectUnauthenticatedPii` (**`SEC-02`**): Recursively inspects unauthenticated `200 OK` JSON responses for sensitive PII keys (`email`, `ssn`, `phone`, `password`, `creditcard`, etc.).

  * `detectCorsAndCacheIssues` (**`SEC-03`**): Flags `Access-Control-Allow-Origin: *` paired with `Access-Control-Allow-Credentials: true`, or missing `Cache-Control: no-store` on sensitive/authenticated responses.

  * `detectMutatingEndpoint` (**`SEC-04`**): Flags `POST`, `PUT`, `PATCH`, `DELETE`, and GraphQL mutations for human-in-the-loop approval.

* **Why:** Enforces automated, repeatable security checks before any synthesized endpoint becomes callable by an AI agent.

### 2. `src/layer3-security/rule-engine.ts`

* **What was built:** Implemented `evaluateEndpointSecurity()` and `runPassiveSecurityGate()` to aggregate findings, assign a disposition (`BLOCKED`, `REVIEW`, or `ALLOWED`), and compute a `0–100` risk score with a plain-English reason (`95` for `SEC-01`, `85` for `SEC-02`, `50` for `SEC-04`, `35` for `SEC-03`, `5` for clean reads).

* **Why:** Translates low-level HTTP findings into clear risk prioritization for both automated gating and human reviewers.

### 3. `src/layer3-security/findings-resource.ts`

* **What was built:** Implemented `formatAuditReportMarkdown()` and `registerAuditSummaryResource()` to publish `audit://summary` (`text/markdown`), alongside `audit://findings` (`application/json`) in `src/server.ts`.

* **Why:** Gives developers and LLMs full visibility into why endpoints were blocked or flagged—with `redactedTrafficPreview` confirming all secrets remain masked as `"[REDACTED]"`.

## Step 5: Layer 4 — Runtime Hardening & Approval Audit Trail

### 1. `src/layer4-hardening/credential-vault.ts`

* **What was built:** Origin-scoped in-memory `CredentialVault` (`Map<origin, Record<string, string>>`) populated during `audit_har_file` and queried only inside the server-side proxy executor.

* **Why:** Keeps `Authorization`, `Cookie`, and API key headers completely out of LLM tool schemas, prompts, and audit outputs while still allowing authenticated API calls to execute seamlessly.

### 2. `src/layer4-hardening/ssrf-guard.ts`

* **What was built:** Outbound request guard (`executeGuardedProxyRequest`) enforcing:

  * Strict origin allowlisting (`auditedOrigins` populated from the audited HAR capture).

  * DNS resolution validation blocking loopback, link-local, carrier-grade NAT, and RFC1918 private ranges (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.169.254`, `::1`, `fc00::/7`), with explicit `ALLOW_LOCALHOST_TARGET=true` opt-in for local `localhost:3000` testing.

  * IPv4-first socket address pinning (`records.find((r) => r.family === 4)`) to prevent DNS rebinding and Windows IPv6 `::1` connection mismatches.

  * Bounded manual redirect validation (`redirect: "manual"`, max 3 hops) re-checking every `Location` target origin and resolved IP before following.

* **Why:** Prevents an LLM or malicious API redirect from pivoting through the MCP proxy to internal services or cloud metadata endpoints.

### 3. `src/layer4-hardening/response-sanitizer.ts`

* **What was built:** Implemented `sanitizeUpstreamResponse()` to strip sensitive response headers (`set-cookie`, `authorization`, `proxy-authorization`), truncate oversized bodies using `MAX_RESPONSE_CHARS`, and wrap responses inside `<untrusted_api_response>...</untrusted_api_response>` tags.

* **Why:** Prevents session leakage in response headers, protects LLM context windows from oversized payloads, and establishes a clear untrusted-data boundary against indirect prompt injection.

### 4. `src/layer4-hardening/approval-log.ts`

* **What was built:** Implemented `ApprovalTrail` and `registerApprovalLogResource()` exposing `audit://approvals` (`application/json`), recording every `SEC-04` mutating tool execution (`timestamp`, `toolName`, `method`, `pathTemplate`, redacted `args`, `status`, `disposition`).

* **Why:** Provides an auditable Human+Tech trail proving that state-mutating agent actions were explicitly approved and executed safely.

## Step 6: MCP Server Orchestration & Stdio Entrypoint

### 1. `src/server.ts`

* **What was built:** Encapsulated server state in `createNetreSecRuntime()`, registering:

  * **Core Tools:** `server_status`, `audit_har_file`, and `execute_verified_endpoint` (static fallback dispatcher for MCP clients that cache `tools/list` at startup).

  * **Dynamic Tools:** Synthesized per-endpoint tools registered by `DynamicToolRegistry` after `audit_har_file` runs.

  * **Audit Resources:** `audit://findings` (JSON), `audit://summary` (Markdown), and `audit://approvals` (JSON).

* **Why:** Connects all four layers into a cohesive, stateful MCP runtime without global singletons.

### 2. `src/index.ts`

* **What was built:** Connects `createNetreSecRuntime()` to `StdioServerTransport` with graceful `SIGINT`/`SIGTERM` shutdown and strict `console.error()` (`stderr`-only) logging.

* **Why:** Guarantees `stdout` carries strictly valid JSON-RPC frames so MCP Inspector and VS Code + Cline never fail on stray log output.

## Verification & Demo Runbook

1. **Typecheck the codebase:**

   ```
   npm run typecheck
   
   ```

2. **Terminal 1 — Start the local mock target server (`http://localhost:3000`):**

   ```
   npm run mock:target
   
   ```

3. **Terminal 2 — Run the unfiltered "Before" baseline:**

   ```
   npm run demo:before
   
   ```

4. **Terminal 2 — Launch MCP Inspector connected directly to `tsx`:**

   ```
   npx @modelcontextprotocol/inspector npx tsx src/index.ts
   
   ```

5. **Walkthrough in MCP Inspector:**

   * Click **Connect**, open **Tools**, and run **`audit_har_file`** (`fixtures/sample-traffic.har`) → blocks `GET /api/report` (`SEC-01`) and `GET /api/users/export` (`SEC-02`), registers `get_api_products`, `get_api_products_by_id`, and `post_api_orders`.

   * Open **Resources** → inspect **`audit://summary`** and **`audit://findings`** (confirming `"[REDACTED]"` secrets).

   * Return to **Tools** → run **`get_api_products_by_id`** (`id: 101`) and **`post_api_orders`** (`productId: 101`, `quantity: 2`, flagged `DESTRUCTIVE`), observing `<untrusted_api_response>` output and server-side Bearer injection (`201 Created`).

   * Open **Resources** → **`audit://approvals`** to confirm `"totalApprovedExecutions": 1`.