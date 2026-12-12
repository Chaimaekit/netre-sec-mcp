# NetRE-Sec MCP — MVP Implementation Guide

NetRE-Sec MCP is an **MVP/prototype** for turning observed HTTP traffic into MCP tools and applying a small set of passive security checks. It supports offline HAR 1.2 audits and two optional live-capture providers: BoxLite BrowserBox and Sandcovery. It is not a comprehensive API discovery tool or a production security scanner; the rules are heuristic and should be manually verified.

## End-to-End Architecture Overview

```
  HAR 1.2 / BoxLite BrowserBox / Sandcovery
         │
         ▼
┌─────────────────────────────────────────────────────────────┐
│ Layer 1: Capture & Secret Redaction (HAR / live providers)  │
│  • Filters common static assets & OPTIONS preflights       │
│  • Redacts recognized sensitive headers/query parameters    │
│  • Extracts selected origin-scoped credentials              │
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
│  • SEC-01 (Risk 95): Blocks recognized secret query keys    │
│  • SEC-02 (Risk 85): Blocks detected PII in unauth 2xx data │
│  • SEC-03 (Risk 35): Reviews CORS/cache header conditions   │
│  • SEC-04 (Risk 50): Reviews write methods / GraphQL mut.   │
└─────────────────────────────────────────────────────────────┘
         │  EndpointSecurityEvaluation[] & AuditReport
         ▼
┌─────────────────────────────────────────────────────────────┐
│ Layer 4: Guarded Execution & MCP Primitives                 │
│  • DynamicToolRegistry: registers ALLOWED & REVIEW tools    │
│  • CredentialVault: injects Auth/Cookie headers off-LLM     │
│  • SSRFGuard: origin allowlist, IP checks, redirect re-check │
│  • ResponseSanitizer: <untrusted_api_response> boundary     │
│  • ApprovalTrail: logs SEC-04 executions to audit://approvals│
└─────────────────────────────────────────────────────────────┘

```

The diagram describes the intended pipeline, not a guarantee of complete discovery or vulnerability coverage. See **Current MVP Behavior and Limitations** below before using live capture.

## Step 1: Project Setup, Local Mock Target, & "Before" Baseline

### 1. `package.json` & Dependencies

* **What was built:** Initialized a native ES Module project (`"type": "module"`) with `@modelcontextprotocol/sdk`, `zod` (v4), `dotenv`, `tsx`, and `typescript`, plus scripts for stdio/HTTP development, the mock target, the naive demo, typechecking, and building. BoxLite is accessed over its REST API; Sandcovery uses `@sandcovery/sdk`.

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

* **What was built:** Added `.env.example` for runtime settings and `.gitignore` rules for local secrets, generated output, and captures. Keep actual API keys and HAR files containing session data out of source control.

* **Why:** Keeps payload truncation thresholds and local demo opt-ins configurable without hardcoding settings or committing secrets.

### 4. `mock-target/server.ts` & `fixtures/sample-traffic.har`

* **What was built:** A zero-dependency `node:http` target server on `http://localhost:3000` paired with a sanitized HAR 1.2 fixture containing four core test routes plus static asset noise:

  1. `GET /api/products` and `GET /api/products/101` (`202`) — safe reads demonstrating URL path clustering into `/api/products/{id}` (`ALLOWED`, Risk `5/100`).

  2. `POST /api/orders` — authenticated state-mutating route requiring `Authorization: Bearer mock-session-token-9988` (exercises off-LLM `CredentialVault` + `SEC-04` review annotation, Risk `50/100`).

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

  * **Noise filtering:** Drops `OPTIONS` preflights and common static assets. This is a heuristic filter, not a guarantee that every remaining exchange is an API endpoint.

  * **Header normalization:** Lowercases all HTTP header names (`Authorization` → `authorization`) for deterministic lookups across layers.

  * **Early secret redaction & vault extraction:** Recognizes configured sensitive query names/value patterns and a fixed set of sensitive headers, masks them in exchange metadata, and extracts selected request headers into origin-scoped credentials for Layer 4. This is pattern-based, not exhaustive; inspect and protect raw HAR files before using them.

The BoxLite and Sandcovery live-capture providers apply their own exchange filtering and redaction before returning `CapturedExchange[]`; their behavior is not identical to the HAR parser.

### 3. Live capture providers

`capture_target_traffic` checks `/.well-known/mcp` first. If it finds a valid manifest, it returns the manifest details and skips capture; it does not connect to that server or import its tools.

If no manifest is found, the server selects BoxLite when `BLK_API_KEY` or `BOXLITE_API_KEY` is configured; otherwise it uses Sandcovery and requires `SANDCOVERY_API_KEY`.

* **BoxLite BrowserBox (`boxlite-capture.ts`):** Launches an ephemeral Chromium microVM, loads the supplied URL, and records matching browser network responses. It does not sign in, click through the application, or reproduce a user's authenticated session automatically.
* **Sandcovery (`sandcovery-capture.ts`):** Uses a remote sandbox to inspect the supplied URL, check common API/OpenAPI paths, and derive candidate paths from available page/JavaScript content. Candidate probing is bounded and heuristic; it is not a full crawler. Some non-GET paths found in an OpenAPI document are represented as inferred observations rather than requests made to the target.

For authenticated or interaction-dependent APIs, capture a HAR after performing the relevant workflow in a browser and use `audit_har_file`. The HAR must be readable by the MCP server process. If `harPath` is omitted, the tool uses `fixtures/sample-traffic.har`.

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

  * Attaches `annotations: { destructiveHint: true }` to tools flagged by `SEC-04`. An MCP host may use this hint to request confirmation; the annotation alone does not enforce approval.

## Step 4: Layer 3 — Passive Security Gate & Risk Scoring

### 1. `src/layer3-security/detectors.ts`

* **What was built:** Four deterministic, heuristic security detectors:

  * `detectUrlSecrets` (**`SEC-01`**): Blocks query parameters with recognized sensitive names or configured secret-value prefixes. It is not a general entropy-based secret detector.

  * `detectUnauthenticatedPii` (**`SEC-02`**): Checks unauthenticated 2xx responses for a fixed set of PII field names and email/SSN patterns. The recursive inspection is bounded, so it can miss other formats or deeper/larger data.

  * `detectCorsAndCacheIssues` (**`SEC-03`**): Reviews wildcard `Access-Control-Allow-Origin` and missing `Cache-Control: no-store` headers. The current implementation applies these checks broadly; a finding is not, by itself, proof of exploitable CORS or sensitive caching.

  * `detectMutatingEndpoint` (**`SEC-04`**): Marks every HTTP `POST`, `PUT`, `PATCH`, or `DELETE`, plus GraphQL mutations, for review. It does not determine whether an operation actually changes state.

* **Why:** Applies consistent triage rules before endpoints are registered. `BLOCKED` endpoints are not registered; `REVIEW` endpoints are registered with review/destructive annotations. The MCP host's handling of those annotations determines whether it prompts for confirmation.

### 2. `src/layer3-security/rule-engine.ts`

* **What was built:** Implemented `evaluateEndpointSecurity()` and `runPassiveSecurityGate()` to aggregate findings and assign `BLOCKED`, `REVIEW`, or `ALLOWED`. Scores use the highest matching rule score (`95` for `SEC-01`, `85` for `SEC-02`, `50` for `SEC-04`, `35` for `SEC-03`, and `5` when no findings are present); they are triage values, not calibrated likelihoods.

* **Why:** Translates low-level HTTP findings into clear risk prioritization for both automated gating and human reviewers.

### 3. `src/layer3-security/findings-resource.ts`

* **What was built:** Implemented `formatAuditReportMarkdown()` and `registerAuditSummaryResource()` to publish `audit://summary` (`text/markdown`), alongside `audit://findings` (`application/json`) in `src/server.ts`.

* **Why:** Gives developers and LLMs the observed rule evidence and a redacted traffic preview. Redaction uses fixed patterns and header lists and is not guaranteed to catch every credential; never treat the report as a safe substitute for protecting the original HAR.

## Step 5: Layer 4 — Runtime Hardening & Approval Audit Trail

### 1. `src/layer4-hardening/credential-vault.ts`

* **What was built:** Origin-scoped in-memory `CredentialVault` (`Map<origin, Record<string, string>>`) populated during `audit_har_file` and queried only inside the server-side proxy executor.

* **Why:** Keeps the supported `Authorization`, `Cookie`, `x-api-key`, and `x-auth-token` request headers out of tool schemas and injects vaulted values server-side. The current allowlist is finite; provider-specific or custom credential headers may not be recognized.

### 2. `src/layer4-hardening/ssrf-guard.ts`

* **What was built:** Outbound request guard (`executeGuardedProxyRequest`) enforcing:

  * Strict origin allowlisting (`auditedOrigins` populated from the audited HAR capture).

  * DNS resolution validation blocking loopback, link-local, carrier-grade NAT, and RFC1918 private ranges (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.169.254`, `::1`, `fc00::/7`), with explicit `ALLOW_LOCALHOST_TARGET=true` opt-in for local `localhost:3000` testing.

  * IPv4-first socket address pinning (`records.find((r) => r.family === 4)`) to prevent DNS rebinding and Windows IPv6 `::1` connection mismatches.

  * Bounded manual redirect validation re-checking every `Location` target origin and resolved IP before following (default maximum: 5 hops).

* **Why:** Reduces SSRF risk for proxy requests. This control does not replace deployment-level network egress restrictions.

### 3. `src/layer4-hardening/response-sanitizer.ts`

* **What was built:** Implemented `sanitizeUpstreamResponse()` to strip the configured sensitive response headers (`set-cookie`, `authorization`, `proxy-authorization`, `x-api-key`, `x-auth-token`), truncate oversized bodies using `MAX_RESPONSE_CHARS`, and wrap responses inside `<untrusted_api_response>...</untrusted_api_response>` tags.

* **Why:** Prevents session leakage in response headers, protects LLM context windows from oversized payloads, and establishes a clear untrusted-data boundary against indirect prompt injection.

### 4. `src/layer4-hardening/approval-log.ts`

* **What was built:** Implemented `ApprovalTrail` and `registerApprovalLogResource()` exposing `audit://approvals` (`application/json`), recording executions of tools marked `destructiveHint` (`timestamp`, `toolName`, `method`, `pathTemplate`, redacted `args`, `status`, `disposition`). The server records execution; whether the MCP host obtains a human confirmation depends on that host.

* **Why:** Provides an execution audit trail for tools marked as potentially destructive.

## Step 6: MCP Server Orchestration & Stdio Entrypoint

### 1. `src/server.ts`

* **What was built:** Encapsulated server state in `createNetreSecRuntime()`, registering:

  * **Core Tools:** `server_status`, `audit_har_file`, and `execute_verified_endpoint` (static fallback dispatcher for MCP clients that cache `tools/list` at startup).

  * **Dynamic Tools:** Synthesized per-endpoint tools registered by `DynamicToolRegistry` after `audit_har_file` or `capture_target_traffic` runs.

  * **Audit Resources:** `audit://findings` (JSON), `audit://summary` (Markdown), and `audit://approvals` (JSON).

* **Why:** Connects the layers into a stateful MCP runtime. Audit state, registered tools, and vaulted credentials are held in memory for the lifetime of the runtime/session.

### 2. `src/index.ts`

* **What was built:** Connects `createNetreSecRuntime()` to `StdioServerTransport` with graceful `SIGINT`/`SIGTERM` shutdown and strict `console.error()` (`stderr`-only) logging.

* **Why:** Guarantees `stdout` carries strictly valid JSON-RPC frames so MCP Inspector and VS Code + Cline never fail on stray log output.

## Verification & Demo Runbook

1. **Typecheck the codebase:**

   ```
   npm run typecheck
   
   ```

   The `npm test` script is currently a placeholder; it does not run an automated test suite.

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

   * Return to **Tools** → run **`get_api_products_by_id`** (`id: 101`). Only if you intend to change the mock target's state, run **`post_api_orders`** (`productId: 101`, `quantity: 2`, flagged `DESTRUCTIVE`). Observe the sanitized response and server-side credential handling.

   * Open **Resources** → **`audit://approvals`** to inspect the execution audit trail.

## Current MVP Behavior and Limitations

* This is a prototype for controlled testing, not a comprehensive vulnerability scanner or production security certification tool.
* Only capture or execute requests against systems you own or are explicitly authorized to test. Live capture sends requests to the supplied URL; the Sandcovery provider may also probe candidate paths.
* Captures contain observed or heuristically inferred exchanges only. A zero-endpoint report means no usable exchanges were captured; it does not mean the target is secure.
* Live capture does not automatically authenticate or exercise all user flows. Use a HAR recorded after performing the relevant actions for authenticated or interaction-dependent endpoints.
* Security rules are limited heuristics and can produce false positives and false negatives. Verify findings against the application and its expected behavior.
* `destructiveHint` is an MCP annotation. Whether a human confirmation is required depends on the connected MCP host; the server records executions but does not independently prove a user's approval.
* HAR files may contain cookies, API keys, personal data, and request/response bodies. Keep them private, avoid committing them, and revoke or expire credentials if exposed.
* The Sandcovery runner retries some certificate-verification errors with TLS verification disabled. Treat this behavior as development-only; do not use that provider path for production assessment until the fallback is removed.
* `npm run typecheck` and `npm run build` are available. The `npm test` script is not yet a real test suite.