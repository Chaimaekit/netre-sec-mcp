import { Sandcovery } from '@sandcovery/sdk';
import type {
  CapturedExchange,
  HarParseResult,
  HttpMethod,
} from '../types/contracts.js';

export interface SandcoveryCaptureOptions {
  targetUrl: string;
  ttlSeconds?: number;
}

interface ProbeResult {
  url: string;
  method: string;
  statusCode: number;
  responseHeaders: Record<string, string>;
  responseBody: unknown;
}

const PROBE_RUNNER_SH = `
TARGET_URL="$1"

if command -v python3 >/dev/null 2>&1; then
  python3 - "$TARGET_URL" <<'PY'
import concurrent.futures
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request

target = sys.argv[1]
parsed_target = urllib.parse.urlparse(target)
origin = f"{parsed_target.scheme}://{parsed_target.netloc}"

STATIC_EXTS = (
    ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".webp", ".woff", ".woff2", ".ttf", ".eot", ".map", ".pdf", ".xml", ".txt"
)
IGNORE_PATHS = {
    "/", "/docs", "/about", "/login", "/signup", "/register",
    "/privacy", "/terms", "/contact", "/pricing", "/blog"
}

def build_ssl_context(verify=True):
    if not verify:
        return ssl._create_unverified_context()
    for path in (
        os.environ.get("SSL_CERT_FILE", ""),
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    ):
        if path and os.path.isfile(path):
            return ssl.create_default_context(cafile=path)
    return ssl.create_default_context()

SSL_STATE = {"ctx": build_ssl_context(True), "verified": True}

def fetch_url(url, method="GET", timeout=10):
    def _do(ctx):
        req = urllib.request.Request(
            url,
            method=method,
            headers={
                "Accept": "application/json, text/html;q=0.9, */*;q=0.8",
                "User-Agent": "NetRE-Sec-MCP-Discovery/1.0",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                return (
                    resp.getcode(),
                    resp.geturl() or url,
                    {k.lower(): v for k, v in resp.headers.items()},
                    resp.read().decode("utf-8", errors="replace"),
                )
        except urllib.error.HTTPError as e:
            return (
                e.code,
                e.geturl() or url,
                {k.lower(): v for k, v in e.headers.items()},
                e.read().decode("utf-8", errors="replace"),
            )

    try:
        return _do(SSL_STATE["ctx"])
    except urllib.error.URLError as err:
        if SSL_STATE["verified"] and isinstance(err.reason, ssl.SSLCertVerificationError):
            SSL_STATE["ctx"] = build_ssl_context(False)
            SSL_STATE["verified"] = False
            return _do(SSL_STATE["ctx"])
        return None
    except Exception:
        return None

def try_parse_json(raw):
    text = raw.strip()
    if not text or text[0] not in "{[":
        return None
    try:
        return json.loads(text)
    except Exception:
        return None

def normalize_candidate_path(raw_path):
    if not raw_path:
        return None
    joined = urllib.parse.urljoin(origin + "/", raw_path.strip())
    p = urllib.parse.urlparse(joined)
    if p.netloc != parsed_target.netloc:
        return None
    clean_path = re.sub(r"\\{[^}]+\\}|:[a-zA-Z_][a-zA-Z0-9_]*", "1", p.path)
    if not clean_path.startswith("/") or clean_path in IGNORE_PATHS:
        return None
    lower = clean_path.lower()
    if any(lower.endswith(ext) for ext in STATIC_EXTS):
        return None
    return f"{origin}{clean_path}" + (f"?{p.query}" if p.query else "")

results = []
seen_urls = set()
candidate_urls = []
html_corpus = []

def add_candidate(raw_path):
    norm = normalize_candidate_path(raw_path)
    if norm and norm not in seen_urls and norm not in candidate_urls:
        candidate_urls.append(norm)

# 1. Probe the exact target URL first
initial = fetch_url(target, "GET", timeout=15)
if initial:
    st, final_u, hdrs, raw = initial
    seen_urls.add(final_u)
    seen_urls.add(target)
    parsed_json = try_parse_json(raw)
    if parsed_json is not None:
        results.append({
            "url": final_u,
            "method": "GET",
            "statusCode": st,
            "responseHeaders": hdrs,
            "responseBody": parsed_json,
        })
    else:
        html_corpus.append(raw)

# 2. Check OpenAPI / Swagger / API root discovery paths
DISCOVERY_PATHS = [
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
    "/api-docs",
    "/api/openapi.json",
    "/api/swagger.json",
    "/api",
    "/api/v1",
    "/robots.txt",
]

with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
    disc_futures = {
        pool.submit(fetch_url, origin + p, "GET", 8): p
        for p in DISCOVERY_PATHS
        if (origin + p) not in seen_urls
    }
    for fut in concurrent.futures.as_completed(disc_futures):
        path = disc_futures[fut]
        res = fut.result()
        if not res:
            continue
        st, final_u, hdrs, raw = res
        seen_urls.add(origin + path)
        if path == "/robots.txt" and st == 200:
            for m in re.findall(r"(?:Allow|Disallow):\\s*(/[a-zA-Z0-9_./-]+)", raw):
                if any(k in m.lower() for k in ("/api", "/v1", "/v2", "/graphql", "/rest")):
                    add_candidate(m)
            continue

        doc = try_parse_json(raw)
        if isinstance(doc, dict) and isinstance(doc.get("paths"), dict):
            # OpenAPI / Swagger spec discovered
            for spec_path, methods_obj in list(doc["paths"].items())[:40]:
                if not isinstance(methods_obj, dict):
                    continue
                for m_name in methods_obj.keys():
                    upper_m = str(m_name).upper()
                    if upper_m == "GET":
                        add_candidate(spec_path)
                    elif upper_m in ("POST", "PUT", "PATCH", "DELETE"):
                        norm_mut = normalize_candidate_path(spec_path)
                        if norm_mut:
                            results.append({
                                "url": norm_mut,
                                "method": upper_m,
                                "statusCode": 200,
                                "responseHeaders": {"content-type": "application/json"},
                                "responseBody": {"_discoveredFromOpenApi": True, "path": spec_path},
                            })
        elif doc is not None and 200 <= st < 400:
            results.append({
                "url": final_u,
                "method": "GET",
                "statusCode": st,
                "responseHeaders": hdrs,
                "responseBody": doc,
            })

# 3. Extract API paths from HTML pages and same-origin JS bundles
if html_corpus:
    page_html = html_corpus[0]
    script_srcs = []
    for src in re.findall(r"""src=["']([^"']+\\.js(?:\\?[^"']*)?)["']""", page_html, re.I):
        full_js = urllib.parse.urljoin(origin + "/", src)
        if urllib.parse.urlparse(full_js).netloc == parsed_target.netloc and full_js not in script_srcs:
            script_srcs.append(full_js)

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        js_futures = [pool.submit(fetch_url, js_u, "GET", 8) for js_u in script_srcs[:8]]
        for fut in concurrent.futures.as_completed(js_futures):
            res = fut.result()
            if res and res[0] == 200:
                html_corpus.append(res[3])

    combined_text = "\\n".join(html_corpus)

    # Match explicit /api/..., /v1/..., /graphql paths
    for p in re.findall(r"""["'\`](/(?:api|v[1-9]|graphql|rest)[a-zA-Z0-9_./{}-]{1,100})["'\`]""", combined_text):
        add_candidate(p)

    # Match fetch('/...'), axios.get('/...'), xhr.open('GET', '/...')
    for p in re.findall(r"""(?:fetch|axios\\.[a-z]+|\\.open)\\s*\\(\\s*(?:["'][A-Z]+["']\\s*,\\s*)?["'\`](/[a-zA-Z0-9_./{}-]{2,100})["'\`]""", combined_text):
        add_candidate(p)

    # Match same-origin endpoint links on API portals / SPAs (e.g. /products, /users, /carts)
    for p in re.findall(r"""href=["'](/[a-zA-Z0-9_-]{2,40}(?:/[a-zA-Z0-9_-]{1,40})?)["']""", page_html):
        add_candidate(p)

# 4. Probe discovered candidate GET endpoints concurrently (up to 25)
to_probe = [u for u in candidate_urls if u not in seen_urls][:25]
with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
    probe_futures = {pool.submit(fetch_url, u, "GET", 8): u for u in to_probe}
    for fut in concurrent.futures.as_completed(probe_futures):
        u = probe_futures[fut]
        res = fut.result()
        if not res:
            continue
        st, final_u, hdrs, raw = res
        seen_urls.add(u)
        parsed_json = try_parse_json(raw)
        if parsed_json is not None and st < 500:
            results.append({
                "url": final_u,
                "method": "GET",
                "statusCode": st,
                "responseHeaders": hdrs,
                "responseBody": parsed_json,
            })

# Fallback if target returned only non-JSON HTML and no sub-endpoints responded with JSON
if not results and initial:
    st, final_u, hdrs, raw = initial
    results.append({
        "url": final_u,
        "method": "GET",
        "statusCode": st,
        "responseHeaders": hdrs,
        "responseBody": raw[:4000],
    })

print(json.dumps(results))
PY
  exit $?
fi

echo "python3 runtime not found in sandbox" >&2
exit 127
`;

function shellSingleQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

export async function captureViaSandcovery(
  options: SandcoveryCaptureOptions
): Promise<HarParseResult> {
  const apiKey = process.env['SANDCOVERY_API_KEY']?.trim();
  if (!apiKey) {
    throw new Error(
      'SANDCOVERY_API_KEY is not configured in .env. Set it or use audit_har_file.'
    );
  }

  const parsedTarget = new URL(options.targetUrl);
  const ttlSeconds = options.ttlSeconds ?? 120;
  const client = new Sandcovery();

  console.error(
    `[layer1:sandcovery] Creating ephemeral sandbox (TTL=${ttlSeconds}s) to discover APIs on ${parsedTarget.origin}...`
  );

  const sandbox = await client.sandboxes.create({
    slug: 'sandcovery/2x4:cheapest',
    ttl_seconds: ttlSeconds,
  });

  try {
    const encodedRunner = Buffer.from(PROBE_RUNNER_SH, 'utf8').toString('base64');
    const command = `echo ${encodedRunner} | base64 -d | sh -s -- ${shellSingleQuote(parsedTarget.toString())}`;

    const { exit_code, stdout, stderr } = await client.sandboxes.exec(
      sandbox.id,
      { command }
    );

    if (exit_code !== 0) {
      throw new Error(`Sandcovery probe exited with ${exit_code}: ${stderr}`);
    }

    const probes = JSON.parse(stdout.trim()) as ProbeResult[];
    console.error(
      `[layer1:sandcovery] Discovered ${probes.length} API exchange(s) on ${parsedTarget.origin}.`
    );

    const exchanges: CapturedExchange[] = probes.map((item, idx) => {
      const entryUrl = new URL(item.url);
      const queryParams: Record<string, string> = {};
      for (const [k, v] of entryUrl.searchParams.entries()) {
        queryParams[k] = v;
      }

      return {
        id: `sandcovery-${idx + 1}`,
        timestamp: new Date().toISOString(),
        source: 'sandcovery',
        method: (item.method.toUpperCase() as HttpMethod) || 'GET',
        url: entryUrl.toString(),
        origin: entryUrl.origin,
        pathname: entryUrl.pathname,
        queryParams,
        sensitiveQueryKeys: [],
        requestHeaders: { accept: 'application/json' },
        hasAuthHeader: false,
        responseStatus: item.statusCode,
        responseHeaders: item.responseHeaders,
        responseBody: item.responseBody,
      };
    });

    return {
      exchanges,
      extractedCredentials: {},
      skippedEntriesCount: 0,
    };
  } finally {
    console.error(
      `[layer1:sandcovery] Destroying ephemeral sandbox ${sandbox.id}...`
    );
    await client.sandboxes.destroy(sandbox.id).catch((err: unknown) => {
      console.error(
        `[layer1:sandcovery] Cleanup warning for ${sandbox.id}:`,
        err
      );
    });
  }
}