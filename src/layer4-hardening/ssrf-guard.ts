import dns from 'node:dns';
import { lookup as dnsLookup } from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import type net from 'node:net';
import type { HttpMethod } from '../types/contracts.js';

export interface ResolvedTargetAddress {
  address: string;
  family: 4 | 6;
}

export interface SsrfValidationOptions {
  auditedOrigins: ReadonlySet<string>;
  allowLocalhostTarget: boolean;
}

export interface PinnedProxyRequest {
  method: HttpMethod;
  url: string;
  headers: Record<string, string>;
  body?: string;
  timeoutMs?: number;
  maxRedirects?: number;
}

export interface PinnedProxyResponse {
  finalUrl: string;
  status: number;
  headers: Record<string, string>;
  bodyText: string;
}

const LOOPBACK_HOSTNAMES: ReadonlySet<string> = new Set([
  'localhost',
  '127.0.0.1',
  '::1',
  '[::1]',
]);

function parseIpv4Octets(ip: string): [number, number, number, number] | null {
  const parts = ip.split('.');
  if (parts.length !== 4) {
    return null;
  }
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) {
      return null;
    }
    const num = Number(part);
    if (!Number.isInteger(num) || num < 0 || num > 255) {
      return null;
    }
    octets.push(num);
  }
  const a = octets[0];
  const b = octets[1];
  const c = octets[2];
  const d = octets[3];
  if (a === undefined || b === undefined || c === undefined || d === undefined) {
    return null;
  }
  return [a, b, c, d];
}

export function isBlockedIpAddress(
  rawIp: string,
  allowLoopback: boolean
): { blocked: boolean; reason?: string } {
  const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, '');

  // Handle IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1 or ::ffff:7f00:1)
  if (ip.startsWith('::ffff:')) {
    const mappedPart = ip.slice('::ffff:'.length);
    if (mappedPart.includes('.')) {
      return isBlockedIpAddress(mappedPart, allowLoopback);
    }
    const hexGroups = mappedPart.split(':');
    if (hexGroups.length === 2 && hexGroups[0] && hexGroups[1]) {
      const high = parseInt(hexGroups[0], 16);
      const low = parseInt(hexGroups[1], 16);
      if (!Number.isNaN(high) && !Number.isNaN(low)) {
        const reconstructed = `${(high >> 8) & 0xff}.${high & 0xff}.${(low >> 8) & 0xff}.${low & 0xff}`;
        return isBlockedIpAddress(reconstructed, allowLoopback);
      }
    }
  }

  const ipv4 = parseIpv4Octets(ip);
  if (ipv4) {
    const [a, b] = ipv4;

    if (a === 127) {
      return allowLoopback
        ? { blocked: false }
        : { blocked: true, reason: `Loopback IPv4 range 127.0.0.0/8 (${ip}) is blocked` };
    }
    if (a === 0) {
      return { blocked: true, reason: `Unspecified IPv4 range 0.0.0.0/8 (${ip}) is blocked` };
    }
    if (a === 10) {
      return { blocked: true, reason: `Private RFC1918 range 10.0.0.0/8 (${ip}) is blocked` };
    }
    if (a === 172 && b >= 16 && b <= 31) {
      return { blocked: true, reason: `Private RFC1918 range 172.16.0.0/12 (${ip}) is blocked` };
    }
    if (a === 192 && b === 168) {
      return { blocked: true, reason: `Private RFC1918 range 192.168.0.0/16 (${ip}) is blocked` };
    }
    if (a === 169 && b === 254) {
      return {
        blocked: true,
        reason: `Link-local / cloud metadata range 169.254.0.0/16 (${ip}) is blocked`,
      };
    }
    if (a === 100 && b >= 64 && b <= 127) {
      return { blocked: true, reason: `Carrier-grade NAT range 100.64.0.0/10 (${ip}) is blocked` };
    }
    if (a >= 224) {
      return { blocked: true, reason: `Multicast/reserved IPv4 range (${ip}) is blocked` };
    }

    return { blocked: false };
  }

  // IPv6 checks
  if (ip === '::1' || ip === '0:0:0:0:0:0:0:1') {
    return allowLoopback
      ? { blocked: false }
      : { blocked: true, reason: `Loopback IPv6 address ::1 is blocked` };
  }
  if (ip === '::' || ip === '0:0:0:0:0:0:0:0') {
    return { blocked: true, reason: 'Unspecified IPv6 address :: is blocked' };
  }
  if (ip.startsWith('fc') || ip.startsWith('fd')) {
    return { blocked: true, reason: `Unique local IPv6 range fc00::/7 (${ip}) is blocked` };
  }
  if (
    ip.startsWith('fe8') ||
    ip.startsWith('fe9') ||
    ip.startsWith('fea') ||
    ip.startsWith('feb')
  ) {
    return { blocked: true, reason: `Link-local IPv6 range fe80::/10 (${ip}) is blocked` };
  }

  return { blocked: false };
}

export async function validateAndResolveTarget(
  targetUrlString: string,
  options: SsrfValidationOptions
): Promise<{ parsedUrl: URL; resolved: ResolvedTargetAddress }> {
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(targetUrlString);
  } catch {
    throw new Error(`SSRF Guard: Invalid target URL "${targetUrlString}".`);
  }

  if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
    throw new Error(`SSRF Guard: Unsupported protocol "${parsedUrl.protocol}".`);
  }

  if (options.auditedOrigins.size === 0) {
    throw new Error('SSRF Guard: No audited origins are registered. Run audit_har_file first.');
  }

  if (!options.auditedOrigins.has(parsedUrl.origin)) {
    throw new Error(
      `SSRF Guard: Target origin "${parsedUrl.origin}" is not in the audited origin allowlist (${Array.from(options.auditedOrigins).join(', ')}).`
    );
  }

  const rawHostname = parsedUrl.hostname.toLowerCase();
  const bareHostname = rawHostname.replace(/^\[|\]$/g, '');
  const isExplicitLocalhost = LOOPBACK_HOSTNAMES.has(rawHostname);
  const allowLoopback = options.allowLocalhostTarget && isExplicitLocalhost;

  if (isExplicitLocalhost && !options.allowLocalhostTarget) {
    throw new Error(
      `SSRF Guard: Localhost target "${rawHostname}" is blocked (ALLOW_LOCALHOST_TARGET is not enabled).`
    );
  }

  // If hostname is already an IP literal, validate directly without DNS lookup
  const literalCheck = parseIpv4Octets(bareHostname);
  if (literalCheck !== null || bareHostname.includes(':')) {
    const verdict = isBlockedIpAddress(bareHostname, allowLoopback);
    if (verdict.blocked) {
      throw new Error(`SSRF Guard: ${verdict.reason ?? 'Blocked IP literal'}`);
    }
    return {
      parsedUrl,
      resolved: {
        address: bareHostname,
        family: bareHostname.includes(':') ? 6 : 4,
      },
    };
  }

  const records = await dnsLookup(bareHostname, { all: true, verbatim: true });
  if (records.length === 0) {
    throw new Error(`SSRF Guard: DNS resolution returned no records for "${bareHostname}".`);
  }

  for (const record of records) {
    const verdict = isBlockedIpAddress(record.address, allowLoopback);
    if (verdict.blocked) {
      throw new Error(
        `SSRF Guard: Hostname "${bareHostname}" resolved to blocked address ${record.address} (${verdict.reason ?? 'restricted range'}).`
      );
    }
  }

  const primary = records.find((r) => r.family === 4) ?? records[0];
  if (!primary) {
    throw new Error(`SSRF Guard: No valid DNS record selected for "${bareHostname}".`);
  }

  return {
    parsedUrl,
    resolved: {
      address: primary.address,
      family: primary.family === 6 ? 6 : 4,
    },
  };
}

function sendSinglePinnedHop(
  parsedUrl: URL,
  resolved: ResolvedTargetAddress,
  method: HttpMethod,
  headers: Record<string, string>,
  body: string | undefined,
  timeoutMs: number
): Promise<PinnedProxyResponse> {
  return new Promise((resolvePromise, rejectPromise) => {
    const isHttps = parsedUrl.protocol === 'https:';
    const transportModule = isHttps ? https : http;

    const outgoingHeaders: Record<string, string> = {
      ...headers,
      host: parsedUrl.host,
    };

    if (body !== undefined && outgoingHeaders['content-length'] === undefined) {
      outgoingHeaders['content-length'] = String(Buffer.byteLength(body, 'utf8'));
    }

    const pinnedLookup: net.LookupFunction = (_hostname, options, callback) => {
      if (typeof options === 'object' && options !== null && 'all' in options && options.all) {
        (callback as unknown as (err: null, addresses: dns.LookupAddress[]) => void)(null, [
          { address: resolved.address, family: resolved.family },
        ]);
        return;
      }
      callback(null, resolved.address, resolved.family);
    };

    const requestOptions: https.RequestOptions = {
      protocol: parsedUrl.protocol,
      hostname: parsedUrl.hostname,
      port: parsedUrl.port || (isHttps ? 443 : 80),
      path: `${parsedUrl.pathname}${parsedUrl.search}`,
      method,
      headers: outgoingHeaders,
      lookup: pinnedLookup,
      timeout: timeoutMs,
      ...(isHttps ? { servername: parsedUrl.hostname } : {}),
    };

    const req = transportModule.request(requestOptions, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (chunk: Buffer | string) => {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      });
      res.on('end', () => {
        const flatHeaders: Record<string, string> = {};
        for (const [k, v] of Object.entries(res.headers)) {
          if (typeof v === 'string') {
            flatHeaders[k.toLowerCase()] = v;
          } else if (Array.isArray(v)) {
            flatHeaders[k.toLowerCase()] = v.join(', ');
          }
        }

        resolvePromise({
          finalUrl: parsedUrl.toString(),
          status: res.statusCode ?? 0,
          headers: flatHeaders,
          bodyText: Buffer.concat(chunks).toString('utf8'),
        });
      });
    });

    req.on('timeout', () => {
      req.destroy(new Error(`Upstream request timed out after ${timeoutMs}ms`));
    });

    req.on('error', (err) => {
      rejectPromise(err);
    });

    if (body !== undefined) {
      req.write(body, 'utf8');
    }
    req.end();
  });
}

export async function executeGuardedProxyRequest(
  request: PinnedProxyRequest,
  validationOptions: SsrfValidationOptions
): Promise<PinnedProxyResponse> {
  const maxRedirects = request.maxRedirects ?? 5;
  const timeoutMs = request.timeoutMs ?? 15000;

  let currentUrl = request.url;
  let currentMethod: HttpMethod = request.method;
  let currentBody: string | undefined = request.body;
  const currentHeaders: Record<string, string> = { ...request.headers };

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const { parsedUrl, resolved } = await validateAndResolveTarget(
      currentUrl,
      validationOptions
    );

    const response = await sendSinglePinnedHop(
      parsedUrl,
      resolved,
      currentMethod,
      currentHeaders,
      currentBody,
      timeoutMs
    );

    const isRedirect =
      response.status === 301 ||
      response.status === 302 ||
      response.status === 303 ||
      response.status === 307 ||
      response.status === 308;

    if (!isRedirect) {
      return response;
    }

    const locationHeader = response.headers['location'];
    if (!locationHeader) {
      return response;
    }

    if (hop === maxRedirects) {
      throw new Error(`SSRF Guard: Exceeded maximum redirect hops (${maxRedirects}).`);
    }

    const nextUrl = new URL(locationHeader, parsedUrl.toString()).toString();
    console.error(
      `[layer4:ssrf-guard] Re-validating manual redirect hop ${hop + 1}: ${nextUrl}`
    );

    if (
      response.status === 303 ||
      ((response.status === 301 || response.status === 302) && currentMethod === 'POST')
    ) {
      currentMethod = 'GET';
      currentBody = undefined;
      delete currentHeaders['content-length'];
      delete currentHeaders['content-type'];
    }

    currentUrl = nextUrl;
  }

  throw new Error('SSRF Guard: Redirect loop terminated unexpectedly.');
}