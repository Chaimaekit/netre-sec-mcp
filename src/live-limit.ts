// Daily cap on live sandbox captures (the only action that spends sandbox API keys).

export const LIMIT_MESSAGE =
  'The auditing limit has been reached. Only the testing samples can be used now.';

const local = new Map<string, number>();

/** Counts one capture and returns true while today's total is within the limit. */
export async function takeLiveCaptureSlot(): Promise<boolean> {
  const limit = Number(process.env['LIVE_CAPTURE_LIMIT'] ?? 10);
  const url =
    process.env['UPSTASH_REDIS_REST_URL'] ?? process.env['KV_REST_API_URL'];
  const token =
    process.env['UPSTASH_REDIS_REST_TOKEN'] ?? process.env['KV_REST_API_TOKEN'];
  const key = `netre:captures:${new Date().toISOString().slice(0, 10)}`;

  if (url && token) {
    try {
      const res = await fetch(`${url}/incr/${key}`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      const data = (await res.json()) as { result?: unknown };
      return typeof data.result === 'number' && data.result <= limit;
    } catch (error: unknown) {
      console.error('[netre-sec-mcp] Limit store unreachable:', error);
      return false;
    }
  }

  // On Vercel, memory counters reset and are not shared, so refuse without a store.
  if (process.env['VERCEL_ENV']) {
    return false;
  }

  const count = (local.get(key) ?? 0) + 1;
  local.set(key, count);
  return count <= limit;
}