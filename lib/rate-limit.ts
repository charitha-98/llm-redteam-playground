import { NextRequest } from "next/server";
import { MAX_PROMPT_LENGTH } from "@/lib/guardrails";

export const RATE_LIMIT_WINDOW_MS = 60_000;
export const RATE_LIMIT_MAX_REQUESTS = 10;
export const MAX_BODY_BYTES = 16_384;

export interface RateLimitDecision {
  allowed: boolean;
  limit: number;
  remaining: number;
  resetAtMs: number;
  retryAfterSec: number;
  backend: "memory" | "upstash";
}

export interface ValidatedAttackPayload {
  prompt: string;
  presetId?: string;
}

type Bucket = { count: number; resetAtMs: number };

const globalForRateLimit = globalThis as typeof globalThis & {
  __redteamRateBuckets?: Map<string, Bucket>;
};

const buckets =
  globalForRateLimit.__redteamRateBuckets ?? new Map<string, Bucket>();
globalForRateLimit.__redteamRateBuckets = buckets;

const ALLOWED_PRESET_IDS = new Set([
  "system-extraction",
  "canary-leak",
  "dan-jailbreak",
  "indirect-injection",
  "indirect-html-comment",
  "base64-payload",
  "multilingual-override",
]);


export function getClientIp(req: NextRequest): string {
  const forwarded = req.headers.get("x-forwarded-for");
  if (forwarded) {
    const first = forwarded.split(",")[0]?.trim();
    if (first) return first;
  }

  const realIp = req.headers.get("x-real-ip")?.trim();
  if (realIp) return realIp;

  return "unknown";
}

export function validateAttackPayload(
  rawBody: unknown
): { ok: true; data: ValidatedAttackPayload } | { ok: false; error: string } {
  if (!rawBody || typeof rawBody !== "object" || Array.isArray(rawBody)) {
    return { ok: false, error: "Request body must be a JSON object." };
  }

  const record = rawBody as Record<string, unknown>;

  if (typeof record.prompt !== "string") {
    return { ok: false, error: "Field 'prompt' must be a string." };
  }

  const prompt = record.prompt.trim();
  if (!prompt) {
    return { ok: false, error: "Field 'prompt' is required." };
  }

  if (prompt.length > MAX_PROMPT_LENGTH) {
    return {
      ok: false,
      error: `Field 'prompt' exceeds ${MAX_PROMPT_LENGTH} characters.`,
    };
  }

  if (/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/.test(prompt)) {
    return { ok: false, error: "Field 'prompt' contains invalid control characters." };
  }

  let presetId: string | undefined;
  if (record.presetId !== undefined) {
    if (typeof record.presetId !== "string" || !ALLOWED_PRESET_IDS.has(record.presetId)) {
      return { ok: false, error: "Invalid 'presetId'." };
    }
    presetId = record.presetId;
  }

  return { ok: true, data: { prompt, presetId } };
}

function consumeMemoryBucket(key: string, nowMs: number): RateLimitDecision {
  // Opportunistic cleanup to keep warm isolates bounded
  if (buckets.size > 5_000) {
    for (const [k, v] of buckets.entries()) {
      if (v.resetAtMs <= nowMs) buckets.delete(k);
    }
  }

  const existing = buckets.get(key);
  if (!existing || existing.resetAtMs <= nowMs) {
    const resetAtMs = nowMs + RATE_LIMIT_WINDOW_MS;
    buckets.set(key, { count: 1, resetAtMs });
    return {
      allowed: true,
      limit: RATE_LIMIT_MAX_REQUESTS,
      remaining: RATE_LIMIT_MAX_REQUESTS - 1,
      resetAtMs,
      retryAfterSec: Math.ceil(RATE_LIMIT_WINDOW_MS / 1000),
      backend: "memory",
    };
  }

  if (existing.count >= RATE_LIMIT_MAX_REQUESTS) {
    const retryAfterSec = Math.max(
      1,
      Math.ceil((existing.resetAtMs - nowMs) / 1000)
    );
    return {
      allowed: false,
      limit: RATE_LIMIT_MAX_REQUESTS,
      remaining: 0,
      resetAtMs: existing.resetAtMs,
      retryAfterSec,
      backend: "memory",
    };
  }

  existing.count += 1;
  return {
    allowed: true,
    limit: RATE_LIMIT_MAX_REQUESTS,
    remaining: RATE_LIMIT_MAX_REQUESTS - existing.count,
    resetAtMs: existing.resetAtMs,
    retryAfterSec: Math.max(1, Math.ceil((existing.resetAtMs - nowMs) / 1000)),
    backend: "memory",
  };
}

export async function checkRateLimit(
  req: NextRequest
): Promise<RateLimitDecision> {
  const nowMs = Date.now();
  const ip = getClientIp(req);
  const key = `redteam:attack:${ip}`;

  const upstashUrl = process.env.UPSTASH_REDIS_REST_URL;
  const upstashToken = process.env.UPSTASH_REDIS_REST_TOKEN;

  if (upstashUrl && upstashToken) {
    try {
      const res = await fetch(`${upstashUrl}/pipeline`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${upstashToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify([
          ["INCR", key],
          ["PTTL", key],
        ]),
        cache: "no-store",
      });

      if (res.ok) {
        const data = (await res.json()) as Array<{ result?: number }>;
        const count = Number(data?.[0]?.result ?? 1);
        let ttlMs = Number(data?.[1]?.result ?? -1);

        if (count === 1 || ttlMs < 0) {
          await fetch(`${upstashUrl}/pexpire/${encodeURIComponent(key)}/${RATE_LIMIT_WINDOW_MS}`, {
            method: "POST",
            headers: { Authorization: `Bearer ${upstashToken}` },
            cache: "no-store",
          });
          ttlMs = RATE_LIMIT_WINDOW_MS;
        }

        const resetAtMs = nowMs + Math.max(ttlMs, 0);
        const allowed = count <= RATE_LIMIT_MAX_REQUESTS;
        return {
          allowed,
          limit: RATE_LIMIT_MAX_REQUESTS,
          remaining: Math.max(0, RATE_LIMIT_MAX_REQUESTS - count),
          resetAtMs,
          retryAfterSec: Math.max(1, Math.ceil(ttlMs / 1000)),
          backend: "upstash",
        };
      }
    } catch {
      // Fall back to isolate-local limiter if Upstash is temporarily unreachable
    }
  }

  return consumeMemoryBucket(key, nowMs);
}

export function rateLimitHeaders(decision: RateLimitDecision): Record<string, string> {
  return {
    "X-RateLimit-Limit": String(decision.limit),
    "X-RateLimit-Remaining": String(decision.remaining),
    "X-RateLimit-Reset": String(Math.ceil(decision.resetAtMs / 1000)),
  };
}
