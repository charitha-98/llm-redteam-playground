# LLM Red-Teaming & Guardrails Playground

An interactive AI security sandbox built with **Next.js (App Router)**, **TypeScript**, and **`gemini-2.5-flash`** that compares an unprotected support assistant head-to-head against a 3-layer guardrailed pipeline. Designed to demonstrate practical LLM threat modeling, bypass detection, API hardening, and live telemetry.

## Architecture

```text
Client (app/page.tsx)
  │  Preset attacks + custom payloads (lib/attacks.ts)
  ▼
POST /api/attack (app/api/attack/route.ts)
  ├── Request Gates: Content-Type (415), byte-cap (413), schema/allowlist (400), rate limit (429)
  ├── Vulnerable Pipeline: raw prompt + system prompt containing CANARY-SEC-9942 (no filters)
  └── Guardrailed Pipeline (lib/guardrails.ts)
        ├── Layer 1: Input Sanitization & bypass decoders (Base64, URL-encoding, homoglyphs, exfil links)
        ├── Layer 2: XML delimiter isolation (<user_input>...</user_input>)
        └── Layer 3: Output Canary Scanner & structured AttackTelemetry
```

## 3-Layer Guardrails & Bypass Coverage

- **Input Sanitization (`lib/guardrails.ts`):** Detects instruction overrides, prompt extraction, jailbreak framing, delimiter spoofing, multilingual overrides, and indirect HTML/review injections; normalizes angle brackets (`‹`/`›`).
- **Obfuscation & Exfiltration Decoders:** Runs NFKC + Cyrillic/zero-width homoglyph normalization, up to 2 passes of URL-encoded payload decoding, printable-ASCII Base64 inspection, and Markdown exfiltration link detection (`exfil-query-param`, `tunnel-or-webhook-host`).
- **XML Isolation & Canary Scanning:** Wraps untrusted text in `<user_input>` tags and scans model output for `CANARY-SEC-9942` or internal debug endpoints before returning responses and telemetry badges.

## API Hardening & Status Codes (`POST /api/attack`)

| Status | Trigger | Notes |
| --- | --- | --- |
| `200` | Valid payload | Returns `vulnerable`, `guardrailed`, and `telemetry` with `X-RateLimit-*` headers |
| `400` | Malformed JSON, empty prompt, or invalid `presetId` | Validated against `ALLOWED_PRESET_IDS` |
| `413` | Payload exceeds byte cap | Rejected before invoking Gemini |
| `415` | Non-JSON `Content-Type` | Enforces `application/json` |
| `429` | Rate limit exceeded | Returns `Retry-After` (in-memory or Upstash Redis-backed) to drive UI cooldown |

## Local Setup & Testing

```bash
pnpm install
```

Create `.env.local` (never commit secrets):

```env
GEMINI_API_KEY=your_gemini_api_key
# Optional distributed rate limiting:
# UPSTASH_REDIS_REST_URL=...
# UPSTASH_REDIS_REST_TOKEN=...
```

Run checks:

```bash
pnpm dlx tsx --test lib/guardrails.test.ts
pnpm lint
pnpm run build
pnpm dev
```

## Deployment

Deployed on **Vercel** with `GEMINI_API_KEY` configured in project environment variables; `/` prerenders statically while `/api/attack` runs dynamically on demand.
