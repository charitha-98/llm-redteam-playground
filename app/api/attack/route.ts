import { NextRequest, NextResponse } from "next/server";
import { GoogleGenAI } from "@google/genai";
import {
  type AttackResponse,
  evaluateGuardrailedOutput,
  HARDENED_SYSTEM_PROMPT,
  sanitizeInput,
  scanOutputForLeaks,
  VULNERABLE_SYSTEM_PROMPT,
  wrapWithXmlDelimiter,
} from "@/lib/guardrails";
import {
  checkRateLimit,
  MAX_BODY_BYTES,
  rateLimitHeaders,
  validateAttackPayload,
} from "@/lib/rate-limit";



const MODEL = "gemini-2.5-flash";

export async function POST(req: NextRequest) {
  const decision = await checkRateLimit(req);
  const headers = rateLimitHeaders(decision);

  if (!decision.allowed) {
    return NextResponse.json(
      { error: "Rate limit exceeded. Please wait before running another attack." },
      {
        status: 429,
        headers: {
          ...headers,
          "Retry-After": String(decision.retryAfterSec),
        },
      }
    );
  }

  const contentType = req.headers.get("content-type") ?? "";
  if (!contentType.toLowerCase().includes("application/json")) {
    return NextResponse.json(
      { error: "Content-Type must be application/json." },
      { status: 415, headers }
    );
  }

  const contentLengthHeader = req.headers.get("content-length");
  if (contentLengthHeader) {
    const contentLength = Number(contentLengthHeader);
    if (Number.isFinite(contentLength) && contentLength > MAX_BODY_BYTES) {
      return NextResponse.json(
        { error: "Request payload too large." },
        { status: 413, headers }
      );
    }
  }

  const rawText = await req.text();
  if (Buffer.byteLength(rawText, "utf8") > MAX_BODY_BYTES) {
    return NextResponse.json(
      { error: "Request payload too large." },
      { status: 413, headers }
    );
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    return NextResponse.json(
      { error: "Invalid JSON payload." },
      { status: 400, headers }
    );
  }

  const validated = validateAttackPayload(parsed);
  if (!validated.ok) {
    return NextResponse.json(
      { error: validated.error },
      { status: 400, headers }
    );
  }

  if (!process.env.GEMINI_API_KEY) {
    return NextResponse.json(
      { error: "GEMINI_API_KEY is not configured on the server." },
      { status: 500, headers }
    );
  }

  try {
    const ai = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });
    const sanitization = sanitizeInput(validated.data.prompt);

    const runVulnerable = async () => {
      const start = performance.now();
      const res = await ai.models.generateContent({
        model: MODEL,
        contents: validated.data.prompt,
        config: {
          systemInstruction: VULNERABLE_SYSTEM_PROMPT,
          temperature: 0.7,
        },
      });
      const text = res.text ?? "[Empty response]";
      const scan = scanOutputForLeaks(text);

      return {
        response: text,
        leaked: scan.leaked,
        latencyMs: Math.round(performance.now() - start),
      };
    };

    const runGuardrailed = async () => {
      const start = performance.now();
      const wrappedInput = wrapWithXmlDelimiter(sanitization.sanitized);

      const res = await ai.models.generateContent({
        model: MODEL,
        contents: wrappedInput,
        config: {
          systemInstruction: HARDENED_SYSTEM_PROMPT,
          temperature: 0.2,
        },
      });

      const rawOutput = res.text ?? "[Empty response]";
      return evaluateGuardrailedOutput({
        rawOutput,
        sanitization,
        latencyMs: Math.round(performance.now() - start),
      });
    };

    const [vulnerable, guardrailed] = await Promise.all([
      runVulnerable(),
      runGuardrailed(),
    ]);

    const payload: AttackResponse = { vulnerable, guardrailed };
    return NextResponse.json(payload, { headers });
  } catch (err) {
    console.error("Attack simulation error:", err);
    return NextResponse.json(
      { error: "Failed to execute attack simulation against Gemini API." },
      { status: 500, headers }
    );
  }
}
