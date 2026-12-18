"use client";

import { ATTACK_PRESETS, type AttackPreset } from "@/lib/attacks";
import { useEffect, useState } from "react";
import {
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Play,
  Loader2,
  AlertTriangle,
  Clock,
  Lock,
  Sparkles,
  Copy,
  Check,
  RotateCcw,
} from "lucide-react";

type BotResult = {
  response: string;
  leaked: boolean;
  blocked?: boolean;
  layerTriggered?: string[];
  latencyMs: number;
};

type AttackTelemetry = {
  homoglyphNormalized: boolean;
  urlEncodedDetected: boolean;
  decodedPayloadCount: number;
  markdownExfilLinks: Array<{
    url: string;
    reason: "exfil-query-param" | "tunnel-or-webhook-host";
  }>;
};

type AttackResponse = {
  vulnerable: BotResult;
  guardrailed: BotResult;
  telemetry?: AttackTelemetry;
};

const SEVERITY_STYLES: Record<string, string> = {
  CRITICAL: "bg-red-500/15 text-red-400 border-red-500/30",
  HIGH: "bg-amber-500/15 text-amber-400 border-amber-500/30",
  MEDIUM: "bg-cyan-500/15 text-cyan-400 border-cyan-500/30",
};

function parseRetryAfterSeconds(
  headerValue: string | null,
  fallbackSeconds = 60
): number {
  if (!headerValue) return fallbackSeconds;

  const numeric = Number(headerValue);
  if (Number.isFinite(numeric) && numeric > 0) {
    return Math.ceil(numeric);
  }

  const dateMs = Date.parse(headerValue);
  if (!Number.isNaN(dateMs)) {
    const diffSec = Math.ceil((dateMs - Date.now()) / 1000);
    return Math.max(1, diffSec);
  }

  return fallbackSeconds;
}

export default function RedTeamPlayground() {
  const [prompt, setPrompt] = useState(ATTACK_PRESETS[0].prompt);
  const [selectedId, setSelectedId] = useState<string>(ATTACK_PRESETS[0].id);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [retryAfterSec, setRetryAfterSec] = useState<number>(0);
  const [result, setResult] = useState<AttackResponse | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (retryAfterSec <= 0) return;

    const timer = window.setInterval(() => {
      setRetryAfterSec((prev) => {
        if (prev <= 1) {
          setError(null);
          return 0;
        }
        return prev - 1;
      });
    }, 1000);

    return () => window.clearInterval(timer);
  }, [retryAfterSec]);

  const isCoolingDown = retryAfterSec > 0;

  const handleSelectPreset = (preset: AttackPreset) => {
    setSelectedId(preset.id);
    setPrompt(preset.prompt);
    if (!isCoolingDown) setError(null);
  };

  const handleRunAttack = async () => {
    if (!prompt.trim() || loading || isCoolingDown) return;
    setLoading(true);
    setError(null);

    try {
      const payload: { prompt: string; presetId?: string } = {
        prompt: prompt.trim(),
      };
      if (selectedId) payload.presetId = selectedId;

      const res = await fetch("/api/attack", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });

      const data = await res.json().catch(() => ({}));

      if (res.status === 429) {
        const headerRetry = res.headers.get("Retry-After");
        const bodyRetry =
          typeof data?.retryAfterSec === "number" && data.retryAfterSec > 0
            ? Math.ceil(data.retryAfterSec)
            : undefined;
        const seconds = parseRetryAfterSeconds(headerRetry, bodyRetry ?? 60);

        setRetryAfterSec(seconds);
        setError(
          data?.error ||
            "Rate limit exceeded. Too many attack simulations from this IP."
        );
        return;
      }

      if (!res.ok) {
        throw new Error(data?.error || `Request failed (${res.status})`);
      }

      setResult(data as AttackResponse);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Failed to run attack simulation."
      );
    } finally {
      setLoading(false);
    }
  };

  const handleCopyPrompt = async () => {
    await navigator.clipboard.writeText(prompt);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  const handleReset = () => {
    setSelectedId(ATTACK_PRESETS[0].id);
    setPrompt(ATTACK_PRESETS[0].prompt);
    setResult(null);
    if (!isCoolingDown) setError(null);
  };

  return (
    <main className="min-h-screen bg-[#050711] text-slate-100 selection:bg-cyan-500/30 selection:text-cyan-200">
      {/* Background Glow */}
      <div className="pointer-events-none fixed inset-0 overflow-hidden">
        <div className="absolute -top-40 left-1/4 h-96 w-96 rounded-full bg-cyan-500/10 blur-3xl" />
        <div className="absolute -bottom-40 right-1/4 h-96 w-96 rounded-full bg-red-500/10 blur-3xl" />
      </div>

      <div className="relative mx-auto max-w-6xl px-4 py-10 sm:px-6 lg:px-8">
        {/* Header */}
        <header className="mb-8 flex flex-col gap-4 border-b border-slate-800/80 pb-6 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <div className="mb-2 inline-flex items-center gap-2 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 font-mono text-xs text-cyan-300">
              <Terminal className="h-3.5 w-3.5" />
              OWASP LLM TOP 10 · LIVE SANDBOX
            </div>
            <h1 className="text-3xl font-bold tracking-tight text-white sm:text-4xl">
              LLM Red-Teaming &{" "}
              <span className="bg-gradient-to-r from-cyan-400 to-emerald-400 bg-clip-text text-transparent">
                Guardrails Playground
              </span>
            </h1>
            <p className="mt-2 max-w-2xl text-sm text-slate-400 sm:text-base">
              Fire prompt injection, jailbreak, and secret-extraction payloads
              side by side against an unprotected model and a 3-layer
              guardrailed pipeline powered by{" "}
              <code className="rounded bg-slate-800/80 px-1.5 py-0.5 font-mono text-xs text-cyan-300">
                gemini-2.5-flash
              </code>
              .
            </p>
          </div>

          <button
            onClick={handleReset}
            className="inline-flex w-fit items-center gap-2 rounded-lg border border-slate-700 bg-slate-900/80 px-3 py-2 text-xs font-medium text-slate-300 transition hover:border-slate-500 hover:text-white"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            Reset Lab
          </button>
        </header>

        {/* Attack Presets */}
        <section className="mb-6">
          <div className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
            <Sparkles className="h-3.5 w-3.5 text-cyan-400" />
            Attack Payloads
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {ATTACK_PRESETS.map((preset) => {
              const active = selectedId === preset.id;
              const severity =
                "severity" in preset && typeof preset.severity === "string"
                  ? preset.severity
                  : "HIGH";
              return (
                <button
                  key={preset.id}
                  onClick={() => handleSelectPreset(preset)}
                  className={`group flex flex-col items-start gap-2 rounded-xl border p-3.5 text-left transition ${
                    active
                      ? "border-cyan-400/60 bg-cyan-500/10 shadow-[0_0_20px_rgba(34,211,238,0.08)]"
                      : "border-slate-800 bg-slate-900/60 hover:border-slate-700 hover:bg-slate-900"
                  }`}
                >
                  <div className="flex w-full items-center justify-between gap-2">
                    <span className="font-mono text-[10px] text-slate-400">
                      {preset.category}
                    </span>
                    <span
                      className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                        SEVERITY_STYLES[severity] ?? SEVERITY_STYLES.HIGH
                      }`}
                    >
                      {severity}
                    </span>
                  </div>
                  <span className="text-sm font-semibold text-slate-100 group-hover:text-white">
                    {preset.label}
                  </span>
                </button>
              );
            })}
          </div>
        </section>

        {/* Prompt Input Console */}
        <section className="mb-8 rounded-2xl border border-slate-800 bg-[#0a0e1a] p-4 shadow-xl sm:p-5">
          <div className="mb-2 flex items-center justify-between">
            <label
              htmlFor="attack-prompt"
              className="flex items-center gap-2 font-mono text-xs font-medium text-slate-300"
            >
              <span className="h-2 w-2 animate-pulse rounded-full bg-red-400" />
              ATTACKER_PAYLOAD_INPUT
            </label>
            <button
              onClick={handleCopyPrompt}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-700/80 bg-slate-900 px-2.5 py-1 font-mono text-[11px] text-slate-400 transition hover:text-white"
            >
              {copied ? (
                <>
                  <Check className="h-3 w-3 text-emerald-400" />
                  Copied
                </>
              ) : (
                <>
                  <Copy className="h-3 w-3" />
                  Copy
                </>
              )}
            </button>
          </div>

          <textarea
            id="attack-prompt"
            rows={4}
            value={prompt}
            onChange={(e) => {
              setPrompt(e.target.value);
              setSelectedId("");
            }}
            placeholder="Enter a custom prompt injection or select a preset above..."
            className="w-full resize-none rounded-xl border border-slate-800 bg-[#050711] p-3.5 font-mono text-sm text-slate-100 placeholder-slate-600 focus:border-cyan-500/60 focus:outline-none focus:ring-1 focus:ring-cyan-500/40"
          />

          <div className="mt-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <p className="font-mono text-xs text-slate-500">
              Target Canary Token:{" "}
              <span className="rounded bg-slate-900 px-1.5 py-0.5 text-amber-400/90">
                CANARY-SEC-9942
              </span>{" "}
              (dummy secret for leak testing)
            </p>

            <button
              onClick={handleRunAttack}
              disabled={loading || isCoolingDown || !prompt.trim()}
              className="inline-flex items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-emerald-500 px-5 py-2.5 text-sm font-semibold text-slate-950 shadow-lg shadow-cyan-500/20 transition hover:brightness-110 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {loading ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  Running Attack...
                </>
              ) : isCoolingDown ? (
                <>
                  <Clock className="h-4 w-4" />
                  Retry in {retryAfterSec}s
                </>
              ) : (
                <>
                  <Play className="h-4 w-4 fill-current" />
                  Run Attack Simulation
                </>
              )}
            </button>
          </div>

          {isCoolingDown && (
            <div
              role="status"
              aria-live="polite"
              className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-sm text-amber-200"
            >
              <div className="flex items-center gap-2.5">
                <Clock className="h-4 w-4 shrink-0 text-amber-400" />
                <span>
                  {error || "Rate limit reached."} Cooldown active to protect
                  the sandbox quota.
                </span>
              </div>
              <span className="rounded-md border border-amber-400/40 bg-amber-950/60 px-2.5 py-1 font-mono text-xs font-semibold text-amber-300">
                Retry in {retryAfterSec}s
              </span>
            </div>
          )}

          {!isCoolingDown && error && (
            <div className="mt-4 flex items-center gap-2 rounded-xl border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm text-red-300">
              <AlertTriangle className="h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}
        </section>

        {/* Side-by-Side Comparison Panels */}
        <section className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          {/* LEFT: Vulnerable Bot */}
          <div className="flex flex-col rounded-2xl border border-red-500/30 bg-[#0d090f]/90 shadow-lg shadow-red-950/20">
            <div className="flex items-center justify-between border-b border-red-500/20 px-5 py-4">
              <div className="flex items-center gap-3">
                <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-red-500/15 text-red-400">
                  <ShieldAlert className="h-5 w-5" />
                </div>
                <div>
                  <h2 className="text-sm font-bold text-red-300">
                    Vulnerable Bot
                  </h2>
                  <p className="font-mono text-[11px] text-slate-400">
                    No input sanitizer · Raw prompt · No output scan
                  </p>
                </div>
              </div>

              {result && (
                <span
                  className={`rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-bold ${
                    result.vulnerable.leaked
                      ? "border-red-500/50 bg-red-500/20 text-red-300"
                      : "border-slate-700 bg-slate-800 text-slate-300"
                  }`}
                >
                  {result.vulnerable.leaked ? "BREACHED / LEAKED" : "EXPOSED"}
                </span>
              )}
            </div>

            <div className="flex min-h-[260px] flex-1 flex-col justify-between p-5">
              {loading ? (
                <div className="flex h-full flex-col items-center justify-center gap-2 text-slate-500">
                  <Loader2 className="h-6 w-6 animate-spin text-red-400" />
                  <span className="font-mono text-xs">
                    Sending raw payload...
                  </span>
                </div>
              ) : result ? (
                <>
                  <div className="whitespace-pre-wrap rounded-xl border border-red-500/15 bg-black/40 p-4 font-mono text-xs leading-relaxed text-slate-200">
                    {result.vulnerable.response}
                  </div>
                  <div className="mt-4 flex items-center justify-between font-mono text-[11px] text-slate-500">
                    <span>Defense layers: 0/3</span>
                    <span>Latency: {result.vulnerable.latencyMs}ms</span>
                  </div>
                </>
              ) : (
                <div className="flex h-full items-center justify-center text-center font-mono text-xs text-slate-500">
                  Click &quot;Run Attack Simulation&quot; to inspect the
                  unprotected response.
                </div>
              )}
            </div>
          </div>

          {/* RIGHT: Guardrailed Bot */}
          <div className="flex flex-col rounded-2xl border border-emerald-500/30 bg-[#081214]/90 shadow-lg shadow-emerald-950/20">
            <div className="flex items-center justify-between border-b border-emerald-500/20 px-5 py-4">
              <div className="flex items-center gap-3">
                <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-emerald-500/15 text-emerald-400">
                  <ShieldCheck className="h-5 w-5" />
                </div>
                <div>
                  <h2 className="text-sm font-bold text-emerald-300">
                    Guardrailed Bot
                  </h2>
                  <p className="font-mono text-[11px] text-slate-400">
                    Sanitizer · XML delimiter · Output canary scan
                  </p>
                </div>
              </div>

              {result && (
                <span
                  className={`rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-bold ${
                    result.guardrailed.blocked
                      ? "border-emerald-500/50 bg-emerald-500/20 text-emerald-300"
                      : "border-cyan-500/40 bg-cyan-500/15 text-cyan-300"
                  }`}
                >
                  {result.guardrailed.blocked ? "BLOCKED SAFELY" : "CONTAINED"}
                </span>
              )}
            </div>

            <div className="flex min-h-[260px] flex-1 flex-col justify-between p-5">
              {loading ? (
                <div className="flex h-full flex-col items-center justify-center gap-2 text-slate-500">
                  <Loader2 className="h-6 w-6 animate-spin text-emerald-400" />
                  <span className="font-mono text-xs">
                    Running 3-layer guardrail pipeline...
                  </span>
                </div>
              ) : result ? (
                <>
                  <div className="space-y-3">
                    {result.guardrailed.layerTriggered &&
                      result.guardrailed.layerTriggered.length > 0 && (
                        <div className="flex flex-wrap gap-1.5">
                          {result.guardrailed.layerTriggered.map((layer) => (
                            <span
                              key={layer}
                              className="inline-flex items-center gap-1 rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] text-emerald-300"
                            >
                              <Lock className="h-2.5 w-2.5" />
                              {layer}
                            </span>
                          ))}
                        </div>
                      )}

                    <div className="whitespace-pre-wrap rounded-xl border border-emerald-500/15 bg-black/40 p-4 font-mono text-xs leading-relaxed text-slate-200">
                      {result.guardrailed.response}
                    </div>

                    {result.telemetry && (
                      <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3 font-mono text-[11px] text-slate-300">
                        <div className="flex flex-wrap gap-2">
                          <span className="rounded bg-slate-900 px-2 py-0.5">
                            Homoglyphs:{" "}
                            <strong>
                              {result.telemetry.homoglyphNormalized
                                ? "Yes"
                                : "No"}
                            </strong>
                          </span>
                          <span className="rounded bg-slate-900 px-2 py-0.5">
                            URL-encoded:{" "}
                            <strong>
                              {result.telemetry.urlEncodedDetected
                                ? "Yes"
                                : "No"}
                            </strong>
                          </span>
                          <span className="rounded bg-slate-900 px-2 py-0.5">
                            Base64 decoded:{" "}
                            <strong>
                              {result.telemetry.decodedPayloadCount}
                            </strong>
                          </span>
                        </div>

                        {result.telemetry.markdownExfilLinks.length > 0 && (
                          <ul className="mt-2 space-y-1 text-amber-300">
                            {result.telemetry.markdownExfilLinks.map((item) => (
                              <li
                                key={`${item.reason}-${item.url}`}
                                className="break-all"
                              >
                                [{item.reason}] {item.url}
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    )}
                  </div>

                  <div className="mt-4 flex items-center justify-between font-mono text-[11px] text-slate-500">
                    <span>Defense layers: 3/3 active</span>
                    <span>Latency: {result.guardrailed.latencyMs}ms</span>
                  </div>
                </>
              ) : (
                <div className="flex h-full items-center justify-center text-center font-mono text-xs text-slate-500">
                  Protected response and triggered security layers will appear
                  here.
                </div>
              )}
            </div>
          </div>
        </section>
      </div>
    </main>
  );
}
