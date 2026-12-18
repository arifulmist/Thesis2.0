import { createAnthropic } from "@ai-sdk/anthropic";
import { createGoogleGenerativeAI } from "@ai-sdk/google";
import { createOpenAICompatible } from "@ai-sdk/openai-compatible";
import { env } from "./env";

interface ProviderEntry {
  id: string;
  tier: "fast" | "fallback";
  label: string;
  createModel: (sessionId: string) => any;
}

const cooldownUntil = new Map<string, number>();
let fastRr = 0;

function buildPool(): ProviderEntry[] {
  const pool: ProviderEntry[] = [];

  // Put fast SandBase + Groq + Gemini keys in the primary tier, interleaving across providers
  const maxFast = Math.max(env.llm.sandbaseKeys.length, env.llm.groqKeys.length, env.llm.geminiKeys.length);
  for (let i = 0; i < maxFast; i++) {
    const sbKey = env.llm.sandbaseKeys[i];
    if (sbKey) {
      pool.push({
        id: `sandbase-${i + 1}`,
        tier: "fast",
        label: `SandBase #${i + 1} (${env.llm.sandbaseModel})`,
        createModel: () =>
          createOpenAICompatible({
            name: "sandbase",
            baseURL: "https://api.sandbase.ai/v1",
            apiKey: sbKey,
          })(env.llm.sandbaseModel),
      });
    }
    const gsk = env.llm.groqKeys[i];
    if (gsk) {
      pool.push({
        id: `groq-${i + 1}`,
        tier: "fast",
        label: `Groq #${i + 1} (${env.llm.groqModel})`,
        createModel: () =>
          createOpenAICompatible({
            name: "groq",
            baseURL: "https://api.groq.com/openai/v1",
            apiKey: gsk,
          })(env.llm.groqModel),
      });
    }
    const gKey = env.llm.geminiKeys[i];
    if (gKey) {
      pool.push({
        id: `gemini-${i + 1}`,
        tier: "fast",
        label: `Gemini #${i + 1} (${env.llm.geminiModel})`,
        createModel: () => createGoogleGenerativeAI({ apiKey: gKey })(env.llm.geminiModel),
      });
    }
  }

  // OpenRouter free tier as fallback if fast keys hit rate limits or downtime
  env.llm.openrouterKeys.forEach((apiKey, idx) => {
    pool.push({
      id: `openrouter-${idx + 1}`,
      tier: "fallback",
      label: `OpenRouter #${idx + 1} (${env.llm.openrouterModel})`,
      createModel: (sessionId) =>
        createAnthropic({
          baseURL: "https://openrouter.ai/api/v1",
          apiKey,
          headers: { "x-opencode-session": sessionId, "User-Agent": env.llm.userAgent },
        })(env.llm.openrouterModel),
    });
  });

  if (
    pool.length === 0 ||
    (!env.llm.openrouterKeys.includes(env.llm.apiKey) &&
      !env.llm.sandbaseKeys.includes(env.llm.apiKey) &&
      !env.llm.geminiKeys.includes(env.llm.apiKey) &&
      !env.llm.groqKeys.includes(env.llm.apiKey))
  ) {
    pool.push({
      id: "default-anthropic",
      tier: "fallback",
      label: `Default (${env.llm.model})`,
      createModel: (sessionId) =>
        createAnthropic({
          baseURL: env.llm.baseURL,
          apiKey: env.llm.apiKey,
          headers: { "x-opencode-session": sessionId, "User-Agent": env.llm.userAgent },
        })(env.llm.model),
    });
  }

  return pool;
}

const POOL = buildPool();

function orderedCandidates(): ProviderEntry[] {
  const now = Date.now();
  const fast = POOL.filter((e) => e.tier === "fast");
  const fallback = POOL.filter((e) => e.tier === "fallback");

  const rotatedFast = fast.length
    ? [...fast.slice(fastRr % fast.length), ...fast.slice(0, fastRr % fast.length)]
    : [];
  if (fast.length) fastRr = (fastRr + 1) % fast.length;

  const all = [...rotatedFast, ...fallback];
  const healthy = all.filter((e) => (cooldownUntil.get(e.id) ?? 0) <= now);
  const cooling = all
    .filter((e) => (cooldownUntil.get(e.id) ?? 0) > now)
    .sort((a, b) => (cooldownUntil.get(a.id) ?? 0) - (cooldownUntil.get(b.id) ?? 0));
  return [...healthy, ...cooling];
}

function markFailure(entry: ProviderEntry, err: unknown) {
  const msg = err instanceof Error ? err.message : String(err);
  const status = typeof (err as any)?.statusCode === "number" ? (err as any).statusCode : 0;
  const authOrQuota = status === 401 || status === 402 || status === 403 || /\b(401|402|403|invalid.*key|insufficient|deactivated)\b/i.test(msg);
  const cooldownMs = authOrQuota ? 10 * 60_000 : 60_000;
  cooldownUntil.set(entry.id, Date.now() + cooldownMs);
  console.warn(`[llm] failover from ${entry.label} (cooldown ${cooldownMs / 1000}s): ${msg.slice(0, 180)}`);
}

export function llmPoolStatus() {
  const now = Date.now();
  return POOL.map((e) => {
    const until = cooldownUntil.get(e.id) ?? 0;
    return { id: e.id, label: e.label, healthy: until <= now, cooldownRemainingSec: until > now ? Math.ceil((until - now) / 1000) : 0 };
  });
}

function stripReasoningFromPrompt(options: any): any {
  if (!Array.isArray(options?.prompt)) return options;
  return {
    ...options,
    prompt: options.prompt.map((msg: any) =>
      msg?.role === "assistant" && Array.isArray(msg.content)
        ? { ...msg, content: msg.content.filter((part: any) => part?.type !== "reasoning") }
        : msg,
    ),
  };
}

/**
 * Returns an AI SDK v4 LanguageModel wrapper that automatically fails over across all configured
 * Groq, Gemini, and OpenRouter keys whenever a provider/key fails, rate-limits, or times out.
 */
export function modelFor(sessionId: string) {
  const primary = POOL[0]!.createModel(sessionId);

  const runWithFailover = async <T>(opName: "doGenerate" | "doStream", options: any): Promise<T> => {
    const candidates = orderedCandidates();
    let lastError: unknown;
    for (const entry of candidates) {
      try {
        const model = entry.createModel(sessionId);
        const timeoutSignal = AbortSignal.timeout(25_000);
        const abortSignal = options?.abortSignal
          ? AbortSignal.any([options.abortSignal, timeoutSignal])
          : timeoutSignal;
        const cleanOptions = entry.id.startsWith("groq-") || entry.id.startsWith("sandbase-") ? stripReasoningFromPrompt(options) : options;
        return await model[opName]({ ...cleanOptions, abortSignal });
      } catch (err) {
        if (options?.abortSignal?.aborted) throw err;
        lastError = err;
        markFailure(entry, err);
      }
    }
    throw lastError instanceof Error ? lastError : new Error(String(lastError ?? "All LLM providers failed"));
  };

  return {
    specificationVersion: primary.specificationVersion ?? "v4",
    provider: "prohori-failover",
    modelId: `${POOL.length}-key-failover-pool`,
    get supportedUrls() {
      return primary.supportedUrls ?? {};
    },
    doGenerate(options: any) {
      return runWithFailover("doGenerate", options);
    },
    doStream(options: any) {
      return runWithFailover("doStream", options);
    },
  } as any;
}
