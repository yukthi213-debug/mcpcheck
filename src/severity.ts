/**
 * Risk levels: how bad a finding is if it's real. Separate from error/warn/info, which say whether a
 * finding fails the run (and which users can change per rule in their config); a rule's risk level
 * doesn't change when someone turns it down to a warning.
 */
import { configRules } from "./config-rules/index.js";
import { probeChecks } from "./probe/checks.js";
import { rules } from "./rules/index.js";
import type { CheckMeta, Finding, Severity } from "./types.js";

export const LEVELS = ["critical", "high", "medium", "low"] as const;
export type Level = (typeof LEVELS)[number];

/** Direct routes to stolen credentials, hijacked agents or a compromised machine. */
const CRITICAL = new Set([
  "no-prompt-injection",
  "no-secrets",
  "probe-output-secrets",
  "probe-auth-required",
  "probe-auth-invalid-token",
  "config-no-plaintext-secrets",
  "config-no-remote-script",
  "config-docker-hardening",
]);

/** Serious, but one step removed: they enable an attack rather than being one. */
const HIGH = new Set([
  "no-hidden-characters",
  "code-execution-tool",
  "probe-output-injection",
  "probe-auth-https",
  "probe-auth-token-in-url",
  "probe-auth-origin",
  "probe-auth-cors",
  "config-https-only",
]);

let metaCache: Map<string, CheckMeta> | undefined;
const meta = () => (metaCache ??= new Map<string, CheckMeta>([...rules, ...probeChecks, ...configRules].map((r) => [r.id, r])));

/** Metadata (description, rationale, category) of a built-in check, if there is one. */
export const ruleMeta = (ruleId: string): CheckMeta | undefined => meta().get(ruleId);

/** The risk level of a rule. Plugins and unknown rules fall back to their category and severity. */
export function levelOf(ruleId: string, severity?: Severity): Level {
  if (CRITICAL.has(ruleId)) return "critical";
  if (HIGH.has(ruleId)) return "high";
  const m = meta().get(ruleId);
  const sev = severity ?? (m && m.defaultSeverity !== "off" ? m.defaultSeverity : "warn");
  if (m?.category === "security") return sev === "error" ? "high" : sev === "warn" ? "medium" : "low";
  return sev === "error" ? "medium" : "low";
}

export const rank = (l: Level) => LEVELS.indexOf(l); // 0 = critical

export function isLevel(s: string): s is Level {
  return (LEVELS as readonly string[]).includes(s);
}

export function countLevels(findings: Finding[]): Record<Level, number> {
  const c: Record<Level, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) c[levelOf(f.ruleId, f.severity)]++;
  return c;
}

/** True when any finding is at `threshold` or worse. */
export function reachesLevel(findings: Finding[], threshold: Level): boolean {
  return findings.some((f) => rank(levelOf(f.ruleId, f.severity)) <= rank(threshold));
}

/** GitHub code scanning ranks alerts by this 0-10 score: critical >= 9, high >= 7, medium >= 4. */
export const SECURITY_SCORE: Record<Level, string> = { critical: "9.5", high: "8.0", medium: "5.5", low: "3.0" };
