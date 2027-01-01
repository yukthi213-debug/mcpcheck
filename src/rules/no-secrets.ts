import { defineRule, toolStrings, truncate } from "./util.js";

// "End of token": \b fails after a trailing "-" or "_", which key alphabets allow.
const E = "(?![A-Za-z0-9_-])";
const re = (src: string, flags = "") => new RegExp(src.replaceAll("$E", E), flags);

/**
 * Add patterns here. Keep them specific: false positives make people turn the rule off.
 * Verified against random keys in every format and legitimate look-alikes: npm run verify:secrets.
 */
export const SECRET_PATTERNS: Array<{ name: string; re: RegExp }> = [
  { name: "AWS access key", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { name: "AWS secret access key", re: re(String.raw`(?:aws_secret_access_key|secretaccesskey|aws_secret_key)["']?\s*[:=]\s*["']?[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])`, "i") },
  { name: "GitHub token", re: re(String.raw`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}$E|\bgithub_pat_[A-Za-z0-9_]{60,}$E`) },
  { name: "GitLab token", re: re(String.raw`\bgl(?:pat|dt|rt|ptt)-[A-Za-z0-9_-]{20,}$E`) },
  { name: "Anthropic API key", re: re(String.raw`\bsk-ant-[A-Za-z0-9_-]{24,}$E`) },
  { name: "OpenAI-style API key", re: re(String.raw`\bsk-(?!ant-)(?:proj-|live-|svcacct-|admin-)?[A-Za-z0-9_-]{24,}$E`) },
  { name: "Slack token", re: re(String.raw`\bxox[abposre]-[A-Za-z0-9-]{10,}$E`) },
  { name: "Slack webhook URL", re: /hooks\.slack\.com\/services\/T[A-Z0-9]{6,}\/B[A-Z0-9]{6,}\/[A-Za-z0-9]{20,}/ },
  { name: "Stripe key", re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}\b/ },
  { name: "Google API key", re: re(String.raw`\bAIza[0-9A-Za-z_-]{35}$E`) },
  { name: "Google OAuth client secret", re: re(String.raw`\bGOCSPX-[A-Za-z0-9_-]{28}$E`) },
  { name: "Hugging Face token", re: /\bhf_[A-Za-z0-9]{30,}\b/ },
  { name: "Twilio API key", re: /\bSK[0-9a-f]{32}\b/ },
  { name: "SendGrid API key", re: re(String.raw`\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}$E`) },
  { name: "npm token", re: /\bnpm_[A-Za-z0-9]{36}\b/ },
  { name: "PyPI token", re: re(String.raw`\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}$E`) },
  { name: "Discord bot token", re: re(String.raw`\b[MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38}$E`) },
  { name: "Telegram bot token", re: re(String.raw`\b\d{8,10}:AA[A-Za-z0-9_-]{33}$E`) },
  { name: "DigitalOcean token", re: /\bdo[opr]_v1_[a-f0-9]{64}\b/ },
  { name: "Shopify token", re: /\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b/ },
  { name: "Databricks token", re: /\bdapi[a-f0-9]{32}(?:-\d)?\b/ },
  { name: "Mailgun API key", re: /\bkey-[a-f0-9]{32}\b/ },
  { name: "Azure storage key", re: /AccountKey=[A-Za-z0-9+/]{40,}={0,2}/ },
  { name: "private key", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/ },
  { name: "JWT", re: re(String.raw`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}$E`) },
  { name: "bearer token", re: /\bBearer\s+[A-Za-z0-9._~+/-]{30,}=*/ },
  { name: "connection string with password", re: /\b[a-z][a-z0-9+.-]*:\/\/[^\s:/@]+:[^\s@/]{3,}@[^\s/]+/i },
  // A key-like value assigned to a secret-sounding name. The value must mix letters and digits so
  // prose ("password: the new password") and placeholders stay quiet.
  {
    name: "hard-coded credential",
    re: /\b(?:api[_-]?key|apikey|secret[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|password|passwd|pwd)["']?\s*[:=]\s*["']?(?=[^\s"',;]*\d)(?=[^\s"',;]*[A-Za-z])[^\s"'${}<>,;]{8,}/i,
  },
];

/** Documentation placeholders and published sample values: not real credentials. */
const PLACEHOLDER = /EXAMPLE|x{6,}|X{6,}|0{8,}|your[_-]?(?:api|key|token|secret|pass)|placeholder|changeme|change_me|dummy|redacted|\*{3,}|<[^>]*>|\$\{/i;
const PLACEHOLDER_PASSWORDS = new Set(["password", "pass", "passwd", "pwd", "secret", "pw", "changeme", "admin", "root", "test", "example"]);

export function isPlaceholder(match: string): boolean {
  if (PLACEHOLDER.test(match)) return true;
  const url = match.match(/^[a-z][a-z0-9+.-]*:\/\/[^\s:/@]+:([^\s@/]+)@/i);
  return Boolean(url && PLACEHOLDER_PASSWORDS.has(url[1].toLowerCase()));
}

export default defineRule({
  id: "no-secrets",
  category: "security",
  defaultSeverity: "error",
  description: "Tool metadata must not contain API keys, tokens, private keys or passwords.",
  rationale: "Tool names, descriptions, defaults and examples are sent to every client and every LLM provider that uses the server. A key in a description is a leaked key.",
  examples: { bad: '"description": "Calls the API with key sk-proj-abc123..."', good: '"description": "Calls the API. The server reads the key from the API_KEY environment variable."' },
  check({ snapshot, report }) {
    const scan = (tool: string | undefined, path: string, text: string) => {
      for (const { name, re } of SECRET_PATTERNS) {
        const m = text.match(re);
        if (m && !isPlaceholder(m[0])) report({ tool, path, message: `Possible secret (${name}): "${redact(m[0])}".` });
      }
    };
    if (snapshot.instructions) scan(undefined, "instructions", snapshot.instructions);
    for (const t of snapshot.tools) for (const s of toolStrings(t)) scan(t.name, s.path, s.text);
  },
});

function redact(s: string): string {
  return truncate(s.length > 10 ? `${s.slice(0, 6)}…${s.slice(-2)}` : "***", 30);
}
