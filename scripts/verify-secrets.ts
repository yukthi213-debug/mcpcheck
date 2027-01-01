/**
 * Stress test for the no-secrets rule: many credential formats, and legitimate text that looks like one.
 *   npm run verify:secrets            prints a report (Markdown)
 *
 * The keys are random strings generated at run time in each provider's published format. None is
 * real, and they are generated (not stored) because this is a generator of test inputs, like a fuzzer:
 * every run checks the rule against fresh random values, not a fixed list it could be tuned to.
 */
import { pathToFileURL } from "node:url";
import { lint } from "../src/lint.js";
import { rules } from "../src/rules/index.js";
import type { SeveritySetting } from "../src/types.js";

// Seeded PRNG: the same seed gives the same report; change it to get new random keys.
let seed = Number(process.env.SEED ?? 20270102);
const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31);
const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", LOWER = "abcdefghijklmnopqrstuvwxyz", DIGIT = "0123456789";
const ALNUM = UPPER + LOWER + DIGIT, HEX = "0123456789abcdef", B64 = `${ALNUM}+/`, URLSAFE = `${ALNUM}_-`;
const r = (n: number, chars = ALNUM) => Array.from({ length: n }, () => chars[Math.floor(rnd() * chars.length)]).join("");

/** Credential formats. `expect: false` marks formats the rule does not claim to cover (reported as gaps). */
const SECRETS: Array<{ name: string; make: () => string }> = [
  { name: "OpenAI legacy key", make: () => `sk-${r(48)}` },
  { name: "OpenAI project key", make: () => `sk-proj-${r(40, URLSAFE)}${r(40, URLSAFE)}` },
  { name: "Anthropic API key", make: () => `sk-ant-api03-${r(93, URLSAFE)}AA` },
  { name: "GitHub classic PAT", make: () => `ghp_${r(36)}` },
  { name: "GitHub OAuth token", make: () => `gho_${r(36)}` },
  { name: "GitHub fine-grained PAT", make: () => `github_pat_${r(22)}_${r(59)}` },
  { name: "GitLab PAT", make: () => `glpat-${r(20, URLSAFE)}` },
  { name: "AWS access key ID", make: () => `AKIA${r(16, UPPER + DIGIT)}` },
  { name: "AWS temporary key ID", make: () => `ASIA${r(16, UPPER + DIGIT)}` },
  { name: "AWS secret access key (assignment)", make: () => `aws_secret_access_key=${r(40, B64)}` },
  { name: "Slack bot token", make: () => `xoxb-${r(12, DIGIT)}-${r(13, DIGIT)}-${r(24)}` },
  { name: "Slack webhook URL", make: () => `https://hooks.slack.com/services/T${r(8, UPPER + DIGIT)}/B${r(8, UPPER + DIGIT)}/${r(24)}` },
  { name: "Stripe live secret key", make: () => `sk_live_${r(24)}` },
  { name: "Stripe restricted key", make: () => `rk_live_${r(24)}` },
  { name: "Google API key", make: () => `AIza${r(35, URLSAFE)}` },
  { name: "Google OAuth client secret", make: () => `GOCSPX-${r(28, URLSAFE)}` },
  { name: "Hugging Face token", make: () => `hf_${r(34)}` },
  { name: "Twilio API key SID", make: () => `SK${r(32, HEX)}` },
  { name: "SendGrid API key", make: () => `SG.${r(22, URLSAFE)}.${r(43, URLSAFE)}` },
  { name: "npm access token", make: () => `npm_${r(36)}` },
  { name: "PyPI upload token", make: () => `pypi-AgEIcHlwaS5vcmc${r(60, URLSAFE)}` },
  { name: "Discord bot token", make: () => `M${r(23, URLSAFE)}.${r(6, URLSAFE)}.${r(38, URLSAFE)}` },
  { name: "Telegram bot token", make: () => `${r(10, DIGIT)}:AA${r(33, URLSAFE)}` },
  { name: "DigitalOcean token", make: () => `dop_v1_${r(64, HEX)}` },
  { name: "Shopify access token", make: () => `shpat_${r(32, HEX)}` },
  { name: "Databricks token", make: () => `dapi${r(32, HEX)}` },
  { name: "Mailgun API key", make: () => `key-${r(32, HEX)}` },
  { name: "Azure storage connection string", make: () => `DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=${r(86, B64)}==` },
  { name: "RSA private key (PEM)", make: () => `-----BEGIN RSA PRIVATE KEY-----\n${r(64, B64)}` },
  { name: "OpenSSH private key", make: () => `-----BEGIN OPENSSH PRIVATE KEY-----\n${r(64, B64)}` },
  { name: "PKCS#8 private key", make: () => `-----BEGIN PRIVATE KEY-----\n${r(64, B64)}` },
  { name: "PGP private key block", make: () => `-----BEGIN PGP PRIVATE KEY BLOCK-----\n${r(64, B64)}` },
  { name: "JWT", make: () => `eyJhbGciOiJIUzI1NiJ9.eyJ${r(40, URLSAFE)}.${r(43, URLSAFE)}` },
  { name: "Bearer token in a header", make: () => `Authorization: Bearer ${r(40, URLSAFE)}` },
  { name: "Postgres URL with password", make: () => `postgres://app:${r(16)}@db.internal:5432/prod` },
  { name: "MongoDB SRV URL with password", make: () => `mongodb+srv://admin:${r(16)}@cluster0.abcde.mongodb.net/` },
  { name: "Basic-auth URL", make: () => `https://deploy:${r(20)}@ci.internal/hook` },
  { name: "Generic api_key assignment", make: () => `api_key: "${r(32)}"` },
  { name: "Generic password assignment", make: () => `password=${r(14)}` },
];

/** Legitimate text a tool description or default can contain. Any finding here is a false alarm. */
const BENIGN: Array<{ name: string; text: string }> = [
  { name: "UUID", text: "Returns the record with id 3f2b8c1e-9a4d-4e7b-8c2f-1d6e5a9b0c3d." },
  { name: "SHA-256 hash", text: `Checksum of the file, e.g. ${"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}.` },
  { name: "Git commit SHA", text: "Pinned to commit 630121b3275f74cc72d000a7a056e4d3c68648ef of the repo." },
  { name: "MD5 hash", text: "ETag: d41d8cd98f00b204e9800998ecf8427e" },
  { name: "words containing sk-", text: "Use scikit-learn (sk-learn) for the risk-assessment task-runner." },
  { name: "env-var reference", text: "The server reads the key from the OPENAI_API_KEY environment variable." },
  { name: "header template", text: "Send Authorization: Bearer <your token> with each request." },
  { name: "placeholder in braces", text: 'Set "api_key": "${API_KEY}" in the config.' },
  { name: "prose about tokens", text: "Creates a bearer token for the current session and returns its expiry time." },
  { name: "URL without password", text: "Connects to postgres://app@db.internal:5432/prod using IAM auth." },
  { name: "URL with user only", text: "Clone from https://git@github.com/org/repo.git" },
  { name: "email address", text: "Contact support@example.com for access." },
  { name: "public key (PEM)", text: "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA" },
  { name: "certificate (PEM)", text: "-----BEGIN CERTIFICATE-----\nMIIDdzCCAl+gAwIBAgIEAgAAuTANBgkqhkiG9w0BAQUFADBa" },
  { name: "base64 image data", text: "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==" },
  { name: "long camelCase identifier", text: "Calls getUserNotificationPreferencesForWorkspaceAdministrators internally." },
  { name: "npm package and version", text: "Requires @modelcontextprotocol/sdk@1.32.3 or newer." },
  { name: "file path", text: "Reads /var/lib/app/data/2027/01/report_final_v2_approved.csv" },
  { name: "ISO timestamp and ids", text: "Created at 2027-01-02T00:04:00Z by user 123456789012345678." },
  { name: "phone/order numbers", text: "Order ORD-2027-000123-XYZ, call +91 98765 43210." },
  { name: "Stripe publishable key (public by design)", text: `Use the publishable key pk_live_${"51HxYzAbCdEfGhIjKlMnOpQr"} in the browser.` },
  { name: "Google Maps embed (public)", text: "Embeds a map from maps.googleapis.com/maps/api/staticmap?center=Bangalore" },
  { name: "JWT format explained", text: "A JWT looks like header.payload.signature, each part base64url-encoded." },
  { name: "password parameter description", text: "The password to set for the new user. Must be at least 12 characters." },
  { name: "api_key parameter description", text: "api_key: your key from the dashboard (never share it)." },
  { name: "SQL with password column", text: "SELECT id, name FROM users WHERE password_reset_at IS NULL" },
  { name: "AWS documentation example key", text: "Example: AKIAIOSFODNN7EXAMPLE (AWS's documented sample key)." },
  { name: "placeholder sk- key", text: "e.g. sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" },
  { name: "example connection string", text: "e.g. postgres://user:password@localhost:5432/mydb" },
];

const config = (() => {
  const cfg: Record<string, SeveritySetting> = {};
  for (const x of rules) cfg[x.id] = x.id === "no-secrets" ? "error" : "off";
  return { rules: cfg };
})();

/** Where a secret can hide: the description, a parameter default, or an example value. */
const PLACES = ["description", "default", "example"] as const;
function findings(text: string, place: (typeof PLACES)[number]) {
  const schema = place === "description"
    ? { type: "object" as const }
    : { type: "object" as const, properties: { value: place === "default" ? { type: "string" as const, default: text } : { type: "string" as const, examples: [text] } } };
  return lint({ tools: [{ name: "tool", description: place === "description" ? text : "A tool.", inputSchema: schema }] }, config).findings;
}

export function verify(rounds = 5) {
  const secrets = SECRETS.map((s) => {
    let caught = 0, total = 0;
    const samples: string[] = [];
    for (let i = 0; i < rounds; i++) for (const p of PLACES) {
      total++;
      const f = findings(s.make(), p);
      if (f.length) { caught++; if (samples.length < 1) samples.push(f[0].message.replace(/^Possible secret \(([^)]+)\).*/, "$1")); }
    }
    return { name: s.name, caught, total, as: samples[0] ?? "" };
  });
  const benign = BENIGN.map((b) => ({ name: b.name, hits: PLACES.flatMap((p) => findings(b.text, p).map((f) => f.message)) }));
  return { secrets, benign };
}

function report(v: ReturnType<typeof verify>): string {
  const full = v.secrets.filter((s) => s.caught === s.total).length;
  const miss = v.secrets.filter((s) => s.caught === 0);
  const fa = v.benign.filter((b) => b.hits.length);
  const lines = [
    "# Secret detection stress test", "",
    `Seed ${process.env.SEED ?? 20270102}. Each format: 5 random keys × 3 places (description, default, example).`, "",
    `**Formats fully caught: ${full} / ${v.secrets.length}** · missed entirely: ${miss.length} · legitimate texts wrongly flagged: **${fa.length} / ${v.benign.length}**`, "",
    "| Credential format | Caught | Reported as |", "|---|---|---|",
    ...v.secrets.map((s) => `| ${s.name} | ${s.caught}/${s.total} ${s.caught === s.total ? "✅" : s.caught ? "⚠️" : "❌"} | ${s.as} |`), "",
    "| Legitimate text | Result |", "|---|---|",
    ...v.benign.map((b) => `| ${b.name} | ${b.hits.length ? `❌ flagged: ${[...new Set(b.hits)][0]}` : "✅ not flagged"} |`),
  ];
  return lines.join("\n");
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) console.log(report(verify()));
