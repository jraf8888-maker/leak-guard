// Leak Guard detection engine. Pure functions, no Forge imports, so it is
// unit-tested locally (test/scanner.test.js) and shared by every module.

const REDACTED = "[REDACTED by Leak Guard]";

// Each rule: id, label, severity (critical|high|medium), regex (global),
// optional validate(match) to cut false positives, and how to fix it.
const RULES = [
  {
    id: "private-key",
    label: "Private key",
    severity: "critical",
    re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----/g,
    fix: "Generate a new key pair, deploy the new public key, and remove the old one from every authorized_keys file or certificate store.",
  },
  {
    id: "aws-access-key",
    label: "AWS access key ID",
    severity: "critical",
    re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    fix: "In AWS IAM, deactivate and delete this access key, create a new one, and check CloudTrail for use of the old key.",
    rotateUrl: "https://console.aws.amazon.com/iam/home#/security_credentials",
  },
  {
    id: "aws-secret-key",
    label: "AWS secret access key",
    severity: "critical",
    re: /\baws_?secret_?access_?key\b\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})\b/gi,
    fix: "Delete the matching access key in AWS IAM and create a new one.",
    rotateUrl: "https://console.aws.amazon.com/iam/home#/security_credentials",
  },
  {
    id: "github-token",
    label: "GitHub token",
    severity: "critical",
    re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b/g,
    fix: "Revoke the token in GitHub settings, create a new one with the smallest scopes, and review the account's security log.",
    rotateUrl: "https://github.com/settings/tokens",
  },
  {
    id: "atlassian-token",
    label: "Atlassian API token",
    severity: "critical",
    re: /\bATATT[A-Za-z0-9_\-=]{30,}\b/g,
    fix: "Revoke the token at id.atlassian.com, create a new one, and update the scripts that used it.",
    rotateUrl: "https://id.atlassian.com/manage-profile/security/api-tokens",
  },
  {
    id: "slack-token",
    label: "Slack token",
    severity: "high",
    re: /\bxox[abposr]-[A-Za-z0-9-]{10,}\b/g,
    fix: "Revoke the token in the Slack app settings and reinstall the app to get a new one.",
    rotateUrl: "https://api.slack.com/apps",
  },
  {
    id: "slack-webhook",
    label: "Slack webhook URL",
    severity: "high",
    re: /https:\/\/hooks\.slack\.com\/services\/T[A-Za-z0-9_]+\/B[A-Za-z0-9_]+\/[A-Za-z0-9_]+/g,
    fix: "Delete this incoming webhook in Slack and create a new one.",
    rotateUrl: "https://api.slack.com/apps",
  },
  {
    id: "stripe-key",
    label: "Stripe secret key",
    severity: "critical",
    re: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/g,
    fix: "Roll the key in the Stripe dashboard (Developers → API keys) and update your servers.",
    rotateUrl: "https://dashboard.stripe.com/apikeys",
  },
  {
    id: "google-api-key",
    label: "Google API key",
    severity: "high",
    re: /\bAIza[0-9A-Za-z_\-]{35}\b/g,
    fix: "Regenerate the key in Google Cloud Console → Credentials and restrict it by API and referrer.",
    rotateUrl: "https://console.cloud.google.com/apis/credentials",
  },
  {
    id: "openai-key",
    label: "OpenAI / LLM API key",
    severity: "high",
    re: /\bsk-(?:proj-|ant-api\d\d-|or-v1-)?[A-Za-z0-9_\-]{32,}\b/g,
    fix: "Revoke the key in the provider's console and create a new one. Check usage for unexpected spend.",
  },
  {
    id: "telegram-bot-token",
    label: "Telegram bot token",
    severity: "high",
    re: /\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b/g,
    fix: "Send /revoke to @BotFather for this bot and update the new token in your service.",
  },
  {
    id: "jwt",
    label: "JSON Web Token",
    severity: "medium",
    re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    fix: "If this token is still valid, revoke the session or rotate the signing key so it stops working.",
  },
  {
    id: "connection-string",
    label: "Connection string with password",
    severity: "critical",
    re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql|sqlserver):\/\/[^\s:/@]+:([^\s@/]{3,})@[^\s]+/gi,
    fix: "Change this database user's password, update the app config from a secret store, and check DB logs for unknown clients.",
  },
  {
    id: "password-assignment",
    label: "Password or token in plain text",
    severity: "high",
    re: /(?<![\p{L}\p{N}_])(?:password|passwd|pwd|pass|пароль|secret|client_secret|api_key|apikey|access_token|auth_token|token|токен)(?![\p{L}\p{N}_])((?:\s+(?:for|to|of|on|от|для|к|на)(?:\s+[^\s:=—]{1,24}){1,2})?)\s*(?:[:=]|is|—|-)\s*["']?([^\s"',;]{6,})/giu,
    group: 2,
    validate: (m) => {
      const v = m[2] || "";
      // "password for prod db: X" needs a value that looks like a password, not a word
      if (m[1] && !(/[0-9]/.test(v) && /[^0-9]/.test(v))) return false;
      if (v.startsWith("[REDACTED") || v.includes("•")) return false; // our own marker / masked preview
      if (/^(?:\*+|x+|\.+|<[^>]*>|\$\{?[A-Z_]+\}?|null|none|changeme|example|placeholder|required|true|false)$/i.test(v)) return false;
      return /[0-9]/.test(v) || /[^A-Za-z]/.test(v) || v.length >= 10;
    },
    fix: "Change this password now, and store passwords in a password manager or secret store instead of tickets and pages.",
  },
  {
    id: "card-number",
    label: "Payment card number",
    severity: "critical",
    re: /\b(?:\d[ -]?){13,19}\b/g,
    validate: (m) => luhn(m[0].replace(/\D/g, "")) && /^[3-6]/.test(m[0].replace(/\D/g, "")),
    fix: "Ask the cardholder to block the card with their bank. Card numbers must never be stored in tickets (PCI DSS).",
  },
  {
    id: "kz-iin",
    label: "Kazakhstan IIN (national ID)",
    severity: "medium",
    re: /\b\d{12}\b/g,
    validate: (m) => validIin(m[0]),
    fix: "Remove the personal ID number. Keep personal data only in systems approved for it.",
  },
  {
    id: "iban",
    label: "IBAN",
    severity: "medium",
    re: /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,4})?\b/g,
    validate: (m) => validIban(m[0]),
    fix: "Remove the bank account number, or keep it only in the finance system.",
  },
];

function luhn(digits) {
  if (digits.length < 13 || digits.length > 19 || /^(\d)\1+$/.test(digits)) return false;
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = +digits[digits.length - 1 - i];
    if (i % 2) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
  }
  return sum % 10 === 0;
}

function validIin(s) {
  const mm = +s.slice(2, 4), dd = +s.slice(4, 6), c = +s[6];
  if (mm < 1 || mm > 12 || dd < 1 || dd > 31 || c < 1 || c > 6) return false;
  const d = s.split("").map(Number);
  const w1 = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
  const w2 = [3, 4, 5, 6, 7, 8, 9, 10, 11, 1, 2];
  let k = w1.reduce((a, w, i) => a + w * d[i], 0) % 11;
  if (k === 10) { k = w2.reduce((a, w, i) => a + w * d[i], 0) % 11; if (k === 10) return false; }
  return k === d[11];
}

function validIban(raw) {
  const s = raw.replace(/ /g, "");
  if (s.length < 15 || s.length > 34) return false;
  const r = (s.slice(4) + s.slice(0, 4)).replace(/[A-Z]/g, (ch) => String(ch.charCodeAt(0) - 55));
  let mod = 0;
  for (const ch of r) mod = (mod * 10 + +ch) % 97;
  return mod === 1;
}

// Show just enough to recognise the secret, never the whole thing.
function mask(value) {
  const v = value.replace(/\s+/g, " ").trim();
  if (v.startsWith("-----BEGIN")) return v.split("-----").slice(0, 3).join("-----") + "-----…";
  if (v.length <= 8) return v[0] + "•".repeat(Math.max(3, v.length - 1));
  return v.slice(0, 4) + "•".repeat(Math.min(12, v.length - 8)) + v.slice(-4);
}

/**
 * Scan plain text. Returns findings:
 * { rule, label, severity, masked, start, end, fix, rotateUrl, where }
 */
function scanText(text, where = "text") {
  if (!text) return [];
  const findings = [];
  const taken = []; // avoid reporting the same span twice (e.g. password + connection string)
  for (const rule of RULES) {
    rule.re.lastIndex = 0;
    let m;
    while ((m = rule.re.exec(text))) {
      if (rule.validate && !rule.validate(m)) continue;
      const g = rule.group || 1;
      const secret = m[g] && rule.id !== "aws-access-key" ? m[g] : m[0];
      const start = m.index + m[0].indexOf(secret);
      const end = start + secret.length;
      if (taken.some(([a, b]) => start < b && end > a)) continue;
      taken.push([start, end]);
      findings.push({
        rule: rule.id,
        label: rule.label,
        severity: rule.severity,
        masked: mask(secret),
        start,
        end,
        fix: rule.fix,
        rotateUrl: rule.rotateUrl || null,
        where,
      });
    }
  }
  const order = { critical: 0, high: 1, medium: 2 };
  return findings.sort((a, b) => order[a.severity] - order[b.severity] || a.start - b.start);
}

/** Replace every detected secret in a string with the redaction marker. */
function redactText(text) {
  const f = scanText(text).sort((a, b) => b.start - a.start);
  let out = text;
  for (const x of f) out = out.slice(0, x.start) + REDACTED + out.slice(x.end);
  return { text: out, count: f.length };
}

// ---------- Atlassian Document Format helpers ----------

/** Flatten ADF (Jira description/comment) to plain text. */
function adfToText(node) {
  if (!node) return "";
  if (typeof node === "string") return node;
  if (node.type === "text") return node.text || "";
  if (node.type === "hardBreak") return "\n";
  const inner = (node.content || []).map(adfToText).join("");
  const block = ["paragraph", "heading", "codeBlock", "listItem", "blockquote", "tableRow"];
  return block.includes(node.type) ? inner + "\n" : inner;
}

/** Return a copy of an ADF document with secrets in text nodes redacted. */
function redactAdf(doc) {
  let count = 0;
  const walk = (n) => {
    if (!n || typeof n !== "object") return n;
    const copy = { ...n };
    if (copy.type === "text" && typeof copy.text === "string") {
      const r = redactText(copy.text);
      count += r.count;
      copy.text = r.text;
    }
    if (Array.isArray(copy.content)) copy.content = copy.content.map(walk);
    return copy;
  };
  const out = walk(doc);
  return { doc: out, count };
}

/** Confluence storage format (XHTML) to plain text. */
function storageToText(html) {
  return (html || "")
    .replace(/<ac:plain-text-body><!\[CDATA\[([\s\S]*?)\]\]><\/ac:plain-text-body>/g, "\n$1\n")
    .replace(/<(?:br|\/p|\/li|\/h\d|\/tr)[^>]*>/gi, "\n")
    .replace(/<\/(?:td|th)>/gi, "\t")
    .replace(/<[^>]+>/g, "")
    .replace(/&nbsp;/g, " ").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"');
}

/**
 * Redact Confluence storage format without touching the markup: only text
 * between tags and the bodies of CDATA sections (code macros) are rewritten,
 * so a match can never swallow a tag and break a table or a macro.
 */
function redactStorage(html) {
  let count = 0;
  const parts = (html || "").split(/(<!\[CDATA\[[\s\S]*?\]\]>|<[^>]*>)/);
  const out = parts.map((part) => {
    if (part.startsWith("<![CDATA[")) {
      const r = redactText(part.slice(9, -3));
      count += r.count;
      return "<![CDATA[" + r.text.replace(/\]\]>/g, "]] >") + "]]>";
    }
    if (part.startsWith("<")) return part;
    const r = redactText(part);
    count += r.count;
    return r.text;
  });
  return { text: out.join(""), count };
}

function summarize(findings) {
  const by = { critical: 0, high: 0, medium: 0 };
  for (const f of findings) by[f.severity]++;
  const risk = by.critical ? "critical" : by.high ? "high" : by.medium ? "medium" : "clean";
  return { total: findings.length, ...by, risk };
}

module.exports = { RULES, REDACTED, scanText, redactText, redactStorage, adfToText, redactAdf, storageToText, summarize, mask, luhn, validIin, validIban };
