// node --test   (fake secrets are assembled at runtime so no real-looking
// token sits in the repo and secret scanners on GitHub stay quiet)
const test = require("node:test");
const assert = require("node:assert");
const s = require("../src/scanner");

const rep = (c, n) => c.repeat(n);
const FAKE = {
  aws: "AKIA" + "IOSFODNN7EXAMPLE",
  gh: "ghp_" + rep("a1B2", 9),
  atl: "ATATT" + rep("3xFfGF0", 6),
  slack: "xoxb-" + "1234567890-" + rep("aB", 8),
  stripe: "sk_live_" + rep("4eC39H", 4),
  google: "AIza" + rep("SyA1", 8) + "abc",
  openai: "sk-proj-" + rep("Ab9_", 10),
  tg: "123456789:AA" + rep("Fq3", 11),
  jwt: "eyJ" + "hbGciOiJIUzI1NiJ9" + ".eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0" + "." + "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
};

test("finds each token type", () => {
  for (const [name, tok] of Object.entries(FAKE)) {
    const f = s.scanText(`config value ${tok} end`);
    assert.ok(f.length >= 1, `${name} not found`);
  }
});

test("private key block", () => {
  const k = "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU\n-----END OPENSSH PRIVATE KEY-----";
  const f = s.scanText("here:\n" + k);
  assert.equal(f[0].rule, "private-key");
  assert.equal(f[0].severity, "critical");
});

test("password assignments, but not placeholders", () => {
  assert.equal(s.scanText("db password: Winter2026!")[0].rule, "password-assignment");
  assert.equal(s.scanText("пароль: qwerty123")[0].rule, "password-assignment");
  assert.equal(s.scanText("password: ********").length, 0);
  assert.equal(s.scanText("password = ${DB_PASSWORD}").length, 0);
  assert.equal(s.scanText("please reset your password tomorrow").length, 0);
});

test("connection string reports only the password once", () => {
  const f = s.scanText("postgres://app:S3cretPass@db.internal:5432/prod");
  assert.equal(f.length, 1);
  assert.equal(f[0].rule, "connection-string");
});

test("card numbers need Luhn", () => {
  assert.equal(s.scanText("card 4111 1111 1111 1111 exp 12/29")[0].rule, "card-number");
  assert.equal(s.scanText("order 4111 1111 1111 1112").length, 0);
  assert.equal(s.scanText("phone 1234567890123").length, 0);
});

test("Kazakhstan IIN checksum", () => {
  // build a valid IIN: born 1999-05-14, male 20th c. (3), serial 1234, check digit computed
  const base = "990514312345".slice(0, 11);
  const d = base.split("").map(Number);
  let k = [1,2,3,4,5,6,7,8,9,10,11].reduce((a, w, i) => a + w * d[i], 0) % 11;
  if (k === 10) k = [3,4,5,6,7,8,9,10,11,1,2].reduce((a, w, i) => a + w * d[i], 0) % 11;
  const iin = base + k;
  if (k !== 10) assert.equal(s.scanText(`ИИН ${iin}`)[0].rule, "kz-iin");
  assert.equal(s.validIin("990514312340") && s.validIin("990514312341"), false);
});

test("IBAN mod-97", () => {
  assert.equal(s.scanText("pay to GB82 WEST 1234 5698 7654 32")[0].rule, "iban");
  assert.equal(s.scanText("pay to GB82 WEST 1234 5698 7654 33").length, 0);
});

test("masking never shows the full secret", () => {
  const f = s.scanText(FAKE.gh)[0];
  assert.ok(!f.masked.includes(FAKE.gh));
  assert.ok(f.masked.startsWith("ghp_"));
});

test("redactText replaces secrets", () => {
  const r = s.redactText(`key=${FAKE.aws} and token ${FAKE.gh}`);
  assert.equal(r.count, 2);
  assert.ok(!r.text.includes(FAKE.aws) && !r.text.includes(FAKE.gh));
  assert.ok(r.text.includes(s.REDACTED));
});

test("ADF round trip", () => {
  const adf = { type: "doc", version: 1, content: [
    { type: "paragraph", content: [{ type: "text", text: "Login for staging:" }] },
    { type: "codeBlock", content: [{ type: "text", text: `export GITHUB_TOKEN=${FAKE.gh}` }] },
  ]};
  const text = s.adfToText(adf);
  assert.ok(text.includes(FAKE.gh));
  const r = s.redactAdf(adf);
  assert.equal(r.count, 1);
  assert.ok(!JSON.stringify(r.doc).includes(FAKE.gh));
  assert.ok(JSON.stringify(adf).includes(FAKE.gh), "original untouched");
});

test("Confluence storage format", () => {
  const html = `<p>Prod DB</p><ac:structured-macro ac:name="code"><ac:plain-text-body><![CDATA[mysql://root:Tr0ub4dor@10.0.0.5/app]]></ac:plain-text-body></ac:structured-macro>`;
  const f = s.scanText(s.storageToText(html));
  assert.equal(f[0].rule, "connection-string");
});

test("clean text stays clean", () => {
  const t = "Sprint 42: fix login button colour, update docs, ask Dana about the API rate limit. Build 20261213 passed.";
  assert.deepEqual(s.scanText(t), []);
  assert.equal(s.summarize([]).risk, "clean");
});

test("false-positive corpus: ordinary ticket text stays clean", () => {
  const benign = [
    "Password reset link is broken on mobile, users get a 500.",
    "The password is required field shows no error message.",
    "Top secret - project codename stays internal",
    "pass: true",
    "Order 4111 1111 1111 1112 was shipped",
    "Call +7 701 123 4567 about the invoice",
    "Release 2026.12.13 build 202612131234 passed all checks",
    "Use ${DB_PASSWORD} from the vault, never hardcode it",
    "password: ******** (masked in logs)",
    "See https://github.com/org/repo/pull/123 and commit 3f9c2a1b",
    "UUID 3fa85f64-5717-4562-b3fc-2c963f66afa6 is the tenant id",
    "Access is granted via SSO, no shared accounts.",
    "Version sk-learn 1.4 upgrade",
    "eyJ is how base64 JSON starts, explain in docs",
    "Ticket count: 123456789012 rows processed",
  ];
  const hits = benign.map((t) => [t, s.scanText(t).map((f) => f.rule)]).filter(([, r]) => r.length);
  // allow at most one checksum coincidence (IIN) in the whole corpus
  assert.ok(hits.length <= 1, "false positives: " + JSON.stringify(hits));
});

test("storage redaction never breaks markup (tables, code macros)", () => {
  const gh = "ghp_" + "R7tK2mQ9wX4vB8nL1cZ5" + "pA3sD6fG0hJ2kEw8";
  const html = `<table><tbody><tr><td>Grafana</td><td>user: ops / password: Grafana#2026!</td></tr><tr><td>Deploy bot</td><td>token: ${gh}</td></tr></tbody></table>` +
    `<ac:structured-macro ac:name="code"><ac:plain-text-body><![CDATA[mysql://admin:Tr0ub4dor-Prod@10.0.0.5/shop]]></ac:plain-text-body></ac:structured-macro>`;
  const r = s.redactStorage(html);
  assert.equal(r.count, 3);
  const tags = (x) => x.match(/<[^>]*>/g).join("");
  assert.equal(tags(r.text.replace(/<!\[CDATA\[[\s\S]*?\]\]>/g, "")), tags(html.replace(/<!\[CDATA\[[\s\S]*?\]\]>/g, "")), "markup unchanged");
  assert.ok(r.text.includes("<td>Deploy bot</td>"));
  assert.ok(!r.text.includes("Grafana#2026") && !r.text.includes(gh) && !r.text.includes("Tr0ub4dor"));
  assert.ok(s.storageToText(html).includes("Grafana\tuser: ops"), "cells are separated");
});
