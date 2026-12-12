// Leak Guard backend: UI resolvers, the Jira event trigger, and Rovo/MCP actions.
const Resolver = require("@forge/resolver").default;
const api = require("@forge/api");
const { route } = require("@forge/api");
const { kvs, WhereConditions } = require("@forge/kvs");
const S = require("./scanner");

const LABEL = "leak-guard";

// ---------------- Jira ----------------

async function jira(as, path, opts = {}) {
  const res = await api[as]().requestJira(path, {
    ...opts,
    headers: { Accept: "application/json", "Content-Type": "application/json", ...(opts.headers || {}) },
  });
  if (res.status === 204) return null;
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(`Jira ${res.status}: ${JSON.stringify(body.errorMessages || body.errors || body).slice(0, 200)}`);
  return body;
}

async function loadIssue(key, as = "asUser") {
  const issue = await jira(as, route`/rest/api/3/issue/${key}?fields=summary,description,comment,labels,project,reporter`);
  const f = issue.fields;
  const parts = [
    { where: "summary", text: f.summary || "" },
    { where: "description", text: S.adfToText(f.description) },
    ...((f.comment && f.comment.comments) || []).map((c) => ({
      where: `comment by ${(c.author && c.author.displayName) || "someone"}`,
      commentId: c.id,
      text: S.adfToText(c.body),
    })),
  ];
  return { issue, parts };
}

async function scanIssue(key, as = "asUser") {
  const { issue, parts } = await loadIssue(key, as);
  const findings = parts.flatMap((p) => S.scanText(p.text, p.where).map((x) => ({ ...x, commentId: p.commentId || null })));
  const summary = S.summarize(findings);
  await remember(issue, findings, summary);
  return {
    issueKey: issue.key,
    title: issue.fields.summary,
    project: issue.fields.project && issue.fields.project.key,
    summary,
    findings: findings.map(({ start, end, ...rest }) => rest), // positions are internal
  };
}

async function redactIssue(key) {
  const { issue } = await loadIssue(key, "asUser");
  const f = issue.fields;
  let count = 0;
  const fields = {};

  const s = S.redactText(f.summary || "");
  if (s.count) { fields.summary = s.text.slice(0, 255); count += s.count; }
  if (f.description) {
    const d = S.redactAdf(f.description);
    if (d.count) { fields.description = d.doc; count += d.count; }
  }
  if (Object.keys(fields).length) {
    await jira("asUser", route`/rest/api/3/issue/${key}`, { method: "PUT", body: JSON.stringify({ fields }) });
  }
  const skipped = [];
  for (const c of (f.comment && f.comment.comments) || []) {
    const r = S.redactAdf(c.body);
    if (!r.count) continue;
    try {
      await jira("asUser", route`/rest/api/3/issue/${key}/comment/${c.id}`, { method: "PUT", body: JSON.stringify({ body: r.doc }) });
      count += r.count;
    } catch (e) {
      // e.g. no "Edit all comments" permission: report it instead of failing the whole redaction
      skipped.push(`comment by ${(c.author && c.author.displayName) || "someone"}`);
    }
  }
  const after = await scanIssue(key, "asUser");
  if (after.summary.total === 0) {
    await jira("asUser", route`/rest/api/3/issue/${key}`, {
      method: "PUT",
      body: JSON.stringify({ update: { labels: [{ remove: LABEL }] } }),
    }).catch(() => null);
    await kvs.delete(`warned:${key}`);
  }
  const prev = (await kvs.get(`issue:${key}`)) || {};
  await kvs.set(`issue:${key}`, { ...prev, ...after.summary, redacted: (prev.redacted || 0) + count, at: Date.now() });
  return { issueKey: key, redacted: count, remaining: after.summary.total, skipped };
}

// Store a small, secret-free record for the project dashboard.
async function remember(issue, findings, summary) {
  const key = `issue:${issue.key}`;
  const prev = await kvs.get(key);
  if (!findings.length && !prev) return;
  await kvs.set(key, {
    issueKey: issue.key,
    title: (issue.fields.summary || "").slice(0, 120),
    project: issue.fields.project && issue.fields.project.key,
    ...summary,
    types: [...new Set(findings.map((x) => x.label))].slice(0, 6),
    redacted: prev && prev.redacted,
    at: Date.now(),
  });
}

async function projectReport(projectKey) {
  const out = [];
  let cursor;
  do {
    const page = await kvs.query().where("key", WhereConditions.beginsWith("issue:")).limit(100).cursor(cursor).getMany();
    for (const r of page.results) if (!projectKey || r.value.project === projectKey) out.push(r.value);
    cursor = page.nextCursor;
  } while (cursor && out.length < 500);
  const order = { critical: 0, high: 1, medium: 2, clean: 3 };
  out.sort((a, b) => order[a.risk] - order[b.risk] || b.at - a.at);
  const open = out.filter((x) => x.risk !== "clean");
  return {
    project: projectKey || "all",
    openIssues: open.length,
    critical: open.filter((x) => x.risk === "critical").length,
    secretsRedacted: out.reduce((a, x) => a + (x.redacted || 0), 0),
    issues: out.slice(0, 100),
  };
}

// ---------------- Confluence ----------------

async function confluence(path, opts = {}) {
  const res = await api.asUser().requestConfluence(path, {
    ...opts,
    headers: { Accept: "application/json", "Content-Type": "application/json", ...(opts.headers || {}) },
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(`Confluence ${res.status}: ${JSON.stringify(body).slice(0, 200)}`);
  return body;
}

async function scanPage(pageId) {
  const p = await confluence(route`/wiki/api/v2/pages/${pageId}?body-format=storage`);
  const findings = [
    ...S.scanText(p.title || "", "title"),
    ...S.scanText(S.storageToText(p.body && p.body.storage && p.body.storage.value), "page body"),
  ];
  return { pageId, title: p.title, summary: S.summarize(findings), findings: findings.map(({ start, end, ...r }) => r) };
}

async function redactPage(pageId) {
  const p = await confluence(route`/wiki/api/v2/pages/${pageId}?body-format=storage`);
  const raw = (p.body && p.body.storage && p.body.storage.value) || "";
  const r = S.redactStorage(raw);
  const t = S.redactText(p.title || "");
  const count = r.count + t.count;
  if (!count) return { pageId, redacted: 0 };
  await confluence(route`/wiki/api/v2/pages/${pageId}`, {
    method: "PUT",
    body: JSON.stringify({
      id: pageId,
      status: "current",
      title: t.count ? t.text.slice(0, 255) : p.title,
      body: { representation: "storage", value: r.text },
      version: { number: p.version.number + 1, message: `Leak Guard redacted ${count} secret(s)` },
    }),
  });
  return { pageId, redacted: count };
}

// ---------------- UI resolvers ----------------

const resolver = new Resolver();
resolver.define("scanIssue", ({ context }) => scanIssue(context.extension.issue.key));
resolver.define("redactIssue", ({ context }) => redactIssue(context.extension.issue.key));
// The dashboard is shown to people, so drop issues the current user cannot open
// (e.g. restricted by an issue security level). Rovo/MCP callers go through the same filter.
async function visibleOnly(rep) {
  if (!rep.issues.length) return rep;
  const keys = rep.issues.map((i) => i.issueKey).join(",");
  const res = await jira("asUser", route`/rest/api/3/search/jql?jql=${`key in (${keys})`}&fields=summary&maxResults=100`).catch(() => null);
  if (!res) return rep;
  const ok = new Set((res.issues || []).map((i) => i.key));
  const issues = rep.issues.filter((i) => ok.has(i.issueKey));
  const open = issues.filter((x) => x.risk !== "clean");
  return { ...rep, issues, openIssues: open.length, critical: open.filter((x) => x.risk === "critical").length };
}
resolver.define("projectReport", async ({ context }) => visibleOnly(await projectReport(context.extension.project && context.extension.project.key)));
resolver.define("scanPage", ({ context }) => scanPage(context.extension.content.id));
resolver.define("redactPage", ({ context }) => redactPage(context.extension.content.id));
resolver.define("rescanProject", async ({ payload, context }) => {
  const projectKey = context.extension.project.key;
  const jql = `project = "${projectKey}" AND updated >= -30d ORDER BY updated DESC`;
  const res = await jira("asUser", route`/rest/api/3/search/jql?jql=${jql}&fields=summary&maxResults=50`);
  let scanned = 0;
  for (const i of res.issues || []) { await scanIssue(i.key, "asUser"); scanned++; }
  return { scanned, ...(await visibleOnly(await projectReport(projectKey))) };
});
exports.resolver = resolver.getDefinitions();

// ---------------- Trigger: watch every new issue, edit and comment ----------------

exports.onIssueEvent = async (event) => {
  const key = event.issue && event.issue.key;
  if (!key) return;
  const r = await scanIssue(key, "asApp");
  const fp = r.findings.map((x) => `${x.rule}:${x.masked}`).sort().join("|");
  const stateKey = `warned:${key}`;
  if (!r.findings.length) return kvs.delete(stateKey);
  if ((await kvs.get(stateKey)) === fp) return; // already warned about exactly these

  await kvs.set(stateKey, fp);
  await jira("asApp", route`/rest/api/3/issue/${key}`, {
    method: "PUT",
    body: JSON.stringify({ update: { labels: [{ add: LABEL }] } }),
  }).catch(() => null);
  await jira("asApp", route`/rest/api/3/issue/${key}/comment`, {
    method: "POST",
    body: JSON.stringify({ body: warningAdf(r) }),
  });
};

function warningAdf(r) {
  const p = (text, marks) => ({ type: "paragraph", content: [{ type: "text", text, ...(marks ? { marks } : {}) }] });
  return {
    type: "doc",
    version: 1,
    content: [
      {
        type: "panel",
        attrs: { panelType: r.summary.risk === "medium" ? "warning" : "error" },
        content: [
          p(`Leak Guard found ${r.summary.total} possible secret(s) in this issue.`, [{ type: "strong" }]),
          {
            type: "bulletList",
            content: r.findings.slice(0, 10).map((f) => ({
              type: "listItem",
              content: [p(`${f.label} in ${f.where}: ${f.masked}. ${f.fix}`)],
            })),
          },
          p("Open the Leak Guard panel on this issue to redact them in one click, then rotate the secret. Anyone who could see this issue may have copied it."),
        ],
      },
    ],
  };
}

// ---------------- Rovo agent actions and MCP tools ----------------
// Inputs arrive as top-level payload properties.

exports.actionScanIssue = async (p) => scanIssue(String(p.issueKey).trim().toUpperCase());
exports.actionRedactIssue = async (p) => redactIssue(String(p.issueKey).trim().toUpperCase());
exports.actionScanText = async (p) => {
  const findings = S.scanText(String(p.text || ""), "text");
  return { summary: S.summarize(findings), findings: findings.map(({ start, end, ...r }) => r) };
};
exports.actionProjectReport = async (p) => visibleOnly(await projectReport(p.projectKey ? String(p.projectKey).trim().toUpperCase() : null));
exports.actionScanPage = async (p) => scanPage(String(p.pageId).trim());
