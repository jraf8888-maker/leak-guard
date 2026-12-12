// Backend test with fake Jira, Confluence and KVS: exercises the trigger,
// resolvers and Rovo actions end to end without an Atlassian site.
const test = require("node:test");
const assert = require("node:assert");
const Module = require("module");

const GH = "ghp_" + "a1B2".repeat(9);
const store = new Map();
const calls = [];
const issue = {
  key: "SEC-1",
  fields: {
    summary: "Staging deploy broken",
    project: { key: "SEC" },
    labels: [],
    description: { type: "doc", version: 1, content: [{ type: "paragraph", content: [{ type: "text", text: `use token ${GH} for now` }] }] },
    comment: { comments: [{ id: "11", author: { displayName: "Boss" }, body: { type: "doc", version: 1, content: [{ type: "paragraph", content: [{ type: "text", text: "token " + "xoxb-" + "1234567890-" + "aBaBaBaBaBaBaBaB" }] }] } }, { id: "10", author: { displayName: "Dana" }, body: { type: "doc", version: 1, content: [{ type: "paragraph", content: [{ type: "text", text: "db password: Winter2026!" }] }] } }] },
  },
};
const page = { id: "77", title: "Prod access pwd=Hunter2026x", version: { number: 3 }, body: { storage: { value: "<p>mysql://root:Tr0ub4dor@10.0.0.5/app</p>" } } };

const res = (status, body) => ({ status, ok: status < 300, json: async () => body });
function fakeJira(path, opts = {}) {
  const method = opts.method || "GET";
  calls.push(`${method} ${path}`);
  const body = opts.body ? JSON.parse(opts.body) : null;
  if (method === "GET" && path.startsWith("/rest/api/3/issue/SEC-1")) return res(200, JSON.parse(JSON.stringify(issue)));
  if (method === "GET" && path.startsWith("/rest/api/3/search/jql")) return res(200, { issues: [{ key: "SEC-1" }] });
  if (method === "PUT" && path === "/rest/api/3/issue/SEC-1") {
    if (body.fields && body.fields.description) issue.fields.description = body.fields.description;
    if (body.fields && body.fields.summary) issue.fields.summary = body.fields.summary;
    return res(204);
  }
  if (method === "PUT" && path === "/rest/api/3/issue/SEC-1/comment/10") { issue.fields.comment.comments.find((c) => c.id === "10").body = body.body; return res(200, {}); }
  if (method === "PUT" && path === "/rest/api/3/issue/SEC-1/comment/11") return res(403, { errorMessages: ["You do not have permission to edit this comment"] });
  if (method === "POST" && path === "/rest/api/3/issue/SEC-1/comment") return res(201, {});
  return res(404, { errorMessages: ["not mocked " + path] });
}
function fakeConf(path, opts = {}) {
  const method = opts.method || "GET";
  calls.push(`${method} ${path}`);
  if (method === "GET") return res(200, JSON.parse(JSON.stringify(page)));
  const body = JSON.parse(opts.body);
  page.body.storage.value = body.body.value; page.version.number = body.version.number; page.title = body.title;
  return res(200, {});
}
const route = (s, ...v) => s.reduce((a, x, i) => a + x + (i < v.length ? encodeURIComponent(v[i]).replace(/%2F/g, "/") : ""), "");
const client = { requestJira: async (p, o) => fakeJira(p, o), requestConfluence: async (p, o) => fakeConf(p, o) };
const fakes = {
  "@forge/api": Object.assign({ asUser: () => client, asApp: () => client, route }, { route }),
  "@forge/kvs": {
    WhereConditions: { beginsWith: (p) => p },
    kvs: {
      get: async (k) => store.get(k), set: async (k, v) => void store.set(k, v), delete: async (k) => void store.delete(k),
      query: () => {
        let prefix = "";
        const q = { where: (_f, p) => ((prefix = p), q), limit: () => q, cursor: () => q,
          getMany: async () => ({ results: [...store].filter(([k]) => k.startsWith(prefix)).map(([key, value]) => ({ key, value })) }) };
        return q;
      },
    },
  },
  "@forge/resolver": { default: class { constructor() { this.d = {}; } define(n, f) { this.d[n] = f; } getDefinitions() { return this.d; } } },
};
const origLoad = Module._load;
Module._load = function (req, ...rest) { return fakes[req] || origLoad.call(this, req, ...rest); };
const app = require("../src/index");

test("trigger labels the issue and posts one masked warning", async () => {
  await app.onIssueEvent({ issue: { key: "SEC-1" } });
  await app.onIssueEvent({ issue: { key: "SEC-1" } }); // same findings: no second comment
  const posts = calls.filter((c) => c === "POST /rest/api/3/issue/SEC-1/comment");
  assert.equal(posts.length, 1);
  assert.ok(calls.some((c) => c === "PUT /rest/api/3/issue/SEC-1"));
  assert.ok(!JSON.stringify([...store.values()]).includes(GH), "no secret stored in KVS");
});

test("Rovo action scans the issue", async () => {
  const r = await app.actionScanIssue({ issueKey: "sec-1 " });
  assert.equal(r.summary.total, 3);
  assert.deepEqual(r.findings.map((f) => f.rule).sort(), ["github-token", "password-assignment", "slack-token"]);
  assert.ok(!JSON.stringify(r).includes(GH));
});

test("project report lists the issue as critical", async () => {
  const r = await app.actionProjectReport({ projectKey: "SEC" });
  assert.equal(r.openIssues, 1);
  assert.equal(r.critical, 1);
});

test("redact cleans description and comment", async () => {
  const r = await app.resolver.redactIssue({ payload: {}, context: { extension: { issue: { key: "SEC-1" } } } });
  assert.equal(r.redacted, 2);
  assert.deepEqual(r.skipped, ["comment by Boss"]);
  assert.equal(r.remaining, 1);
  issue.fields.comment.comments.shift(); // admin removed the comment later
  assert.ok(!JSON.stringify(issue).includes(GH));
  assert.ok(!JSON.stringify(issue).includes("Winter2026!"));
  await app.resolver.redactIssue({ payload: {}, context: { extension: { issue: { key: "SEC-1" } } } });
  const after = await app.actionScanIssue({ issueKey: "SEC-1" });
  assert.equal(after.summary.risk, "clean");
  const rep = await app.actionProjectReport({ projectKey: "SEC" });
  assert.equal(rep.openIssues, 0);
  assert.equal(rep.secretsRedacted, 2); // second run had nothing left to redact
});

test("Confluence page scan and redact", async () => {
  const s = await app.actionScanPage({ pageId: "77" });
  assert.deepEqual(s.findings.map((f) => f.rule).sort(), ["connection-string", "password-assignment"]);
  const r = await app.resolver.redactPage({ payload: {}, context: { extension: { content: { id: "77" } } } });
  assert.equal(r.redacted, 2);
  assert.equal(page.version.number, 4);
  assert.ok(!page.title.includes("Hunter2026x"), "title redacted too");
  assert.ok(!page.body.storage.value.includes("Tr0ub4dor"));
});

test("dashboard hides issues the user cannot open", async () => {
  store.set("issue:SEC-99", { issueKey: "SEC-99", title: "Restricted HR issue", project: "SEC", risk: "critical", total: 1, at: Date.now() });
  const r = await app.resolver.projectReport({ payload: {}, context: { extension: { project: { key: "SEC" } } } });
  assert.ok(!r.issues.some((i) => i.issueKey === "SEC-99"));
  store.delete("issue:SEC-99");
});

test("scan-text action", async () => {
  const r = await app.actionScanText({ text: "AKIA" + "IOSFODNN7EXAMPLE" });
  assert.equal(r.summary.risk, "critical");
});

test("rescanProject via JQL", async () => {
  const r = await app.resolver.rescanProject({ payload: {}, context: { extension: { project: { key: "SEC" } } } });
  assert.equal(r.scanned, 1);
});
