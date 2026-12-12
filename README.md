# Leak Guard for Jira and Confluence

People paste passwords, API keys and database URLs into tickets and wiki pages every day ("here's the staging token, just for now"). Everyone who can open that ticket can copy the secret, and it stays in the history for years. **Leak Guard finds those secrets the moment they appear, explains the risk, and removes them in one click.**

Built on **Atlassian Forge**. It includes a **Rovo agent** and a **Forge MCP server** (`rovo:mcp`).

## What it does

| Where | What you get |
|---|---|
| **Jira issue panel** | Scans the summary, description and every comment. Shows masked findings by severity, explains how to rotate each secret, and offers **Redact all** with a confirmation. |
| **Automatic guard** (trigger) | Checks every new issue, edit and comment. If it finds a secret, it adds the `leak-guard` label and posts one warning with masked values. It never posts the same warning twice. |
| **Project page** | Dashboard for the project: issues with secrets, critical count, secrets redacted, and severity chart. It can also scan everything updated in the last 30 days. |
| **Confluence page byline** | The same scan and redact for page title and body, code blocks included. Redaction saves a new page version. |
| **Rovo agent "Leak Guard"** | "Check SEC-12 for secrets", "Which issues in SEC have leaked keys?", "Is this config safe to paste?", "Clean up SEC-12" (it asks before redacting). |
| **MCP tools** | `scan-jira-issue`, `scan-text`, `project-leak-report`, `scan-confluence-page`, so other agents can call them too. |

## What it detects (17 rules)

* **Private keys:** RSA, EC, OpenSSH and PGP.
* **Cloud and SaaS tokens:** AWS key ID and secret, GitHub, **Atlassian API tokens**, Slack tokens and webhooks, Stripe live keys, Google API keys, OpenAI/Anthropic/OpenRouter keys, Telegram bot tokens, and JWTs.
* **Database credentials:** connection strings with passwords (Postgres, MySQL, MongoDB, Redis, AMQP, SQL Server).
* **Plain-text passwords:** "password: …", including Russian «пароль». Placeholders like `${DB_PASSWORD}` and `****` are ignored.
* **Personal and financial data:** payment card numbers (Luhn-checked), IBAN (mod-97 checked) and Kazakhstan IIN national ID (checksum-checked).

Checksums keep false positives low: a random 16-digit order number is not reported as a card.

## Privacy by design

* Secrets are **never stored** and never shown in full. Findings are masked (`ghp_••••••••a1B2`) in the UI, in comments, in Rovo answers and in MCP output.
* App storage holds only issue key, title, counts and rule names, which the dashboard needs.
* Everything runs on Forge, inside Atlassian. There are no external services and no egress.

## Install (for judges)

1. Open the installation link from the Devpost submission and choose your Jira and Confluence site.
2. Create an issue whose description contains, for example, `db password: Winter2026!` or `postgres://app:S3cretPass@db.internal/prod`.
3. Within a few seconds the issue gets the `leak-guard` label and a warning comment. Open the **Leak Guard** panel on the issue, then click **Redact all**.
4. Open the project sidebar, then **Leak Guard**, to see the dashboard.
5. In Rovo chat, pick the **Leak Guard** agent and ask "Which issues in this project contain secrets?".
6. In Confluence, open a page that contains a key, then click **Leak Guard** under the title.

## Develop

```bash
npm install
npm test          # 19 tests: detection rules plus the backend against a fake Jira/Confluence
forge register && forge deploy && forge install
```

MIT licensed.

## Privacy and terms

* [Privacy policy](docs/privacy.md): Leak Guard runs only on Atlassian Forge and never stores a full secret.
* [Terms of use](docs/terms.md)
* Support: [GitHub issues](https://github.com/jraf8888-maker/leak-guard/issues)
