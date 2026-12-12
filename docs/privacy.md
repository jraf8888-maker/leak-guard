# Leak Guard: Privacy Policy

Last updated: 13 December 2026

**Where Leak Guard runs.** Leak Guard is an Atlassian Forge app, and all of its code runs on Atlassian's Forge platform. The app makes no calls to servers outside Atlassian.

**What it reads.** Leak Guard reads the summary, description and comments of Jira issues, and the title and body of Confluence pages. It reads them only to scan for leaked secrets and personal data, when an issue is created or changed, or when a user opens the app.

**What it stores.** Leak Guard uses Forge app storage on your site. For each issue where something was found, it stores the issue key, the title (first 120 characters), the project key, finding counts, the names of the detection rules that matched, and timestamps. It also stores a short fingerprint of masked findings, so it does not post the same warning twice. **It never stores a full secret, password, key, card number or ID number.**

**What it changes.** When it finds a possible secret, Leak Guard adds the `leak-guard` label and one warning comment with masked values. It edits issue or page text only when a user explicitly clicks **Redact**, or confirms redaction through the Rovo agent.

**Sharing.** No data is sold, shared or sent to third parties.

**Deletion.** Uninstalling the app removes its Forge storage, as described in Atlassian's Forge data retention rules.

**Contact.** Open an issue at https://github.com/jraf8888-maker/leak-guard/issues
