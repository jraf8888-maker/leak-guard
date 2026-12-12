import React, { useEffect, useState } from "react";
import ForgeReconciler, {
  Button, ButtonGroup, Modal, ModalBody, ModalFooter, ModalHeader, ModalTitle, ModalTransition,
  SectionMessage, Spinner, Stack, Text, useProductContext,
} from "@forge/react";
import { invoke } from "@forge/bridge";
import { Findings, Verdict } from "./common";

function App() {
  const ctx = useProductContext();
  const issueKey = ctx && ctx.extension && ctx.extension.issue && ctx.extension.issue.key;
  const [scan, setScan] = useState(null);
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [done, setDone] = useState(null);
  const [error, setError] = useState(null);

  const run = async () => {
    setBusy(true); setError(null);
    try { setScan(await invoke("scanIssue", { issueKey })); }
    catch (e) { setError(String(e.message || e)); }
    setBusy(false);
  };
  useEffect(() => { if (issueKey) run(); }, [issueKey]);

  const redact = async () => {
    setConfirm(false); setBusy(true);
    try { const r = await invoke("redactIssue", { issueKey }); setDone(r); await run(); }
    catch (e) { setError(String(e.message || e)); setBusy(false); }
  };

  if (!scan && !error) return <Spinner label="Checking this issue" />;
  return (
    <Stack space="space.200">
      {error ? <SectionMessage appearance="error" title="Leak Guard could not finish"><Text>{error}</Text></SectionMessage> : null}
      {done ? (
        <SectionMessage appearance={done.skipped && done.skipped.length ? "warning" : "information"} title={`Redacted ${done.redacted} secret(s)`}>
          <Text>The text is cleaned, but the old values are still in the issue history and may have been copied. Rotate every secret that was listed.</Text>
          {done.skipped && done.skipped.length ? <Text>{`Could not edit: ${done.skipped.join(", ")}. You need permission to edit other people's comments. Ask a project admin to redact them.`}</Text> : null}
        </SectionMessage>
      ) : null}
      <Verdict summary={scan && scan.summary} what="issue" />
      <ButtonGroup>
        {scan && scan.summary.total ? (
          <Button appearance="danger" onClick={() => setConfirm(true)} isDisabled={busy}>Redact all</Button>
        ) : null}
        <Button onClick={run} isDisabled={busy}>{busy ? "Checking…" : "Scan again"}</Button>
      </ButtonGroup>
      <Findings findings={scan && scan.findings} />
      <ModalTransition>
        {confirm ? (
          <Modal onClose={() => setConfirm(false)}>
            <ModalHeader><ModalTitle>Redact {scan.summary.total} secret(s)?</ModalTitle></ModalHeader>
            <ModalBody>
              <Text>Leak Guard will replace each secret in the summary, description and comments with “[REDACTED by Leak Guard]”. The rest of the text stays as it is.</Text>
            </ModalBody>
            <ModalFooter>
              <Button appearance="subtle" onClick={() => setConfirm(false)}>Cancel</Button>
              <Button appearance="danger" onClick={redact}>Redact</Button>
            </ModalFooter>
          </Modal>
        ) : null}
      </ModalTransition>
    </Stack>
  );
}

ForgeReconciler.render(<React.StrictMode><App /></React.StrictMode>);
