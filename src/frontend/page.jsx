import React, { useEffect, useState } from "react";
import ForgeReconciler, { Button, ButtonGroup, Modal, ModalBody, ModalFooter, ModalHeader, ModalTitle, ModalTransition, SectionMessage, Spinner, Stack, Text, useProductContext } from "@forge/react";
import { invoke } from "@forge/bridge";
import { Findings, Verdict } from "./common";

function App() {
  const ctx = useProductContext();
  const pageId = ctx && ctx.extension && ctx.extension.content && ctx.extension.content.id;
  const [scan, setScan] = useState(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  const [confirm, setConfirm] = useState(false);

  const run = async () => {
    setBusy(true);
    try { setScan(await invoke("scanPage", { pageId })); } catch (e) { setMsg({ type: "error", text: String(e.message || e) }); }
    setBusy(false);
  };
  useEffect(() => { if (pageId) run(); }, [pageId]);

  const redact = async () => {
    setConfirm(false); setBusy(true);
    try {
      const r = await invoke("redactPage", { pageId });
      setMsg({ type: "information", text: `Redacted ${r.redacted} secret(s). Older page versions still hold them: rotate each secret, and delete old versions if your policy requires it.` });
      await run();
    } catch (e) { setMsg({ type: "error", text: String(e.message || e) }); setBusy(false); }
  };

  if (!scan && !msg) return <Spinner label="Checking this page" />;
  return (
    <Stack space="space.200">
      {msg ? <SectionMessage appearance={msg.type}><Text>{msg.text}</Text></SectionMessage> : null}
      <Verdict summary={scan && scan.summary} what="page" />
      <ButtonGroup>
        {scan && scan.summary.total ? <Button appearance="danger" onClick={() => setConfirm(true)} isDisabled={busy}>Redact all</Button> : null}
        <Button onClick={run} isDisabled={busy}>{busy ? "Checking…" : "Scan again"}</Button>
      </ButtonGroup>
      <Findings findings={scan && scan.findings} />
      <ModalTransition>
        {confirm ? (
          <Modal onClose={() => setConfirm(false)}>
            <ModalHeader><ModalTitle>Redact {scan.summary.total} secret(s)?</ModalTitle></ModalHeader>
            <ModalBody>
              <Text>Leak Guard will save a new version of this page with each secret replaced by “[REDACTED by Leak Guard]”. The rest of the page stays as it is.</Text>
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
