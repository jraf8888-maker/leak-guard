import React, { useEffect, useState } from "react";
import ForgeReconciler, {
  Box, Button, DonutChart, DynamicTable, EmptyState, Heading, Inline, Link, Lozenge,
  SectionMessage, Spinner, Stack, Text, useProductContext, xcss,
} from "@forge/react";
import { invoke } from "@forge/bridge";
import { SEVERITY } from "./common";

const tile = xcss({ padding: "space.200", borderRadius: "border.radius.200", backgroundColor: "color.background.neutral", minWidth: "160px" });

function Stat({ label, value }) {
  return (
    <Box xcss={tile}>
      <Stack space="space.050">
        <Heading as="h2">{String(value)}</Heading>
        <Text>{label}</Text>
      </Stack>
    </Box>
  );
}

function App() {
  const ctx = useProductContext();
  const projectKey = ctx && ctx.extension && ctx.extension.project && ctx.extension.project.key;
  const [rep, setRep] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  const load = async (fn) => {
    setBusy(true); setError(null);
    try { setRep(await invoke(fn, { projectKey })); } catch (e) { setError(String(e.message || e)); }
    setBusy(false);
  };
  useEffect(() => { if (projectKey) load("projectReport"); }, [projectKey]);

  if (!rep && !error) return <Spinner label="Loading Leak Guard report" />;
  const open = rep ? rep.issues.filter((i) => i.risk !== "clean") : [];
  const chart = ["critical", "high", "medium"].map((k) => ({ type: SEVERITY[k].text, count: open.filter((i) => i.risk === k).length })).filter((x) => x.count);

  return (
    <Stack space="space.300">
      <Inline spread="space-between" alignBlock="center">
        <Heading as="h2">Secrets in {projectKey}</Heading>
        <Button appearance="primary" onClick={() => load("rescanProject")} isDisabled={busy}>
          {busy ? "Scanning…" : "Scan issues updated in the last 30 days"}
        </Button>
      </Inline>
      {error ? <SectionMessage appearance="error"><Text>{error}</Text></SectionMessage> : null}
      {rep ? (
        <Inline space="space.200">
          <Stat label="Issues with secrets" value={rep.openIssues} />
          <Stat label="Critical" value={rep.critical} />
          <Stat label="Secrets redacted" value={rep.secretsRedacted} />
          {typeof rep.scanned === "number" ? <Stat label="Issues scanned now" value={rep.scanned} /> : null}
        </Inline>
      ) : null}
      {chart.length ? <DonutChart
          data={chart} colorAccessor="type" valueAccessor="count" labelAccessor="type"
          title="Open issues by risk" subtitle="Each issue counts once, at its highest severity"
          colorPalette={[{ key: "Critical", value: "#C9372C" }, { key: "High", value: "#E2B203" }, { key: "Medium", value: "#1D7AFC" }]}
          showMarkLabels hideMenu height={320}
        /> : null}
      {rep && rep.issues.length ? (
        <DynamicTable
          head={{ cells: [{ key: "k", content: "Issue" }, { key: "r", content: "Risk" }, { key: "t", content: "What was found" }, { key: "s", content: "Status" }] }}
          rows={rep.issues.map((i) => ({
            key: i.issueKey,
            cells: [
              { key: "k", content: <Link href={`/browse/${i.issueKey}`}>{`${i.issueKey} ${i.title || ""}`}</Link> },
              { key: "r", content: i.risk === "clean" ? <Lozenge appearance="success">Clean</Lozenge> : <Lozenge appearance={SEVERITY[i.risk].appearance} isBold>{SEVERITY[i.risk].text}</Lozenge> },
              { key: "t", content: (i.types || []).join(", ") || "—" },
              { key: "s", content: i.redacted ? `Redacted ${i.redacted}` : i.risk === "clean" ? "OK" : "Needs action" },
            ],
          }))}
          rowsPerPage={20}
        />
      ) : rep ? (
        <EmptyState header="No secrets found yet" description="Leak Guard checks every new issue, edit and comment automatically. Click the scan button to check recent issues now." />
      ) : null}
    </Stack>
  );
}

ForgeReconciler.render(<React.StrictMode><App /></React.StrictMode>);
