import React from "react";
import { Box, Code, Heading, Inline, Link, Lozenge, SectionMessage, Stack, Strong, Text, xcss } from "@forge/react";

export const SEVERITY = {
  critical: { appearance: "removed", text: "Critical" },
  high: { appearance: "moved", text: "High" },
  medium: { appearance: "default", text: "Medium" },
};

const card = xcss({
  padding: "space.150",
  borderRadius: "border.radius.200",
  borderWidth: "border.width",
  borderStyle: "solid",
  borderColor: "color.border",
});

export function Verdict({ summary, what }) {
  if (!summary) return null;
  if (summary.risk === "clean") {
    return (
      <SectionMessage appearance="success" title={`No secrets found in this ${what}`}>
        <Text>Leak Guard checked passwords, API keys, tokens, private keys, connection strings, card numbers, IBANs and national IDs.</Text>
      </SectionMessage>
    );
  }
  const parts = ["critical", "high", "medium"].filter((k) => summary[k]).map((k) => `${summary[k]} ${k}`);
  return (
    <SectionMessage appearance={summary.risk === "medium" ? "warning" : "error"} title={`${summary.total} possible secret(s) in this ${what}`}>
      <Text>{parts.join(", ")}. Anyone who can open this {what} can copy them. Redact them, then rotate each one.</Text>
    </SectionMessage>
  );
}

export function Findings({ findings }) {
  if (!findings || !findings.length) return null;
  return (
    <Stack space="space.100">
      {findings.map((f, i) => (
        <Box key={i} xcss={card}>
          <Stack space="space.075">
            <Inline space="space.100" alignBlock="center">
              <Lozenge appearance={SEVERITY[f.severity].appearance} isBold>{SEVERITY[f.severity].text}</Lozenge>
              <Strong>{f.label}</Strong>
              <Text>in {f.where}</Text>
            </Inline>
            <Code>{f.masked}</Code>
            <Text>{f.fix}</Text>
            {f.rotateUrl ? <Link href={f.rotateUrl} openNewTab>Rotate it here</Link> : null}
          </Stack>
        </Box>
      ))}
    </Stack>
  );
}

export function Title({ children }) {
  return <Heading as="h3">{children}</Heading>;
}
