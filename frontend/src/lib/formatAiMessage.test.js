import test from "node:test";
import assert from "node:assert/strict";
import { parseAiBlocks, parseInlineTokens } from "./formatAiMessage.js";

test("parseAiBlocks separates intro paragraphs and bullet lists", () => {
  const input = [
    "Based on the evidence:",
    "",
    "* **DMARC:** Enabled (`email_security.dmarc.enabled`).",
    "- Second bullet item.",
    "",
    "Closing line.",
  ].join("\n");

  const blocks = parseAiBlocks(input);
  assert.deepEqual(blocks, [
    { type: "paragraph", text: "Based on the evidence:" },
    {
      type: "list",
      items: [
        "**DMARC:** Enabled (`email_security.dmarc.enabled`).",
        "Second bullet item.",
      ],
    },
    { type: "paragraph", text: "Closing line." },
  ]);
});

test("parseInlineTokens extracts bold, italic, code, and plain text safely", () => {
  const tokens = parseInlineTokens(
    "**DMARC:** Subdomains were *not* unavailable (`module_meta.subdomains.status`).",
  );
  assert.deepEqual(tokens, [
    { type: "bold", value: "DMARC:" },
    { type: "text", value: " Subdomains were " },
    { type: "italic", value: "not" },
    { type: "text", value: " unavailable (" },
    { type: "code", value: "module_meta.subdomains.status" },
    { type: "text", value: ")." },
  ]);
});
