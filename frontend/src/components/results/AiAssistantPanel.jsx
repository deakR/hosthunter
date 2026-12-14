import { useState } from "react";
import { chatEvidence, summarizeEvidence } from "../../lib/api";
import { parseAiBlocks, parseInlineTokens } from "../../lib/formatAiMessage";
import { ResultsModuleShell } from "./ResultsModuleShell";
import { Status } from "../ui/Status";
import { EmptyNote } from "../ui/Section";

function FormattedInline({ text }) {
  return parseInlineTokens(text).map((token, idx) => {
    if (token.type === "code") {
      return (
        <code
          key={idx}
          className="font-mono text-[11.5px] px-1 py-0.5 border border-[#E2D8CA] dark:border-[#3B2B22] bg-[#FAF6F0] dark:bg-[#1C1816] text-[#2A1D16] dark:text-[#F3EDE3]"
        >
          {token.value}
        </code>
      );
    }
    if (token.type === "bold") {
      return <strong key={idx} className="font-semibold text-[#2A1D16] dark:text-[#F3EDE3]">{token.value}</strong>;
    }
    if (token.type === "italic") {
      return <em key={idx} className="italic">{token.value}</em>;
    }
    return <span key={idx}>{token.value}</span>;
  });
}

function FormattedAiBody({ text }) {
  const blocks = parseAiBlocks(text);
  return (
    <div className="space-y-2.5 text-[13px] leading-relaxed text-[#2A1D16] dark:text-[#F3EDE3]">
      {blocks.map((block, idx) =>
        block.type === "list" ? (
          <ul key={idx} className="list-disc pl-5 space-y-1.5">
            {block.items.map((item, itemIdx) => (
              <li key={itemIdx}>
                <FormattedInline text={item} />
              </li>
            ))}
          </ul>
        ) : (
          <p key={idx}>
            <FormattedInline text={block.text} />
          </p>
        ),
      )}
    </div>
  );
}

const KEY_STORAGE = "hosthunter_gemini_session_key";

function readSessionKey() {
  try {
    return window.sessionStorage.getItem(KEY_STORAGE) || "";
  } catch {
    return "";
  }
}

export function AiAssistantView({ domain, scan, comparison = null }) {
  const [apiKey, setApiKey] = useState(readSessionKey);
  const [includeComparison, setIncludeComparison] = useState(Boolean(comparison));
  const [summary, setSummary] = useState(null);
  const [summarizing, setSummarizing] = useState(false);
  const [summaryError, setSummaryError] = useState(null);

  const [messages, setMessages] = useState([]);
  const [question, setQuestion] = useState("");
  const [chatting, setChatting] = useState(false);
  const [chatError, setChatError] = useState(null);

  const updateKey = (next) => {
    setApiKey(next);
    try {
      if (next.trim()) window.sessionStorage.setItem(KEY_STORAGE, next.trim());
      else window.sessionStorage.removeItem(KEY_STORAGE);
    } catch {
      // sessionStorage may be blocked in restricted contexts
    }
  };

  const activeComparison = includeComparison ? comparison : null;

  const handleSummarize = async () => {
    setSummarizing(true);
    setSummaryError(null);
    try {
      const result = await summarizeEvidence(scan, { comparison: activeComparison, apiKey });
      setSummary(result);
    } catch (err) {
      setSummaryError(err?.message || "Failed to generate AI summary.");
    } finally {
      setSummarizing(false);
    }
  };

  const handleAsk = async (event) => {
    event.preventDefault();
    const trimmed = question.trim();
    if (!trimmed || chatting) return;
    const nextHistory = [...messages, { role: "user", content: trimmed }];
    setMessages(nextHistory);
    setQuestion("");
    setChatting(true);
    setChatError(null);

    try {
      const res = await chatEvidence(scan, nextHistory, { comparison: activeComparison, apiKey });
      setMessages([...nextHistory, { role: "assistant", content: res.reply }]);
    } catch (err) {
      setChatError(err?.message || "AI chat request failed.");
    } finally {
      setChatting(false);
    }
  };

  return (
    <ResultsModuleShell
      kicker="Gemini Free Tier · evidence-gated brief"
      title="AI summary & Q&A"
      desc="Summarizes returned HostHunter observations and comparison diffs strictly from observed evidence. Unavailable or timed-out collectors stay un-claimed rather than reported as removed."
      status={
        <>
          <Status label={summary ? "Complete" : "Informational"} />
          <span className="text-[13px] text-stone-600 dark:text-stone-400">
            Model gemini-3.5-flash-lite · {domain} · raw WHOIS omitted
          </span>
        </>
      }
    >
      <div className="pt-6 border-b border-[#E2D8CA] dark:border-[#3B2B22] pb-6 space-y-4">
        <div className="flex flex-wrap items-end gap-4">
          <div className="min-w-[240px] flex-1">
            <label htmlFor="gemini-session-key" className="results-evidence-label block mb-1">
              Gemini free-tier API key (optional if set on backend)
            </label>
            <input
              id="gemini-session-key"
              type="password"
              value={apiKey}
              onChange={(event) => updateKey(event.target.value)}
              placeholder="Leave blank to use backend GEMINI_API_KEY env var"
              className="w-full border border-[#D8CCBC] dark:border-[#3B2B22] bg-white dark:bg-[#191614] px-3 py-2 font-mono text-[12px] text-[#2A1D16] dark:text-[#F3EDE3]"
            />
          </div>
          <button
            type="button"
            onClick={handleSummarize}
            disabled={summarizing}
            className="px-4 py-2 text-[11px] font-semibold uppercase tracking-[0.08em] bg-[#2A1D16] text-[#FBF9F5] dark:bg-[#F3EDE3] dark:text-[#151311] disabled:opacity-45"
          >
            {summarizing ? "Summarizing..." : "Generate AI summary"}
          </button>
        </div>

        {comparison && (
          <label className="inline-flex items-center gap-2 text-[12px] text-stone-600 dark:text-stone-400 cursor-pointer">
            <input
              type="checkbox"
              checked={includeComparison}
              onChange={(event) => setIncludeComparison(event.target.checked)}
            />
            Include latest snapshot comparison diff in AI context
          </label>
        )}
      </div>

      {summaryError && (
        <div className="mt-4 px-3.5 py-2.5 border border-[#9A603B]/40 bg-[#FAF4ED] dark:bg-[#241B15] text-[12px] text-[#8F5330] dark:text-[#E5B88E]">
          {summaryError}
        </div>
      )}

      <div className="mt-6">
        <div className="results-evidence-label mb-3">Evidence summary</div>
        {!summary ? (
          <EmptyNote
            title="No AI summary generated yet"
            desc="Click Generate AI summary above to produce a field-cited summary without claiming missing or timed-out sources."
          />
        ) : (
          <div className="border border-[#E2D8CA] dark:border-[#3B2B22] p-4 space-y-4">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <strong className="text-[15px] text-[#2A1D16] dark:text-[#F3EDE3]">{summary.headline}</strong>
              <span className="font-mono text-[10px] uppercase tracking-[0.08em] text-stone-500">{summary.model}</span>
            </div>

            {summary.key_findings?.length > 0 && (
              <div>
                <div className="results-evidence-label mb-1.5">Key findings</div>
                <ul className="list-disc pl-5 space-y-1 text-[13px] text-[#2A1D16] dark:text-[#F3EDE3]">
                  {summary.key_findings.map((item, idx) => <li key={idx}><FormattedInline text={item} /></li>)}
                </ul>
              </div>
            )}

            {summary.uncertainty_notes?.length > 0 && (
              <div>
                <div className="results-evidence-label mb-1.5">Withheld & partial evidence notes</div>
                <ul className="list-disc pl-5 space-y-1 text-[13px] text-stone-600 dark:text-stone-400">
                  {summary.uncertainty_notes.map((item, idx) => <li key={idx}><FormattedInline text={item} /></li>)}
                </ul>
              </div>
            )}

            {summary.recommended_checks?.length > 0 && (
              <div>
                <div className="results-evidence-label mb-1.5">Follow-up verification steps</div>
                <ul className="list-disc pl-5 space-y-1 text-[13px] text-stone-600 dark:text-stone-400">
                  {summary.recommended_checks.map((item, idx) => <li key={idx}><FormattedInline text={item} /></li>)}
                </ul>
              </div>
            )}
          </div>
        )}
      </div>

      <div className="mt-8 border-t border-[#E2D8CA] dark:border-[#3B2B22] pt-6">
        <div className="results-evidence-label mb-3">Ask follow-up questions</div>
        {messages.length > 0 && (
          <div className="space-y-3 mb-4">
            {messages.map((msg, idx) => (
              <div
                key={idx}
                className={`p-3 border text-[13px] leading-relaxed ${
                  msg.role === "user"
                    ? "border-[#CDBA9E] dark:border-[#513C2F] bg-[#FAF6F0] dark:bg-[#1C1816]"
                    : "border-[#E2D8CA] dark:border-[#3B2B22] bg-white dark:bg-[#151311]"
                }`}
              >
                <div className="font-mono text-[10px] uppercase tracking-[0.08em] text-stone-500 mb-1">
                  {msg.role === "user" ? "You" : "HostHunter AI"}
                </div>
                {msg.role === "user" ? (
                  <div className="whitespace-pre-wrap text-[#2A1D16] dark:text-[#F3EDE3]">{msg.content}</div>
                ) : (
                  <FormattedAiBody text={msg.content} />
                )}
              </div>
            ))}
          </div>
        )}

        {chatError && (
          <div className="mb-3 px-3.5 py-2.5 border border-[#9A603B]/40 bg-[#FAF4ED] dark:bg-[#241B15] text-[12px] text-[#8F5330] dark:text-[#E5B88E]">
            {chatError}
          </div>
        )}

        <form onSubmit={handleAsk} className="flex flex-wrap gap-3">
          <input
            type="text"
            value={question}
            onChange={(event) => setQuestion(event.target.value)}
            placeholder="Ask about DMARC, DNS timeouts, SSL expiry, or recent snapshot changes..."
            className="flex-1 min-w-[240px] border border-[#D8CCBC] dark:border-[#3B2B22] bg-white dark:bg-[#191614] px-3 py-2 text-[13px] text-[#2A1D16] dark:text-[#F3EDE3]"
          />
          <button
            type="submit"
            disabled={chatting || !question.trim()}
            className="px-4 py-2 text-[11px] font-semibold uppercase tracking-[0.08em] bg-[#2A1D16] text-[#FBF9F5] dark:bg-[#F3EDE3] dark:text-[#151311] disabled:opacity-45"
          >
            {chatting ? "Thinking..." : "Ask AI"}
          </button>
        </form>
      </div>
    </ResultsModuleShell>
  );
}
