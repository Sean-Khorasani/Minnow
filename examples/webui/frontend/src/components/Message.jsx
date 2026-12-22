import { useMemo } from "react";
import { renderMarkdown } from "../lib/markdown.js";

function Avatar({ role }) {
  const isUser = role === "user";
  return (
    <div
      className={
        "mt-0.5 grid size-8 shrink-0 place-items-center rounded-full border text-[13px] font-semibold " +
        (isUser
          ? "border-cyan-400/30 bg-cyan-400/10 text-cyan-300"
          : "border-indigo-400/30 bg-indigo-400/10 text-indigo-300")
      }
      aria-hidden
    >
      {isUser ? "U" : "AI"}
    </div>
  );
}

function Reasoning({ text }) {
  const words = text.trim().split(/\s+/).length;
  return (
    /* Uncontrolled <details>: the browser owns the open attribute. A React
     * controlled `open` prop fights the native toggle and reverts it, so we
     * never set it here; the chevron spin is pure CSS (details[open] .chev). */
    <details className="mb-2 rounded-xl border border-indigo-400/20 bg-indigo-400/5 text-[13px]">
      <summary className="flex select-none items-center gap-1.5 px-3 py-1.5 font-medium text-indigo-300/90">
        <span className="chev">▶</span>
        <span>reasoning</span>
        <span className="text-indigo-300/50">({words} words)</span>
      </summary>
      <div className="max-h-64 overflow-y-auto px-3 pb-2.5 text-fg-dim whitespace-pre-wrap">
        {text}
      </div>
    </details>
  );
}

export default function Message({ msg, streaming }) {
  const html = useMemo(
    () => (msg.role === "assistant" ? renderMarkdown(msg.content) : null),
    [msg.content, msg.role]
  );
  const isUser = msg.role === "user";
  const isEmpty = !msg.content && !msg.reasoning;

  return (
    <div className="rise flex gap-3 px-4 py-3 sm:px-6">
      <Avatar role={msg.role} />
      <div className="min-w-0 flex-1">
        <div className="mb-1 flex items-baseline gap-2 text-[11px] uppercase tracking-wider text-fg-dim">
          <span>{isUser ? "you" : msg.model || "assistant"}</span>
        </div>
        {isUser ? (
          <div className="whitespace-pre-wrap leading-relaxed">{msg.content}</div>
        ) : (
          <>
            {msg.reasoning ? <Reasoning text={msg.reasoning} /> : null}
            {isEmpty && streaming ? (
              <div className="flex items-center gap-1.5 py-1 text-fg-dim">
                <span className="size-1.5 animate-bounce rounded-full bg-cyan-400 [animation-delay:-0.3s]" />
                <span className="size-1.5 animate-bounce rounded-full bg-cyan-400 [animation-delay:-0.15s]" />
                <span className="size-1.5 animate-bounce rounded-full bg-cyan-400" />
              </div>
            ) : null}
            {msg.content ? (
              <div
                className={
                  "md" +
                  (streaming && msg.streaming ? " caret" : "")
                }
                dangerouslySetInnerHTML={{ __html: html }}
              />
            ) : null}
          </>
        )}
      </div>
    </div>
  );
}