import { useRef, useEffect } from "react";

export default function Composer({ value, onChange, onSend, busy, onAbort }) {
  const ref = useRef(null);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = Math.min(el.scrollHeight, 220) + "px";
  }, [value]);

  function onKeyDown(e) {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      if (!busy) onSend();
    }
  }

  return (
    <div className="glass mx-auto w-full max-w-3xl rounded-2xl p-2 shadow-[0_8px_40px_rgba(0,0,0,0.45)]">
      <div className="flex items-end gap-2">
        <textarea
          ref={ref}
          rows={1}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          onKeyDown={onKeyDown}
          placeholder={busy ? "generating… (Esc to stop)" : "Message the model… (Enter to send, Shift+Enter for a newline)"}
          className="max-h-[220px] min-h-[44px] flex-1 resize-none bg-transparent px-3 py-2.5 text-[15px] leading-relaxed text-fg placeholder-fg-dim/70 outline-none"
          spellCheck={false}
        />
        {busy ? (
          <button
            onClick={onAbort}
            className="mb-0.5 grid size-10 shrink-0 place-items-center rounded-xl border border-red-400/30 bg-red-400/10 text-red-300 transition hover:bg-red-400/20"
            title="Stop generating"
          >
            <svg width="14" height="14" viewBox="0 0 14 14">
              <rect x="1" y="1" width="12" height="12" rx="2" fill="currentColor" />
            </svg>
          </button>
        ) : (
          <button
            onClick={onSend}
            disabled={!value.trim()}
            className="mb-0.5 grid size-10 shrink-0 place-items-center rounded-xl bg-cyan-400/90 text-ink transition hover:bg-cyan-300 disabled:cursor-not-allowed disabled:opacity-30"
            title="Send"
          >
            <svg width="16" height="16" viewBox="0 0 16 16" fill="none">
              <path d="M2 8h11M9 3.5 13.5 8 9 12.5" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </button>
        )}
      </div>
    </div>
  );
}