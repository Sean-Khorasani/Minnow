import { useCallback, useEffect, useRef, useState } from "react";
import Message from "./components/Message.jsx";
import Composer from "./components/Composer.jsx";

let nextId = 1;

export default function App() {
  const [config, setConfig] = useState(null);       // /api/config payload
  const [configError, setConfigError] = useState(null);
  const [providerId, setProviderId] = useState("");
  const [modelId, setModelId] = useState("");
  const [messages, setMessages] = useState([]);     // {id, role, content, reasoning, model}
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const abortRef = useRef(null);
  const bottomRef = useRef(null);
  const listRef = useRef(null);

  /* Load providers/models from the opencode config via the Node backend. */
  useEffect(() => {
    fetch("/api/config")
      .then((r) => r.json())
      .then((cfg) => {
        setConfig(cfg);
        if (cfg.ok && cfg.providers.length) {
          const first = cfg.providers[0];
          setProviderId(first.id);
          if (first.models.length) setModelId(first.models[0].id);
        } else {
          setConfigError(cfg.error || "no providers found");
        }
      })
      .catch((err) => setConfigError(String(err)));
  }, []);

  /* Keep the view pinned to the bottom while the model talks. */
  useEffect(() => {
    const el = listRef.current;
    if (!el) return;
    const nearBottom =
      el.scrollHeight - el.scrollTop - el.clientHeight < 160;
    if (nearBottom) el.scrollTop = el.scrollHeight;
  }, [messages]);

  const provider = config?.providers?.find((p) => p.id === providerId);
  const models = provider?.models || [];

  const stop = useCallback(() => {
    abortRef.current?.abort();
    abortRef.current = null;
    setBusy(false);
    setMessages((ms) =>
      ms.map((m) => (m.streaming ? { ...m, streaming: false } : m))
    );
  }, []);

  useEffect(() => {
    function onKey(e) {
      if (e.key === "Escape" && busy) stop();
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [busy, stop]);

  const send = useCallback(async () => {
    const text = input.trim();
    if (!text || busy) return;
    setInput("");
    const userMsg = { id: nextId++, role: "user", content: text };
    const aiMsg = { id: nextId++, role: "assistant", content: "", reasoning: "", model: modelId, streaming: true };
    setMessages((ms) => [...ms, userMsg, aiMsg]);
    setBusy(true);

    const controller = new AbortController();
    abortRef.current = controller;

    try {
      const res = await fetch("/api/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: controller.signal,
        body: JSON.stringify({
          provider: providerId,
          model: modelId,
          messages: [...messages, userMsg].map((m) => ({
            role: m.role === "user" ? "user" : "assistant",
            content: m.content,
          })),
        }),
      });
      if (!res.ok || !res.body) {
        const err = await res.text().catch(() => "");
        throw new Error(`HTTP ${res.status}: ${err.slice(0, 300)}`);
      }

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      let content = "", reasoning = "";

      const patch = (fn) =>
        setMessages((ms) =>
          ms.map((m) => (m.id === aiMsg.id ? fn(m) : m))
        );

      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        /* SSE events are newline-delimited; keep the tail as partial line. */
        let idx;
        while ((idx = buf.indexOf("\n")) >= 0) {
          const line = buf.slice(0, idx).trim();
          buf = buf.slice(idx + 1);
          if (!line.startsWith("data:")) continue;
          const payload = line.slice(5).trim();
          if (payload === "[DONE]") continue;
          try {
            const obj = JSON.parse(payload);
            const delta = obj.choices?.[0]?.delta || {};
            if (delta.content) content += delta.content;
            if (delta.reasoning) reasoning += delta.reasoning;
            if (content || reasoning) {
              const c = content, r = reasoning;
              patch((m) => ({ ...m, content: c, reasoning: r }));
            }
          } catch {
            /* partial JSON line (shouldn't happen with \n framing) */
          }
        }
      }
      const c = content, r = reasoning;
      patch((m) => ({
        ...m,
        content: c || "(empty response)",
        reasoning: r,
        streaming: false,
      }));
    } catch (err) {
      if (err.name === "AbortError") {
        setMessages((ms) =>
          ms.map((m) => (m.id === aiMsg.id ? { ...m, streaming: false } : m))
        );
      } else {
        setMessages((ms) =>
          ms.map((m) =>
            m.id === aiMsg.id
              ? { ...m, content: `**Error:** ${err.message}`, streaming: false }
              : m
          )
        );
      }
    } finally {
      abortRef.current = null;
      setBusy(false);
    }
  }, [input, busy, messages, providerId, modelId, stop]);

  return (
    <div className="flex h-full flex-col">
      {/* Header */}
      <header className="glass sticky top-0 z-10 flex items-center gap-3 rounded-none border-x-0 border-t-0 px-4 py-2.5 sm:px-6">
        <div className="flex items-center gap-2.5">
          <div className="grid size-8 place-items-center rounded-lg bg-gradient-to-br from-cyan-400/20 to-indigo-400/20 text-cyan-300">
            <svg width="16" height="16" viewBox="0 0 24 24" fill="none">
              <path d="M12 3v3m0 12v3M3 12h3m12 0h3M5.6 5.6l2.1 2.1m8.6 8.6 2.1 2.1M5.6 18.4l2.1-2.1m8.6-8.6 2.1-2.1" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
              <circle cx="12" cy="12" r="3.2" stroke="currentColor" strokeWidth="1.6" />
            </svg>
          </div>
          <div>
            <div className="text-[15px] font-semibold leading-tight">Minimal Chat</div>
            <div className="text-[11px] leading-tight text-fg-dim">
              {configError
                ? "config unavailable"
                : config?.ok
                ? `served by ${config.providers.length} provider(s) · opencode config`
                : "loading…"}
            </div>
          </div>
        </div>
        <div className="ml-auto flex items-center gap-2">
          {models.length > 1 && (
            <select
              value={modelId}
              onChange={(e) => setModelId(e.target.value)}
              className="rounded-lg border border-edge bg-panel-2 px-2.5 py-1.5 text-[13px] text-fg outline-none transition hover:border-cyan-400/40 focus:border-cyan-400/60"
              title="Model"
            >
              {models.map((m) => (
                <option key={m.id} value={m.id}>{m.name}</option>
              ))}
            </select>
          )}
          <button
            onClick={() => setMessages([])}
            disabled={busy || !messages.length}
            className="rounded-lg border border-edge bg-panel-2 px-2.5 py-1.5 text-[13px] text-fg-dim transition hover:border-cyan-400/40 hover:text-fg disabled:opacity-40"
            title="Clear conversation"
          >
            clear
          </button>
        </div>
      </header>

      {/* Config error banner */}
      {configError && (
        <div className="mx-auto mt-3 w-full max-w-3xl px-4 sm:px-6">
          <div className="rounded-xl border border-red-400/30 bg-red-400/10 px-4 py-3 text-[13px] text-red-300">
            Could not read the opencode config: {configError}. Check that
            ~/.config/opencode/opencode.json exists and the backend is running.
          </div>
        </div>
      )}

      {/* Messages */}
      <main ref={listRef} className="flex-1 overflow-y-auto">
        <div className="mx-auto w-full max-w-3xl">
          {messages.length === 0 ? (
            <EmptyState provider={provider} model={modelId} />
          ) : (
            messages.map((m) => (
              <Message key={m.id} msg={m} streaming={busy} />
            ))
          )}
          <div ref={bottomRef} className="h-2" />
        </div>
      </main>

      {/* Composer */}
      <footer className="px-4 pb-4 pt-2 sm:px-6">
        <Composer
          value={input}
          onChange={setInput}
          onSend={send}
          busy={busy}
          onAbort={stop}
        />
        <div className="mx-auto mt-1.5 max-w-3xl text-center text-[11px] text-fg-dim/60">
          {provider
            ? `${provider.id} · ${provider.baseURL || "no baseURL"} · context ${
                models.find((m) => m.id === modelId)?.context || "?"
              }`
            : "waiting for config…"}
        </div>
      </footer>
    </div>
  );
}

function EmptyState({ provider, model }) {
  const hints = [
    "Explain how epoll level-triggered vs edge-triggered differ",
    "Write a POSIX C function that parses an HTTP header block",
    "Summarize the CAP theorem in three bullet points",
  ];
  return (
    <div className="flex flex-col items-center justify-center gap-6 px-6 py-24 text-center">
      <div className="grid size-16 place-items-center rounded-2xl border border-edge bg-panel-2 text-cyan-300 shadow-[0_0_60px_rgba(34,211,238,0.15)]">
        <svg width="30" height="30" viewBox="0 0 24 24" fill="none">
          <path d="M12 3v3m0 12v3M3 12h3m12 0h3M5.6 5.6l2.1 2.1m8.6 8.6 2.1 2.1M5.6 18.4l2.1-2.1m8.6-8.6 2.1-2.1" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
          <circle cx="12" cy="12" r="3.4" stroke="currentColor" strokeWidth="1.4" />
        </svg>
      </div>
      <div>
        <h1 className="text-xl font-semibold">Start a conversation</h1>
        <p className="mt-1.5 max-w-md text-[13.5px] text-fg-dim">
          Providers and models are read live from your opencode config
          (~/.config/opencode/opencode.json).
        </p>
      </div>
      <div className="flex flex-wrap justify-center gap-2">
        {hints.map((h) => (
          <span
            key={h}
            className="rounded-full border border-edge bg-panel-2 px-3.5 py-1.5 text-[12.5px] text-fg-dim"
          >
            {h}
          </span>
        ))}
      </div>
    </div>
  );
}