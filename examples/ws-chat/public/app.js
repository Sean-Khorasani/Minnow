"use strict";
/* MF Chat — zero-dependency WebSocket client.
 * Handshake is terminated by the C server; frames are JSON text messages. */
(() => {
  const ROOMS = [
    { id: "lobby", topic: "Everyone welcome" },
    { id: "dev", topic: "Build logs, bugs & commits" },
    { id: "music", topic: "Now playing" },
    { id: "random", topic: "Off topic" },
  ];
  const ROOM_IDS = ROOMS.map((r) => r.id);
  const EMOJIS = ["🔥", "❤️", "😂", "👍", "🎉", "👀"];
  const MAX_LEN = 2000;

  const $ = (id) => document.getElementById(id);
  const el = {
    statusCard: $("statusCard"), statusText: $("statusText"), statusSub: $("statusSub"),
    latency: $("latency"), roomTitle: $("roomTitle"), roomTopic: $("roomTopic"),
    headCount: $("headCount"), userCount: $("userCount"), userList: $("userList"),
    roomChips: $("roomChips"), nameForm: $("nameForm"), nameInput: $("nameInput"),
    messages: $("messages"), messagesWrap: $("messagesWrap"), jumpBtn: $("jumpBtn"),
    typing: $("typing"), typingText: $("typingText"), composer: $("composer"),
    input: $("input"), sendBtn: $("sendBtn"), emojiRow: $("emojiRow"),
    charCount: $("charCount"), hint: $("hint"), messageWrap: $("messages"),
    joinModal: $("joinModal"), joinForm: $("joinForm"), joinName: $("joinName"),
    joinRooms: $("joinRooms"), joinBtnLabel: $("joinBtnLabel"),
    switchBtn: $("switchBtn"), toast: $("toast"),
  };

  const state = {
    name: "",
    room: "lobby",
    you: "",
    users: [],
    ordered: [],
    messageEls: new Map(),
    attempts: 0,
    modalOpen: true,
    joinedOnce: false,
  };
  let socket = null;
  let reconnectTimer = null;
  let connectTimer = null;
  let pingTimer = null;
  let pingSent = 0;
  let lastTypingSent = 0;
  let lastDay = null;
  let joinSelected = "lobby";
  let reconnectNote = false;
  let pendingReconnectNote = false;
  let toastTimer = null;
  const typers = new Map();

  /* ---------- helpers ---------- */

  function hashString(text) {
    let h = 2166136261 >>> 0;
    for (const ch of String(text)) {
      h ^= ch.codePointAt(0);
      h = Math.imul(h, 16777619) >>> 0;
    }
    return h;
  }
  const hueFor = (name) => hashString("hue:" + name) % 360;
  const authorColor = (name) => `hsl(${hueFor(name)} 88% 74%)`;

  function initials(name) {
    const words = String(name || "?").trim().split(/\s+/).filter(Boolean);
    if (words.length >= 2) return ([...words[0]][0] + [...words[1]][0]).toUpperCase();
    return [...(words[0] || "?")].slice(0, 2).join("").toUpperCase();
  }
  function buildAvatar(name, cls = "avatar") {
    const node = document.createElement("div");
    node.className = cls;
    const h = hueFor(name);
    node.style.background = `linear-gradient(135deg, hsl(${h} 88% 64%), hsl(${(h + 55) % 360} 88% 54%))`;
    node.textContent = initials(name);
    node.setAttribute("aria-hidden", "true");
    return node;
  }

  const timeFmt = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit" });
  const dayFmt = new Intl.DateTimeFormat(undefined, { weekday: "short", month: "short", day: "numeric" });
  function dayKey(ts) {
    const d = new Date(ts);
    return `${d.getFullYear()}-${d.getMonth()}-${d.getDate()}`;
  }
  function dayLabel(ts) {
    const now = new Date();
    if (dayKey(ts) === dayKey(now.getTime())) return "Today";
    const y = new Date(now);
    y.setDate(now.getDate() - 1);
    if (dayKey(ts) === dayKey(y.getTime())) return "Yesterday";
    return dayFmt.format(new Date(ts));
  }

  function toast(text) {
    el.toast.textContent = text;
    el.toast.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.toast.classList.remove("show"), 2400);
  }

  function roomInfo(id) {
    return ROOMS.find((r) => r.id === id) || { id, topic: "" };
  }
  function normalizeRoom(id) {
    return ROOM_IDS.includes(id) ? id : "lobby";
  }

  function savePrefs() {
    try {
      localStorage.setItem("mfchat.name", state.name);
      localStorage.setItem("mfchat.room", state.room);
    } catch { /* private mode */ }
  }

  function isNearBottom() {
    const box = el.messages;
    return box.scrollHeight - box.scrollTop - box.clientHeight < 140;
  }
  function scrollBottom(smooth = false) {
    el.messages.scrollTo({ top: el.messages.scrollHeight, behavior: smooth ? "smooth" : "auto" });
    el.jumpBtn.classList.add("hidden");
  }
  function updateJump() {
    const show = el.messages.scrollHeight > el.messages.clientHeight + 60 && !isNearBottom();
    el.jumpBtn.classList.toggle("hidden", !show);
  }

  /* ---------- status / identity / users ---------- */

  function setStatus(kind, text, sub) {
    el.statusCard.dataset.state =
      kind === "open" ? "open" : kind === "closed" ? "closed" : "connecting";
    el.statusText.textContent = text;
    el.statusSub.textContent = sub || `ws://${location.host}/ws`;
    if (kind !== "open") el.latency.textContent = "";
  }

  function renderSidebarRooms() {
    el.roomChips.replaceChildren();
    for (const room of ROOMS) {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "room-chip" + (room.id === state.room ? " active" : "");
      b.textContent = "#" + room.id;
      b.title = room.topic;
      b.addEventListener("click", () => switchRoom(room.id));
      el.roomChips.append(b);
    }
  }

  function renderModalRooms() {
    el.joinRooms.replaceChildren();
    for (const room of ROOMS) {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "room-chip" + (room.id === joinSelected ? " active" : "");
      b.textContent = "#" + room.id;
      b.title = room.topic;
      b.addEventListener("click", () => {
        joinSelected = room.id;
        renderModalRooms();
        el.joinBtnLabel.textContent = `Enter #${joinSelected}`;
      });
      el.joinRooms.append(b);
    }
  }

  function renderUsers() {
    el.userList.replaceChildren();
    const users = state.users.slice();
    if (state.you && !users.includes(state.you)) users.unshift(state.you);
    for (const name of users) {
      const li = document.createElement("li");
      if (name === state.you) li.className = "me";
      li.append(buildAvatar(name));
      const span = document.createElement("span");
      span.className = "user-name";
      span.textContent = name;
      li.append(span);
      if (name === state.you) {
        const tag = document.createElement("span");
        tag.className = "you-tag";
        tag.textContent = "YOU";
        li.append(tag);
      }
      el.userList.append(li);
    }
    const count = state.users.length;
    el.userCount.textContent = String(count);
    el.headCount.textContent = `${count} online`;
  }

  function syncRoomUI() {
    const info = roomInfo(state.room);
    el.roomTitle.textContent = state.room;
    el.roomTopic.textContent = info.topic;
    el.input.placeholder = `Message #${state.room}…`;
    document.title = `#${state.room} · MF Chat`;
    renderSidebarRooms();
  }

  function syncIdentityUI() {
    el.nameInput.value = state.you || state.name;
    renderUsers();
  }

  /* ---------- empty state / system lines / typing ---------- */

  function removeEmpty() {
    const node = document.getElementById("emptyState");
    if (node) node.remove();
  }

  function showEmpty() {
    removeEmpty();
    const wrap = document.createElement("div");
    wrap.className = "empty-state";
    wrap.id = "emptyState";
    const orb = document.createElement("div");
    orb.className = "empty-orb";
    orb.innerHTML =
      '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 5h16a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H9l-5 4v-4H4a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2z"/></svg>';
    const h = document.createElement("h2");
    h.textContent = `It's quiet in #${state.room}`;
    const p = document.createElement("p");
    p.textContent = `${
      state.you ? `You're in as ${state.you}. ` : ""
    }Say hello — every message travels as a raw RFC 6455 frame tunneled through the C server.`;
    wrap.append(orb, h, p);
    el.messages.append(wrap);
  }

  function strong(text) {
    const b = document.createElement("b");
    b.textContent = text;
    return b;
  }

  function addSystem(...parts) {
    removeEmpty();
    const line = document.createElement("div");
    line.className = "system-line";
    for (const part of parts) line.append(part);
    el.messages.append(line);
    if (isNearBottom()) scrollBottom(true);
  }

  function updateTypingUI() {
    const names = [...typers.keys()].filter((n) => n !== state.you);
    if (!names.length) {
      el.typing.classList.add("hidden");
      return;
    }
    let text;
    if (names.length === 1) text = `${names[0]} is typing…`;
    else if (names.length === 2) text = `${names[0]} and ${names[1]} are typing…`;
    else text = `${names[0]}, ${names[1]} and ${names.length - 2} more are typing…`;
    el.typingText.textContent = text;
    el.typing.classList.remove("hidden");
  }

  function markTyper(user) {
    const previous = typers.get(user);
    if (previous) clearTimeout(previous);
    typers.set(
      user,
      setTimeout(() => {
        typers.delete(user);
        updateTypingUI();
      }, 2800)
    );
    updateTypingUI();
  }

  function removeTyper(user) {
    const timer = typers.get(user);
    if (timer) clearTimeout(timer);
    if (typers.delete(user)) updateTypingUI();
  }

  /* ---------- rendering messages ---------- */

  function renderReactions(message, box) {
    box.replaceChildren();
    const entries = Object.entries(message.reactions || {}).filter(
      ([, users]) => Array.isArray(users) && users.length
    );
    box.style.display = entries.length ? "" : "none";
    for (const [emoji, users] of entries) {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "reaction" + (users.includes(state.you) ? " mine" : "");
      b.textContent = `${emoji} ${users.length}`;
      b.title = users.join(", ");
      b.addEventListener("click", () =>
        sendJSON({ type: "react", id: message.id, emoji })
      );
      box.append(b);
    }
  }

  function renderMessage(message, animate = true) {
    const key = dayKey(message.ts);
    if (lastDay !== key) {
      const sep = document.createElement("div");
      sep.className = "day-sep";
      sep.textContent = dayLabel(message.ts);
      if (!animate) sep.style.animation = "none";
      el.messages.append(sep);
      lastDay = key;
    }

    const mine = message.user === state.you;
    const row = document.createElement("article");
    row.className = "msg" + (mine ? " me" : "");
    if (!animate) row.style.animation = "none";
    row.append(buildAvatar(message.user));

    const body = document.createElement("div");
    body.className = "msg-body";
    const head = document.createElement("div");
    head.className = "msg-head";
    const author = document.createElement("span");
    author.className = "msg-author";
    author.textContent = message.user;
    author.style.color = mine ? "#c4b5fd" : authorColor(message.user);
    const time = document.createElement("span");
    time.className = "msg-time";
    time.textContent = timeFmt.format(new Date(message.ts));
    time.title = new Date(message.ts).toLocaleString();
    head.append(author, time);

    const bubble = document.createElement("div");
    bubble.className = "msg-bubble";
    bubble.textContent = message.text;

    const reactions = document.createElement("div");
    reactions.className = "msg-reactions";
    renderReactions(message, reactions);
    body.append(head, bubble, reactions);

    const actions = document.createElement("div");
    actions.className = "msg-actions";
    for (const emoji of EMOJIS) {
      const b = document.createElement("button");
      b.type = "button";
      b.textContent = emoji;
      b.title = `React ${emoji}`;
      b.setAttribute("aria-label", `React with ${emoji}`);
      b.addEventListener("click", () =>
        sendJSON({ type: "react", id: message.id, emoji })
      );
      actions.append(b);
    }
    row.append(body, actions);
    el.messages.append(row);
    state.messageEls.set(message.id, { row, reactions, message });
  }

  function renderAll() {
    el.messages.replaceChildren();
    state.messageEls.clear();
    lastDay = null;
    el.jumpBtn.classList.add("hidden");
    el.typing.classList.add("hidden");
    typers.clear();
    for (const message of state.ordered) renderMessage(message, false);
    if (!state.ordered.length) showEmpty();
  }

  /* ---------- connection ---------- */

  function wsURL() {
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    const params = new URLSearchParams({ room: state.room, name: state.name });
    return `${proto}//${location.host}/ws?${params.toString()}`;
  }

  function sendJSON(obj) {
    if (!socket || socket.readyState !== WebSocket.OPEN) return false;
    try {
      socket.send(JSON.stringify(obj));
      return true;
    } catch {
      return false;
    }
  }

  function connect() {
    clearTimeout(reconnectTimer);
    clearTimeout(connectTimer);
    clearInterval(pingTimer);
    reconnectTimer = connectTimer = pingTimer = null;
    if (socket) {
      const old = socket;
      socket = null;
      old.onopen = old.onmessage = old.onerror = old.onclose = null;
      try {
        old.close();
      } catch {
        /* already closed */
      }
    }
    el.messages.replaceChildren();
    state.messageEls.clear();
    state.ordered = [];
    lastDay = null;
    el.jumpBtn.classList.add("hidden");
    el.typing.classList.add("hidden");
    typers.clear();
    el.input.value = "";
    resizeInput();
    updateCharCount();
    setStatus("connecting", "Connecting…", `ws://${location.host}/ws`);
    const s = new WebSocket(wsURL());
    socket = s;
    connectTimer = setTimeout(() => {
      if (socket === s && s.readyState === WebSocket.CONNECTING) s.close();
    }, 6000);

    s.onopen = () => {
      if (s !== socket) return;
      clearTimeout(connectTimer);
      state.attempts = 0;
      reconnectNote = pendingReconnectNote;
      pendingReconnectNote = false;
      setStatus("open", "Live", `${location.host}/ws`);
      el.latency.textContent = "···";
      el.hint.textContent = "Enter to send · Shift+Enter for a new line";
      pingSent = performance.now();
      s.send(JSON.stringify({ type: "ping" }));
      pingTimer = setInterval(() => {
        if (socket === s && s.readyState === WebSocket.OPEN) {
          pingSent = performance.now();
          s.send(JSON.stringify({ type: "ping" }));
        }
      }, 10000);
    };

    s.onmessage = (event) => {
      if (s !== socket) return;
      let msg;
      try {
        msg = JSON.parse(event.data);
      } catch {
        return;
      }
      if (msg && typeof msg === "object") handleMessage(msg);
    };

    s.onerror = () => {
      /* onclose follows; status is updated there */
    };

    s.onclose = () => {
      if (s !== socket) return;
      socket = null;
      clearTimeout(connectTimer);
      clearInterval(pingTimer);
      pingTimer = null;
      pendingReconnectNote = true;
      const delay = Math.min(8000, 500 * Math.pow(1.6, state.attempts));
      state.attempts++;
      setStatus("reconnecting", "Reconnecting…", `retry in ${(delay / 1000).toFixed(1)}s`);
      el.hint.textContent = "Connection lost — retrying…";
      reconnectTimer = setTimeout(connect, delay);
    };
  }

  function handleMessage(msg) {
    switch (msg.type) {
      case "welcome": {
        state.you = msg.you;
        state.name = msg.you;
        state.room = msg.room || state.room;
        state.users = Array.isArray(msg.users) ? msg.users : [];
        state.ordered = Array.isArray(msg.history) ? msg.history : [];
        state.joinedOnce = true;
        savePrefs();
        syncRoomUI();
        syncIdentityUI();
        renderAll();
        if (state.ordered.length) {
          addSystem("You joined ", strong("#" + state.room), " as ", strong(state.you));
        }
        if (reconnectNote) {
          addSystem("Reconnected to ", strong("#" + state.room));
          reconnectNote = false;
        }
        scrollBottom(false);
        break;
      }
      case "msg": {
        const near = isNearBottom();
        state.ordered.push(msg);
        removeEmpty();
        renderMessage(msg, true);
        removeTyper(msg.user);
        if (msg.user === state.you || near) {
          requestAnimationFrame(() => scrollBottom(true));
        } else {
          updateJump();
        }
        break;
      }
      case "presence": {
        state.users = Array.isArray(msg.users) ? msg.users : state.users;
        renderUsers();
        const verb = msg.event === "join" ? " joined" : " left";
        addSystem(strong(msg.user), verb + " · " + (msg.count || state.users.length) + " online");
        if (msg.event === "leave") removeTyper(msg.user);
        break;
      }
      case "typing":
        if (msg.user && msg.user !== state.you) markTyper(msg.user);
        break;
      case "react": {
        const target = state.ordered.find((m) => m.id === msg.id);
        if (!target) break;
        if (!target.reactions) target.reactions = {};
        if (Array.isArray(msg.users) && msg.users.length) target.reactions[msg.emoji] = msg.users;
        else delete target.reactions[msg.emoji];
        const ref = state.messageEls.get(target.id);
        if (ref) renderReactions(target, ref.reactions);
        break;
      }
      case "you": {
        const old = state.you;
        state.you = msg.user;
        state.name = msg.user;
        savePrefs();
        syncIdentityUI();
        if (old && old !== msg.user) toast(`You are now ${msg.user}`);
        break;
      }
      case "rename": {
        const { from, to } = msg;
        for (const m of state.ordered) if (m.user === from) m.user = to;
        if (state.you === from) state.you = to;
        if (state.name === from) state.name = to;
        if (Array.isArray(msg.users)) state.users = msg.users;
        savePrefs();
        syncIdentityUI();
        renderAll();
        addSystem(strong(from), " is now ", strong(to));
        break;
      }
      case "error":
        toast(msg.message || "Server error");
        break;
      case "pong":
        if (pingSent) {
          el.latency.textContent = `${Math.max(0, Math.round(performance.now() - pingSent))} ms`;
          pingSent = 0;
        }
        break;
      default:
        break;
    }
  }

  /* ---------- composer / inputs ---------- */

  function resizeInput() {
    el.input.style.height = "auto";
    const next = Math.min(el.input.scrollHeight, 132);
    el.input.style.height = next + "px";
    el.input.style.overflowY = el.input.scrollHeight > 132 ? "auto" : "hidden";
  }

  function updateCharCount() {
    const len = el.input.value.length;
    el.charCount.textContent = `${len} / ${MAX_LEN}`;
    el.charCount.classList.toggle("warn", len > MAX_LEN - 200);
  }

  function buildEmojiRow() {
    for (const emoji of EMOJIS) {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "emoji-btn";
      b.textContent = emoji;
      b.title = `Insert ${emoji}`;
      b.setAttribute("aria-label", `Insert ${emoji}`);
      b.addEventListener("click", () => {
        const input = el.input;
        const start = input.selectionStart ?? input.value.length;
        const end = input.selectionEnd ?? input.value.length;
        if (input.value.length >= MAX_LEN) return;
        input.value = input.value.slice(0, start) + emoji + input.value.slice(end);
        const pos = start + emoji.length;
        input.focus();
        input.setSelectionRange(pos, pos);
        input.dispatchEvent(new Event("input", { bubbles: true }));
      });
      el.emojiRow.append(b);
    }
  }

  function openModal() {
    joinSelected = state.room;
    el.joinName.value = state.you || state.name || "";
    renderModalRooms();
    el.joinBtnLabel.textContent = `Enter #${joinSelected}`;
    el.joinModal.classList.remove("hidden");
    state.modalOpen = true;
    requestAnimationFrame(() => {
      el.joinName.focus();
      el.joinName.select();
    });
  }

  function closeModal() {
    el.joinModal.classList.add("hidden");
    state.modalOpen = false;
  }

  function switchRoom(id) {
    if (!ROOM_IDS.includes(id) || id === state.room) return;
    state.room = id;
    savePrefs();
    syncRoomUI();
    if (!state.joinedOnce) {
      joinSelected = id;
      renderModalRooms();
      el.joinBtnLabel.textContent = `Enter #${joinSelected}`;
      return;
    }
    connect();
  }

  function bindEvents() {
    el.composer.addEventListener("submit", (e) => {
      e.preventDefault();
      const text = el.input.value.replace(/\r/g, "").trim();
      if (!text) return;
      if (!sendJSON({ type: "msg", text })) {
        toast("Not connected — reconnecting…");
        return;
      }
      el.input.value = "";
      resizeInput();
      updateCharCount();
      el.input.focus();
    });

    el.input.addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.shiftKey && !e.isComposing) {
        e.preventDefault();
        el.composer.requestSubmit();
      }
    });

    el.input.addEventListener("input", () => {
      resizeInput();
      updateCharCount();
      if (
        el.input.value.trim() &&
        Date.now() - lastTypingSent > 700 &&
        sendJSON({ type: "typing" })
      ) {
        lastTypingSent = Date.now();
      }
    });

    el.nameForm.addEventListener("submit", (e) => {
      e.preventDefault();
      const name = el.nameInput.value.replace(/\s+/g, " ").trim();
      if (name.length < 2) {
        toast("Name must be at least 2 characters.");
        el.nameInput.focus();
        return;
      }
      if (!sendJSON({ type: "setname", name })) {
        toast("Not connected yet.");
        return;
      }
      el.nameInput.blur();
    });

    el.switchBtn.addEventListener("click", openModal);

    el.joinForm.addEventListener("submit", (e) => {
      e.preventDefault();
      const name = el.joinName.value.replace(/\s+/g, " ").trim().slice(0, 20);
      if (name.length < 2) {
        toast("Please enter at least 2 characters.");
        el.joinName.focus();
        return;
      }
      state.name = name;
      state.room = normalizeRoom(joinSelected);
      savePrefs();
      closeModal();
      connect();
    });

    el.joinModal.addEventListener("click", (e) => {
      if (e.target === el.joinModal && state.joinedOnce) closeModal();
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && state.modalOpen && state.joinedOnce) closeModal();
    });

    el.jumpBtn.addEventListener("click", () => scrollBottom(true));
    el.messages.addEventListener("scroll", updateJump, { passive: true });
  }

  function init() {
    buildEmojiRow();
    bindEvents();
    const params = new URLSearchParams(location.search);
    let savedName = "";
    let savedRoom = "";
    try {
      savedName = localStorage.getItem("mfchat.name") || "";
      savedRoom = localStorage.getItem("mfchat.room") || "";
    } catch {
      /* storage blocked */
    }
    state.room = normalizeRoom(params.get("room") || savedRoom || "lobby");
    const wantedName = (params.get("name") || savedName || "").trim();
    state.name = wantedName.length >= 2 ? wantedName.slice(0, 20) : `Guest-${Math.floor(1000 + Math.random() * 9000)}`;
    syncRoomUI();
    syncIdentityUI();
    if (params.get("auto") === "1") {
      closeModal();
      connect();
    } else {
      openModal();
    }
    window.mfChat = { connect, switchRoom, state };
  }

  init();
})();
