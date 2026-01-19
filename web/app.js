const REFRESH_MS = 8000;

const formatTime = (value) => {
  if (!value) return "";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  return date.toLocaleString();
};

const setText = (id, text) => {
  const el = document.getElementById(id);
  if (el) el.textContent = text;
};

const fillList = (id, rows) => {
  const list = document.getElementById(id);
  if (!list) return;
  list.innerHTML = "";
  if (!rows || rows.length === 0) {
    const empty = document.createElement("li");
    empty.textContent = "No data";
    list.appendChild(empty);
    return;
  }
  rows.forEach((row) => {
    const li = document.createElement("li");
    const label = document.createElement("span");
    label.textContent = row.value || "unknown";
    const count = document.createElement("span");
    count.textContent = row.count;
    li.appendChild(label);
    li.appendChild(count);
    list.appendChild(li);
  });
};

const buildEventTitle = (event) => {
  const detail =
    event.command || event.signature || event.uri || event.event_type || "event";
  const src = event.src_ip || "unknown";
  const dest = event.dest_ip || "n/a";
  return `${src} -> ${dest} | ${detail}`;
};

const buildAlertTitle = (alert) => {
  const src = alert.src_ip || "unknown";
  const summary = alert.summary || alert.title || "alert";
  return `${src} | ${summary}`;
};

const renderFeed = (id, items, badgeType) => {
  const feed = document.getElementById(id);
  if (!feed) return;
  feed.innerHTML = "";
  if (!items || items.length === 0) {
    const empty = document.createElement("div");
    empty.className = "feed-item";
    empty.textContent = "No data";
    feed.appendChild(empty);
    return;
  }
  items.forEach((item) => {
    const card = document.createElement("div");
    card.className = "feed-item";

    const meta = document.createElement("div");
    meta.className = "meta";

    const badge = document.createElement("span");
    const source = badgeType === "alert" ? "alert" : item.source || "";
    badge.className = `badge ${source}`;
    badge.textContent = source || badgeType;

    const time = document.createElement("span");
    time.textContent = formatTime(item.ts);

    meta.appendChild(badge);
    meta.appendChild(time);

    const title = document.createElement("div");
    title.className = "title";
    title.textContent =
      badgeType === "alert" ? buildAlertTitle(item) : buildEventTitle(item);

    card.appendChild(meta);
    card.appendChild(title);
    feed.appendChild(card);
  });
};

const updateDashboard = (data) => {
  setText("total-events", data?.totals?.events ?? 0);
  setText("unique-sources", data?.totals?.unique_src_ips ?? 0);
  setText("updated-at", `Updated ${formatTime(data?.updated_at)}`);

  fillList("top-sources", data?.top_sources || []);
  fillList("top-commands", data?.top_commands || []);
  fillList("top-signatures", data?.top_signatures || []);

  renderFeed("recent-events", data?.recent_events || [], "event");
  renderFeed("alerts", data?.alerts || [], "alert");
};

const fetchSummary = async () => {
  const res = await fetch("/api/summary");
  if (!res.ok) throw new Error("Failed to load");
  return res.json();
};

const tick = async () => {
  try {
    const data = await fetchSummary();
    updateDashboard(data);
  } catch (err) {
    setText("updated-at", "Offline. Showing last data if available.");
  }
};

window.addEventListener("load", () => {
  const panels = document.querySelectorAll(".panel");
  panels.forEach((panel) => {
    const delay = panel.getAttribute("data-delay") || "0";
    panel.style.setProperty("--delay", `${delay}s`);
  });
  tick();
  setInterval(tick, REFRESH_MS);
});
