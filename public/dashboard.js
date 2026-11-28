/* BLACKICE dashboard client for the current Express /api/analytics response. */
(() => {
  "use strict";

  const REFRESH_MS = 15000;
  let loading = false;

  const byId = (id) => document.getElementById(id);

  function dateText(value) {
    if (!value) return "—";
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
  }

  function durationText(value) {
    let seconds = Math.max(0, Number(value) || 0);
    const hours = Math.floor(seconds / 3600);
    seconds -= hours * 3600;
    const minutes = Math.floor(seconds / 60);
    seconds -= minutes * 60;
    if (hours) return `${hours}h ${minutes}m`;
    if (minutes) return `${minutes}m ${seconds}s`;
    return `${seconds}s`;
  }

  function setText(id, value) {
    const element = byId(id);
    if (element) element.textContent = value == null ? "—" : String(value);
  }

  function appendCell(row, value, className) {
    const cell = document.createElement("td");
    cell.textContent = value == null || value === "" ? "—" : String(value);
    if (className) cell.className = className;
    row.appendChild(cell);
  }

  function fillEmpty(id, columns, message) {
    const body = byId(id);
    if (!body) return;
    body.replaceChildren();
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = columns;
    cell.className = "empty";
    cell.textContent = message;
    row.appendChild(cell);
    body.appendChild(row);
  }

  function fillBreakdown(id, values) {
    const element = byId(id);
    if (!element) return;
    element.replaceChildren();

    const entries = Object.entries(values || {})
      .sort((a, b) => Number(b[1]) - Number(a[1]));

    if (!entries.length) {
      element.textContent = "No data yet";
      return;
    }

    for (const [name, count] of entries) {
      const row = document.createElement("div");
      row.textContent = `${name} — ${count}`;
      element.appendChild(row);
    }
  }

  function renderSessions(items) {
    const body = byId("recent");
    if (!body) return;
    body.replaceChildren();

    if (!Array.isArray(items) || items.length === 0) {
      fillEmpty("recent", 14, "No visitor sessions recorded yet.");
      return;
    }

    for (const session of items) {
      const row = document.createElement("tr");
      appendCell(row, session.ipAddress, "ip");
      appendCell(row, [session.geoCity, session.geoRegion, session.geoCountry].filter(Boolean).join(", "));
      appendCell(row, session.isp || session.networkOrg);
      appendCell(row, session.asn);
      appendCell(row, session.connectionType);
      appendCell(row, session.os);
      appendCell(row, session.browser);
      appendCell(row, session.device);
      appendCell(row, session.language);
      appendCell(row, session.clientTimezone || session.ipTimezone);
      appendCell(row, session.views);
      appendCell(row, dateText(session.firstSeen));
      appendCell(row, dateText(session.lastSeen));
      appendCell(row, durationText(session.durationSeconds));
      body.appendChild(row);
    }
  }

  function renderVisits(items) {
    const body = byId("events");
    if (!body) return;
    body.replaceChildren();

    if (!Array.isArray(items) || items.length === 0) {
      fillEmpty("events", 12, "No visit events recorded yet.");
      return;
    }

    for (const visit of items) {
      const row = document.createElement("tr");
      appendCell(row, dateText(visit.visitedAt));
      appendCell(row, visit.ipAddress, "ip");
      appendCell(row, [visit.geoCity, visit.geoRegion, visit.geoCountry].filter(Boolean).join(", "));
      appendCell(row, visit.isp || visit.networkOrg);
      appendCell(row, visit.asn);
      appendCell(row, visit.sessionId, "session");
      appendCell(row, visit.os);
      appendCell(row, visit.browser);
      appendCell(row, visit.device);
      appendCell(row, visit.language);
      appendCell(row, visit.clientTimezone || visit.ipTimezone);
      appendCell(row, visit.connectionType);
      body.appendChild(row);
    }
  }

  function showError(message) {
    const storage = byId("storage");
    if (storage) {
      storage.classList.add("error");
      storage.textContent = message;
    }
    fillEmpty("recent", 14, "Analytics could not be loaded.");
    fillEmpty("events", 12, "Analytics could not be loaded.");
  }

  async function load() {
    if (loading) return;
    loading = true;

    const refresh = byId("refreshButton");
    if (refresh) refresh.disabled = true;

    try {
      const response = await fetch("/api/analytics", {
        method: "GET",
        cache: "no-store",
        credentials: "same-origin",
        headers: { Accept: "application/json" }
      });

      if (response.status === 401) {
        throw new Error("Dashboard authentication expired. Reload /dashboard and sign in again.");
      }
      if (response.status === 403) {
        throw new Error("Dashboard access denied. Check the configured admin access settings.");
      }
      if (response.status === 503) {
        const detail = await response.text().catch(() => "");
        throw new Error(`Analytics service unavailable (503). ${detail.slice(0, 180)}`.trim());
      }
      if (!response.ok) {
        throw new Error(`Analytics request failed with HTTP ${response.status}.`);
      }

      const data = await response.json();
      if (!data || !data.totals || !data.breakdown) {
        throw new Error("The analytics API returned an unexpected response format.");
      }

      setText("views", data.totals.pageViews ?? 0);
      setText("sessions", data.totals.uniqueSessions ?? 0);
      setText("clicks", data.totals.profileClicks ?? 0);

      const storage = byId("storage");
      if (storage) {
        storage.classList.remove("error");
        storage.textContent = data.persistent
          ? `PERSISTENT POSTGRES LOGGING · records retained for ${data.retentionDays ?? "configured"} days${data.geoLookupEnabled ? " · IP GEO ENRICHMENT ENABLED" : " · IP GEO ENRICHMENT DISABLED"}`
          : "TEMPORARY MEMORY LOGGING · records reset when the server restarts. Configure DATABASE_URL for durable storage.";
      }

      const integrity = byId("integrity");
      if (integrity) {
        integrity.classList.remove("error");
        integrity.textContent = "INTEGRITY MONITOR NOT INCLUDED IN THIS DEPLOYMENT";
      }

      fillBreakdown("os", data.breakdown.os);
      fillBreakdown("browser", data.breakdown.browser);
      fillBreakdown("device", data.breakdown.device);
      renderSessions(data.recent);
      renderVisits(data.recentVisits);
    } catch (error) {
      console.error("BLACKICE dashboard load failed:", error);
      showError(error && error.message ? error.message : "Unable to load visitor activity.");
    } finally {
      loading = false;
      if (refresh) refresh.disabled = false;
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    const refresh = byId("refreshButton");
    if (refresh) refresh.addEventListener("click", load);
    load();
    window.setInterval(load, REFRESH_MS);
  });
})();
