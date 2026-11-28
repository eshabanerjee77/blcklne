(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const ua = navigator.userAgent || "";

  function detect() {
    let os = "Unknown OS";
    if (/Android/i.test(ua)) os = "Android";
    else if (/iPhone|iPad|iPod/i.test(ua)) os = "iOS / iPadOS";
    else if (/Windows NT 10/i.test(ua)) os = "Windows";
    else if (/Windows/i.test(ua)) os = "Windows";
    else if (/Mac OS X|Macintosh/i.test(ua)) os = "macOS";
    else if (/CrOS/i.test(ua)) os = "ChromeOS";
    else if (/Linux/i.test(ua)) os = "Linux";

    let browser = "Other browser";
    let version = "";
    let match = null;
    if ((match = ua.match(/EdgA?\/([\d.]+)/i)) || (match = ua.match(/EdgiOS\/([\d.]+)/i))) {
      browser = "Microsoft Edge"; version = match[1];
    } else if ((match = ua.match(/OPR\/([\d.]+)/i))) {
      browser = "Opera"; version = match[1];
    } else if ((match = ua.match(/Firefox\/([\d.]+)/i)) || (match = ua.match(/FxiOS\/([\d.]+)/i))) {
      browser = "Firefox"; version = match[1];
    } else if ((match = ua.match(/CriOS\/([\d.]+)/i))) {
      browser = "Chrome (iOS)"; version = match[1];
    } else if ((match = ua.match(/Chrome\/([\d.]+)/i))) {
      browser = "Chrome"; version = match[1];
    } else if ((match = ua.match(/Version\/([\d.]+).*Safari/i))) {
      browser = "Safari"; version = match[1];
    }
    if (version) browser += " " + version;

    const device = /iPad|Tablet/i.test(ua) || (/Android/i.test(ua) && !/Mobile/i.test(ua))
      ? "Tablet"
      : /Mobi|iPhone|iPod|Android/i.test(ua) ? "Mobile phone" : "Desktop / laptop";
    return { os, browser, device };
  }

  function newSessionId() {
    if (window.crypto && typeof window.crypto.randomUUID === "function") return window.crypto.randomUUID();
    return "s" + Math.random().toString(36).slice(2) + Date.now().toString(36);
  }

  function getSessionId() {
    const key = "blackice_tab_session";
    try {
      let sessionId = window.sessionStorage.getItem(key);
      if (!sessionId) {
        sessionId = newSessionId();
        window.sessionStorage.setItem(key, sessionId);
      }
      return sessionId;
    } catch (error) {
      return newSessionId();
    }
  }

  const info = detect();
  const language = navigator.language || "Unknown";
  const clientTimezone = (Intl.DateTimeFormat().resolvedOptions().timeZone || "Unknown");
  const sessionId = getSessionId();
  $("os").textContent = info.os;
  $("browser").textContent = info.browser;
  $("device").textContent = info.device;
  $("language").textContent = language;
  $("clientTimezone").textContent = clientTimezone;

  const payload = { sessionId, os: info.os, browser: info.browser, device: info.device, language, clientTimezone };
  const viewRequest = fetch("/api/view", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
    keepalive: true
  }).then((response) => {
    if (!response.ok) throw new Error("Visitor log unavailable");
    return response.json();
  }).then((result) => {
    $("ip").textContent = result.ipAddress || "Unavailable";
    const locationParts = [result.geoCity, result.geoRegion, result.geoCountry].filter(Boolean);
    $("geoLocation").textContent = locationParts.length ? locationParts.join(", ") + " · IP estimate" : "Unavailable / not resolved";
    $("isp").textContent = result.isp || "Unavailable / not resolved";
    $("asn").textContent = result.asn || result.networkOrg || "Unavailable / not resolved";
    $("connectionType").textContent = result.connectionType || "Unknown";
    const retention = result.retentionDays + " days";
    const storage = result.persistent
      ? "Protected database storage · automatically deleted after " + retention + "."
      : "Temporary server memory only · logs reset when the server restarts; PostgreSQL is not configured.";
    const geo = result.geoLookupEnabled
      ? " IP-derived ISP/location lookup is enabled; location remains approximate."
      : " IP-derived location/ISP enrichment is offline until the server's IPWHO_API_KEY is configured.";
    $("storageStatus").textContent = storage + geo;
    return result;
  }).catch(() => {
    $("ip").textContent = "Unavailable";
    $("geoLocation").textContent = "Unavailable";
    $("isp").textContent = "Unavailable";
    $("asn").textContent = "Unavailable";
    $("connectionType").textContent = "Unavailable";
    $("storageStatus").textContent = "Visitor logging is temporarily unavailable. Browser and OS readouts remain approximate.";
    return null;
  });

  function heartbeat(useBeacon) {
    const body = JSON.stringify({ sessionId });
    if (useBeacon && navigator.sendBeacon) {
      const blob = new Blob([body], { type: "application/json" });
      navigator.sendBeacon("/api/heartbeat", blob);
      return;
    }
    fetch("/api/heartbeat", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
      keepalive: true
    }).catch(() => {});
  }

  void viewRequest.then((result) => {
    if (!result) return;
    window.setInterval(() => heartbeat(false), 30000);
    window.addEventListener("pagehide", () => heartbeat(true), { once: true });
  });

  const messages = [
    "[SYS] BLACKICE connection console initialized...",
    "[NET] Server-observed public IP address recorded.",
    "[CLIENT] Browser classification: " + info.browser,
    "[CLIENT] Approximate platform: " + info.os + " / " + info.device,
    "[GEO] IP-derived ISP and location enrichment requested when configured.",
    "[LOG] Session metadata retained under the configured policy.",
    "[INFO] No device intrusion or MAC-address access is performed."
  ];
  const terminal = $("terminal");
  const log = $("log");
  let step = 0;

  function addLine(text) {
    const paragraph = document.createElement("p");
    const label = document.createElement("b");
    const match = text.match(/^(\[[^\]]+\])\s*(.*)$/);
    label.textContent = match ? match[1] : "[SIM]";
    paragraph.append(label, document.createTextNode(" " + (match ? match[2] : text)));
    terminal.appendChild(paragraph);
    while (terminal.children.length > 6) terminal.removeChild(terminal.firstChild);
    const row = document.createElement("div");
    row.textContent = text;
    log.appendChild(row);
    while (log.children.length > 5) log.removeChild(log.firstChild);
  }

  function advance() {
    if (step >= messages.length) return;
    addLine(messages[step]);
    const percent = Math.min(100, Math.round(((step + 1) / messages.length) * 100));
    $("percent").textContent = percent + "%";
    $("bar").style.width = percent + "%";
    $("scanState").textContent = percent === 100
      ? "Metadata review complete · no device intrusion performed"
      : "Network metadata readout · sequence partially complete";
    step += 1;
    window.setTimeout(advance, 850);
  }

  window.setTimeout(advance, 500);
})();