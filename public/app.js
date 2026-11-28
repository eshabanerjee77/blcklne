(() => {
  const $ = id => document.getElementById(id);
  function detect() {
    const ua = navigator.userAgent || "";
    let os = "Unknown";
    if (/Android/i.test(ua)) os = "Android";
    else if (/iPhone|iPad|iPod/i.test(ua)) os = "iOS";
    else if (/Windows NT 10/i.test(ua)) os = "Windows 10/11";
    else if (/Windows/i.test(ua)) os = "Windows";
    else if (/Mac OS X|Macintosh/i.test(ua)) os = "macOS";
    else if (/Linux/i.test(ua)) os = "Linux";
    let browser = "Unknown";
    if (/Edg\//i.test(ua)) browser = "Microsoft Edge";
    else if (/OPR\//i.test(ua)) browser = "Opera";
    else if (/Firefox\//i.test(ua)) browser = "Firefox";
    else if (/CriOS\//i.test(ua)) browser = "Chrome (iOS)";
    else if (/Chrome\//i.test(ua)) browser = "Chrome";
    else if (/Safari\//i.test(ua)) browser = "Safari";
    const device = /iPad|Tablet/i.test(ua) ? "Tablet" : /Mobi|iPhone|Android/i.test(ua) ? "Mobile" : "Desktop";
    return { os, browser, device };
  }
  const info = detect();
  $("os").textContent = info.os;
  $("browser").textContent = info.browser;
  $("device").textContent = info.device;
  $("language").textContent = navigator.language || "Unknown";

  // A random first-party session token is used only for aggregate visit counting.
  let sessionId = localStorage.getItem("blackice_session");
  if (!sessionId) {
    sessionId = (crypto.randomUUID ? crypto.randomUUID() : "s" + Math.random().toString(36).slice(2) + Date.now());
    localStorage.setItem("blackice_session", sessionId);
  }
  fetch("/api/view", { method: "POST", headers: {"Content-Type":"application/json"},
    body: JSON.stringify({ sessionId, os: info.os, browser: info.browser, device: info.device }) }).catch(() => {});

  // Public IP is looked up in the visitor's browser and displayed locally; it is not sent to this site's analytics endpoint.
  fetch("https://api.ipify.org?format=json", { cache: "no-store" })
    .then(r => { if (!r.ok) throw new Error("lookup failed"); return r.json(); })
    .then(d => { $("ip").textContent = d.ip || "Unavailable"; })
    .catch(() => { $("ip").textContent = "Unavailable"; });

  const messages = [
    "Initializing browser environment...",
    "Resolving public network endpoint...",
    "Inspecting user-agent metadata...",
    "Checking transport security...",
    "Compiling diagnostic summary...",
    "Routine complete."
  ];
  const terminal = $("terminal"), log = $("log");
  let step = 0;
  function addLine(text) {
    const p = document.createElement("p");
    const b = document.createElement("b"); b.textContent = "[SCAN] ";
    p.append(b, document.createTextNode(text)); terminal.appendChild(p);
    while (terminal.children.length > 6) terminal.removeChild(terminal.firstChild);
    const row = document.createElement("div"); row.textContent = text; log.appendChild(row);
    while (log.children.length > 5) log.removeChild(log.firstChild);
  }
  function advance() {
    if (step >= messages.length) return;
    addLine(messages[step]);
    const pct = Math.min(100, Math.round(((step + 1) / messages.length) * 100));
    $("percent").textContent = pct + "%"; $("bar").style.width = pct + "%";
    $("scanState").textContent = pct === 100 ? "Browser-visible diagnostic routine complete" : "Analyzing browser-visible connection metadata";
    step++; setTimeout(advance, 1100);
  }
  setTimeout(advance, 700);
})();