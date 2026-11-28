const express = require("express");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;
const DASHBOARD_PASSWORD = process.env.DASHBOARD_PASSWORD;
const PROFILE_URL = process.env.PROFILE_URL || "";

app.use(express.json({ limit: "10kb" }));
app.use(express.static(path.join(__dirname, "public"), { index: false }));

// In-memory, aggregate-only analytics. No raw IP addresses or user-agent strings are stored.
// Counts reset when the service restarts or redeploys.
const sessions = new Map();
const totals = { pageViews: 0, profileClicks: 0 };
const breakdown = { os: {}, browser: {}, device: {} };

function cleanLabel(value, fallback = "Unknown") {
  if (typeof value !== "string") return fallback;
  const v = value.trim().slice(0, 40);
  return v || fallback;
}

app.get("/", (_req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

app.get("/api/config", (_req, res) => {
  res.json({ profileUrl: PROFILE_URL });
});

app.post("/api/view", (req, res) => {
  const sessionId = typeof req.body.sessionId === "string" && /^[a-zA-Z0-9_-]{12,80}$/.test(req.body.sessionId)
    ? req.body.sessionId : crypto.randomUUID();

  const os = cleanLabel(req.body.os);
  const browser = cleanLabel(req.body.browser);
  const device = cleanLabel(req.body.device);

  totals.pageViews += 1;
  if (!sessions.has(sessionId)) {
    sessions.set(sessionId, { firstSeen: new Date().toISOString(), lastSeen: new Date().toISOString(), views: 0, os, browser, device });
    for (const [kind, value] of [["os", os], ["browser", browser], ["device", device]]) {
      breakdown[kind][value] = (breakdown[kind][value] || 0) + 1;
    }
  }
  const record = sessions.get(sessionId);
  record.lastSeen = new Date().toISOString();
  record.views += 1;

  res.json({ sessionId, pageViews: totals.pageViews, uniqueSessions: sessions.size });
});

app.post("/api/profile-click", (_req, res) => {
  totals.profileClicks += 1;
  res.json({ ok: true });
});

function requireDashboard(req, res, next) {
  if (!DASHBOARD_PASSWORD) return res.status(503).send("Set DASHBOARD_PASSWORD in Render environment variables.");
  const header = req.headers.authorization || "";
  const expected = "Basic " + Buffer.from("greatest_girl_ever:" + DASHBOARD_PASSWORD).toString("base64");
  const a = Buffer.from(header);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    res.set("WWW-Authenticate", 'Basic realm="BLACKICE Dashboard"');
    return res.status(401).send("Authentication required.");
  }
  next();
}

app.get("/dashboard", requireDashboard, (_req, res) => res.sendFile(path.join(__dirname, "public", "dashboard.html")));
app.get("/api/analytics", requireDashboard, (_req, res) => {
  const recent = [...sessions.entries()]
    .map(([id, s]) => ({ session: id.slice(0, 8) + "…", ...s }))
    .sort((a, b) => b.lastSeen.localeCompare(a.lastSeen))
    .slice(0, 100);
  res.json({ totals: { ...totals, uniqueSessions: sessions.size }, breakdown, recent });
});

app.listen(PORT, "0.0.0.0", () => console.log(`BLACKICE listening on ${PORT}`));
