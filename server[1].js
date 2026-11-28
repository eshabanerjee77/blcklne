const express = require("express");
const crypto = require("crypto");
const path = require("path");
const net = require("net");
const { Pool } = require("pg");

const app = express();
const PORT = process.env.PORT || 3000;
const DASHBOARD_PASSWORD = process.env.DASHBOARD_PASSWORD;
const PROFILE_URL = process.env.PROFILE_URL || "";
const DATABASE_URL = process.env.DATABASE_URL || "";
const LOG_RETENTION_DAYS = Math.min(365, Math.max(1, Number.parseInt(process.env.LOG_RETENTION_DAYS || "30", 10) || 30));
const TRUST_PROXY_HOPS = Number.isInteger(Number(process.env.TRUST_PROXY_HOPS))
  ? Math.max(0, Number(process.env.TRUST_PROXY_HOPS))
  : 1;

app.set("trust proxy", TRUST_PROXY_HOPS);
app.use(express.json({ limit: "10kb", type: ["application/json", "application/*+json"] }));
app.use(express.static(path.join(__dirname, "public"), { index: false }));

const pool = DATABASE_URL
  ? new Pool({ connectionString: DATABASE_URL, max: 5, idleTimeoutMillis: 30000, connectionTimeoutMillis: 8000 })
  : null;

// Local runs without DATABASE_URL use memory only. Configure DATABASE_URL on Render for durable logs.
const sessions = new Map();
const visitEvents = [];
const totals = { pageViews: 0, profileClicks: 0 };

function cleanLabel(value, fallback = "Unknown") {
  if (typeof value !== "string") return fallback;
  const label = value.trim().slice(0, 40);
  return label || fallback;
}

function parseSessionId(value) {
  return typeof value === "string" && /^[a-zA-Z0-9_-]{12,80}$/.test(value) ? value : null;
}

function getClientIp(req) {
  // Render forwards Cloudflare's client address in CF-Connecting-IP.
  const forwardedIp = req.get("cf-connecting-ip") || "";
  const candidate = (forwardedIp || req.ip || req.socket.remoteAddress || "").trim();
  if (!net.isIP(candidate)) return null;
  return candidate.startsWith("::ffff:") ? candidate.slice(7) : candidate;
}

async function ensureSchema() {
  const schema = [
    "CREATE TABLE IF NOT EXISTS visitor_sessions (session_id VARCHAR(80) PRIMARY KEY, first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(), last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(), view_count INTEGER NOT NULL DEFAULT 0, ip_address INET, os VARCHAR(40) NOT NULL, browser VARCHAR(40) NOT NULL, device VARCHAR(40) NOT NULL)",
    "CREATE TABLE IF NOT EXISTS visit_events (id BIGSERIAL PRIMARY KEY, session_id VARCHAR(80) NOT NULL, visited_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), ip_address INET, os VARCHAR(40) NOT NULL, browser VARCHAR(40) NOT NULL, device VARCHAR(40) NOT NULL)",
    "CREATE TABLE IF NOT EXISTS profile_click_events (id BIGSERIAL PRIMARY KEY, clicked_at TIMESTAMPTZ NOT NULL DEFAULT NOW())",
    "CREATE INDEX IF NOT EXISTS visitor_sessions_last_seen_idx ON visitor_sessions (last_seen DESC)",
    "CREATE INDEX IF NOT EXISTS visit_events_visited_at_idx ON visit_events (visited_at DESC)",
    "CREATE INDEX IF NOT EXISTS visit_events_session_id_idx ON visit_events (session_id)",
    "CREATE INDEX IF NOT EXISTS profile_click_events_clicked_at_idx ON profile_click_events (clicked_at DESC)"
  ].join("\n");
  for (const statement of schema.split("\n")) {
    if (statement.trim()) await pool.query(statement);
  }
}

async function pruneDatabase() {
  const interval = LOG_RETENTION_DAYS + " days";
  await pool.query("DELETE FROM visit_events WHERE visited_at < NOW() - $1::interval", [interval]);
  await pool.query("DELETE FROM visitor_sessions WHERE last_seen < NOW() - $1::interval", [interval]);
  await pool.query("DELETE FROM profile_click_events WHERE clicked_at < NOW() - $1::interval", [interval]);
}

function pruneMemory() {
  const cutoff = Date.now() - LOG_RETENTION_DAYS * 24 * 60 * 60 * 1000;
  for (const [sessionId, session] of sessions.entries()) {
    if (Date.parse(session.lastSeen) < cutoff) sessions.delete(sessionId);
  }
  for (let index = visitEvents.length - 1; index >= 0; index -= 1) {
    if (Date.parse(visitEvents[index].visitedAt) < cutoff) visitEvents.splice(index, 1);
  }
}

async function recordPageView(data) {
  if (!pool) {
    const now = new Date().toISOString();
    let session = sessions.get(data.sessionId);
    if (!session) {
      session = {
        sessionId: data.sessionId,
        firstSeen: now,
        lastSeen: now,
        views: 0,
        ipAddress: data.ipAddress,
        os: data.os,
        browser: data.browser,
        device: data.device
      };
      sessions.set(data.sessionId, session);
    }
    session.lastSeen = now;
    session.views += 1;
    session.ipAddress = data.ipAddress;
    session.os = data.os;
    session.browser = data.browser;
    session.device = data.device;
    totals.pageViews += 1;
    visitEvents.unshift({
      id: String(totals.pageViews),
      sessionId: data.sessionId,
      visitedAt: now,
      ipAddress: data.ipAddress,
      os: data.os,
      browser: data.browser,
      device: data.device
    });
    pruneMemory();
    return { pageViews: totals.pageViews, uniqueSessions: sessions.size };
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(
      "INSERT INTO visitor_sessions (session_id, first_seen, last_seen, view_count, ip_address, os, browser, device) " +
      "VALUES ($1, NOW(), NOW(), 1, $2::inet, $3, $4, $5) " +
      "ON CONFLICT (session_id) DO UPDATE SET last_seen = NOW(), view_count = visitor_sessions.view_count + 1, " +
      "ip_address = EXCLUDED.ip_address, os = EXCLUDED.os, browser = EXCLUDED.browser, device = EXCLUDED.device",
      [data.sessionId, data.ipAddress, data.os, data.browser, data.device]
    );
    await client.query(
      "INSERT INTO visit_events (session_id, visited_at, ip_address, os, browser, device) " +
      "VALUES ($1, NOW(), $2::inet, $3, $4, $5)",
      [data.sessionId, data.ipAddress, data.os, data.browser, data.device]
    );
    const counts = await client.query(
      "SELECT (SELECT COUNT(*) FROM visit_events) AS page_views, " +
      "(SELECT COUNT(*) FROM visitor_sessions) AS unique_sessions"
    );
    await client.query("COMMIT");
    return {
      pageViews: Number(counts.rows[0].page_views),
      uniqueSessions: Number(counts.rows[0].unique_sessions)
    };
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

async function updateHeartbeat(sessionId, ipAddress) {
  if (!pool) {
    const session = sessions.get(sessionId);
    if (session) {
      session.lastSeen = new Date().toISOString();
      session.ipAddress = ipAddress;
    }
    return;
  }
  await pool.query(
    "UPDATE visitor_sessions SET last_seen = GREATEST(last_seen, NOW()), ip_address = $2::inet WHERE session_id = $1",
    [sessionId, ipAddress]
  );
}

async function getAnalytics() {
  if (!pool) {
    pruneMemory();
    const breakdown = { os: {}, browser: {}, device: {} };
    for (const session of sessions.values()) {
      breakdown.os[session.os] = (breakdown.os[session.os] || 0) + 1;
      breakdown.browser[session.browser] = (breakdown.browser[session.browser] || 0) + 1;
      breakdown.device[session.device] = (breakdown.device[session.device] || 0) + 1;
    }
    const recent = [...sessions.values()]
      .sort((a, b) => b.lastSeen.localeCompare(a.lastSeen))
      .slice(0, 100)
      .map((session) => ({
        ...session,
        durationSeconds: Math.max(0, Math.floor((Date.parse(session.lastSeen) - Date.parse(session.firstSeen)) / 1000))
      }));
    return {
      totals: { ...totals, uniqueSessions: sessions.size },
      breakdown,
      recent,
      recentVisits: visitEvents.slice(0, 100),
      persistent: false,
      retentionDays: LOG_RETENTION_DAYS
    };
  }

  const countResult = await pool.query(
    "SELECT (SELECT COUNT(*) FROM visit_events) AS page_views, " +
    "(SELECT COUNT(*) FROM visitor_sessions) AS unique_sessions, " +
    "(SELECT COUNT(*) FROM profile_click_events) AS profile_clicks"
  );
  const breakdownResult = await pool.query(
    "SELECT 'os' AS kind, os AS label, COUNT(*) AS count FROM visitor_sessions GROUP BY os " +
    "UNION ALL SELECT 'browser', browser, COUNT(*) FROM visitor_sessions GROUP BY browser " +
    "UNION ALL SELECT 'device', device, COUNT(*) FROM visitor_sessions GROUP BY device"
  );
  const breakdown = { os: {}, browser: {}, device: {} };
  for (const row of breakdownResult.rows) breakdown[row.kind][row.label] = Number(row.count);

  const recentResult = await pool.query(
    "SELECT session_id AS \"sessionId\", host(ip_address) AS \"ipAddress\", os, browser, device, " +
    "view_count AS views, first_seen AS \"firstSeen\", last_seen AS \"lastSeen\", " +
    "GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (last_seen - first_seen))))::int AS \"durationSeconds\" " +
    "FROM visitor_sessions ORDER BY last_seen DESC LIMIT 100"
  );
  const visitsResult = await pool.query(
    "SELECT id::text AS id, session_id AS \"sessionId\", visited_at AS \"visitedAt\", " +
    "host(ip_address) AS \"ipAddress\", os, browser, device " +
    "FROM visit_events ORDER BY visited_at DESC LIMIT 100"
  );

  return {
    totals: {
      pageViews: Number(countResult.rows[0].page_views),
      uniqueSessions: Number(countResult.rows[0].unique_sessions),
      profileClicks: Number(countResult.rows[0].profile_clicks)
    },
    breakdown,
    recent: recentResult.rows,
    recentVisits: visitsResult.rows,
    persistent: true,
    retentionDays: LOG_RETENTION_DAYS
  };
}

app.get("/", (_req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

app.get("/api/config", (_req, res) => {
  res.json({
    profileUrl: PROFILE_URL,
    persistent: Boolean(pool),
    retentionDays: LOG_RETENTION_DAYS
  });
});

app.post("/api/view", async (req, res) => {
  const body = req.body && typeof req.body === "object" ? req.body : {};
  const sessionId = parseSessionId(body.sessionId) || crypto.randomUUID();
  const data = {
    sessionId,
    ipAddress: getClientIp(req),
    os: cleanLabel(body.os),
    browser: cleanLabel(body.browser),
    device: cleanLabel(body.device)
  };

  try {
    const counts = await recordPageView(data);
    res.json({
      sessionId,
      ipAddress: data.ipAddress,
      pageViews: counts.pageViews,
      uniqueSessions: counts.uniqueSessions,
      persistent: Boolean(pool),
      retentionDays: LOG_RETENTION_DAYS
    });
  } catch (error) {
    console.error("Unable to record visitor event:", error.message);
    res.status(503).json({ error: "Visitor logging is temporarily unavailable." });
  }
});

app.post("/api/heartbeat", async (req, res) => {
  const body = req.body && typeof req.body === "object" ? req.body : {};
  const sessionId = parseSessionId(body.sessionId);
  if (!sessionId) return res.status(204).end();
  try {
    await updateHeartbeat(sessionId, getClientIp(req));
    res.status(204).end();
  } catch (error) {
    console.error("Unable to update visitor session:", error.message);
    res.status(503).end();
  }
});

app.post("/api/profile-click", async (_req, res) => {
  try {
    if (pool) await pool.query("INSERT INTO profile_click_events (clicked_at) VALUES (NOW())");
    else totals.profileClicks += 1;
    res.json({ ok: true });
  } catch (error) {
    console.error("Unable to record profile click:", error.message);
    res.status(503).json({ error: "Analytics temporarily unavailable." });
  }
});

function requireDashboard(req, res, next) {
  if (!DASHBOARD_PASSWORD) return res.status(503).send("Set DASHBOARD_PASSWORD in Render environment variables.");
  const header = req.headers.authorization || "";
  const expected = "Basic " + Buffer.from("velvet_girl:" + DASHBOARD_PASSWORD).toString("base64");
  const actualBuffer = Buffer.from(header);
  const expectedBuffer = Buffer.from(expected);
  if (actualBuffer.length !== expectedBuffer.length || !crypto.timingSafeEqual(actualBuffer, expectedBuffer)) {
    res.set("WWW-Authenticate", 'Basic realm="BLACKICE Dashboard"');
    return res.status(401).send("Authentication required.");
  }
  next();
}

app.get("/dashboard", requireDashboard, (_req, res) => res.sendFile(path.join(__dirname, "public", "dashboard.html")));
app.get("/api/analytics", requireDashboard, async (_req, res) => {
  try {
    res.set("Cache-Control", "no-store");
    res.json(await getAnalytics());
  } catch (error) {
    console.error("Unable to load analytics:", error.message);
    res.status(503).json({ error: "Unable to load analytics." });
  }
});

async function start() {
  if (pool) {
    await ensureSchema();
    await pruneDatabase();
    const cleanupTimer = setInterval(() => {
      pruneDatabase().catch((error) => console.error("Log cleanup failed:", error.message));
    }, 24 * 60 * 60 * 1000);
    cleanupTimer.unref();
    console.log("Visitor logs use PostgreSQL; retention is " + LOG_RETENTION_DAYS + " days.");
  } else {
    console.warn("DATABASE_URL is not set. Visitor logs are temporary and reset when the server restarts.");
    const cleanupTimer = setInterval(pruneMemory, 60 * 60 * 1000);
    cleanupTimer.unref();
  }

  app.listen(PORT, "0.0.0.0", () => console.log("BLACKICE listening on " + PORT));
}

start().catch((error) => {
  console.error("Startup failed. Check DATABASE_URL and the Postgres connection:", error.message);
  process.exit(1);
});
