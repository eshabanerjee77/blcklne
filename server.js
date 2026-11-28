const express = require("express");
const crypto = require("crypto");
const path = require("path");
const net = require("net");
const { Pool } = require("pg");

const app = express();
const PORT = process.env.PORT || 3000;
const DASHBOARD_PASSWORD = process.env.DASHBOARD_PASSWORD;
const PROFILE_URL = process.env.PROFILE_URL || "";
const IPWHO_API_KEY = process.env.IPWHO_API_KEY || "";
const GEO_CACHE_TTL_MS = 24 * 60 * 60 * 1000;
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
const geoCache = new Map();

function cleanLabel(value, fallback = "Unknown") {
  if (typeof value !== "string") return fallback;
  const label = value.trim().slice(0, 40);
  return label || fallback;
}

function parseSessionId(value) {
  return typeof value === "string" && /^[a-zA-Z0-9_-]{12,80}$/.test(value) ? value : null;
}

function cleanOptional(value, maxLength = 120) {
  if (typeof value !== "string") return null;
  const cleaned = value.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, maxLength);
  return cleaned || null;
}

function isPublicIp(ip) {
  const version = net.isIP(ip);
  if (version === 4) {
    const octets = ip.split(".").map(Number);
    const [a, b, c] = octets;
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
    if (a === 100 && b >= 64 && b <= 127) return false; // Shared address space (CGNAT).
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && (b === 168 || (b === 0 && c === 0) || (b === 0 && c === 2))) return false;
    if (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) return false;
    if (a === 203 && b === 0 && c === 113) return false;
    return true;
  }
  if (version === 6) {
    const value = ip.toLowerCase();
    if (value === "::" || value === "::1" || value.startsWith("fc") || value.startsWith("fd") || value.startsWith("fe8") || value.startsWith("fe9") || value.startsWith("fea") || value.startsWith("feb") || value.startsWith("ff")) return false;
    if (value.startsWith("2001:db8:")) return false; // Documentation range.
    return value.startsWith("2") || value.startsWith("3"); // Global unicast 2000::/3.
  }
  return false;
}

async function lookupIpMetadata(ipAddress) {
  if (!IPWHO_API_KEY || !ipAddress || !isPublicIp(ipAddress)) return null;

  const cached = geoCache.get(ipAddress);
  if (cached && Date.now() - cached.cachedAt < GEO_CACHE_TTL_MS) return cached.data;

  if (pool) {
    try {
      const cachedResult = await pool.query(
        "SELECT metadata FROM ip_geo_cache WHERE ip_address = $1::inet AND looked_up_at > NOW() - INTERVAL '24 hours'",
        [ipAddress]
      );
      if (cachedResult.rows[0]) {
        const metadata = cachedResult.rows[0].metadata;
        geoCache.set(ipAddress, { data: metadata, cachedAt: Date.now() });
        return metadata;
      }
    } catch (error) {
      console.error("Unable to read IP geolocation cache:", error.message);
    }
  }

  if (typeof fetch !== "function") return null;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 3500);
  try {
    const response = await fetch("https://api.ipwho.org/ip/" + encodeURIComponent(ipAddress) + "?get=geoLocation,connection,timezone", {
      method: "GET",
      headers: { Authorization: "Bearer " + IPWHO_API_KEY, Accept: "application/json" },
      signal: controller.signal
    });
    if (!response.ok) throw new Error("IP geolocation provider returned HTTP " + response.status);
    const payload = await response.json();
    if (!payload || payload.success !== true || !payload.data) return null;

    const location = payload.data.geoLocation || payload.data;
    const connection = payload.data.connection || {};
    const timezone = payload.data.timezone || {};
    const metadata = {
      geoCity: cleanOptional(location.city, 100),
      geoRegion: cleanOptional(location.region, 100),
      geoCountry: cleanOptional(location.country, 100),
      isp: cleanOptional(connection.isp || connection.org || connection.asn_org, 140),
      networkOrg: cleanOptional(connection.org || connection.asn_org, 140),
      asn: connection.asn_number || connection.number ? "AS" + String(connection.asn_number || connection.number).replace(/^AS/i, "") : null,
      ipTimezone: cleanOptional(timezone.time_zone, 80),
      connectionType: cleanOptional(connection.connection_type, 50)
    };

    geoCache.set(ipAddress, { data: metadata, cachedAt: Date.now() });
    if (geoCache.size > 2000) {
      const oldestKey = geoCache.keys().next().value;
      if (oldestKey) geoCache.delete(oldestKey);
    }
    if (pool) {
      try {
        await pool.query(
          "INSERT INTO ip_geo_cache (ip_address, looked_up_at, metadata) VALUES ($1::inet, NOW(), $2::jsonb) " +
          "ON CONFLICT (ip_address) DO UPDATE SET looked_up_at = NOW(), metadata = EXCLUDED.metadata",
          [ipAddress, JSON.stringify(metadata)]
        );
      } catch (error) {
        console.error("Unable to persist IP geolocation cache:", error.message);
      }
    }
    return metadata;
  } catch (error) {
    console.error("IP geolocation lookup failed:", error.message);
    return null;
  } finally {
    clearTimeout(timeout);
  }
}

function metadataFields(data) {
  return {
    geoCity: data.geoCity || null,
    geoRegion: data.geoRegion || null,
    geoCountry: data.geoCountry || null,
    isp: data.isp || null,
    networkOrg: data.networkOrg || null,
    asn: data.asn || null,
    ipTimezone: data.ipTimezone || null,
    connectionType: data.connectionType || null
  };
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
    "ALTER TABLE visitor_sessions ADD COLUMN IF NOT EXISTS language VARCHAR(40)",
    "ALTER TABLE visitor_sessions ADD COLUMN IF NOT EXISTS client_timezone VARCHAR(80)",
    "ALTER TABLE visitor_sessions ADD COLUMN IF NOT EXISTS geo_city TEXT",
    "ALTER TABLE visitor_sessions ADD COLUMN IF NOT EXISTS geo_region TEXT",
    "ALTER TABLE visitor_sessions ADD COLUMN IF NOT EXISTS geo_country TEXT",
    "ALTER TABLE visitor_sessions ADD COLUMN IF NOT EXISTS isp TEXT",
    "ALTER TABLE visitor_sessions ADD COLUMN IF NOT EXISTS network_org TEXT",
    "ALTER TABLE visitor_sessions ADD COLUMN IF NOT EXISTS asn VARCHAR(40)",
    "ALTER TABLE visitor_sessions ADD COLUMN IF NOT EXISTS ip_timezone VARCHAR(80)",
    "ALTER TABLE visitor_sessions ADD COLUMN IF NOT EXISTS connection_type VARCHAR(50)",
    "ALTER TABLE visit_events ADD COLUMN IF NOT EXISTS language VARCHAR(40)",
    "ALTER TABLE visit_events ADD COLUMN IF NOT EXISTS client_timezone VARCHAR(80)",
    "ALTER TABLE visit_events ADD COLUMN IF NOT EXISTS geo_city TEXT",
    "ALTER TABLE visit_events ADD COLUMN IF NOT EXISTS geo_region TEXT",
    "ALTER TABLE visit_events ADD COLUMN IF NOT EXISTS geo_country TEXT",
    "ALTER TABLE visit_events ADD COLUMN IF NOT EXISTS isp TEXT",
    "ALTER TABLE visit_events ADD COLUMN IF NOT EXISTS network_org TEXT",
    "ALTER TABLE visit_events ADD COLUMN IF NOT EXISTS asn VARCHAR(40)",
    "ALTER TABLE visit_events ADD COLUMN IF NOT EXISTS ip_timezone VARCHAR(80)",
    "ALTER TABLE visit_events ADD COLUMN IF NOT EXISTS connection_type VARCHAR(50)",
    "CREATE TABLE IF NOT EXISTS ip_geo_cache (ip_address INET PRIMARY KEY, looked_up_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), metadata JSONB NOT NULL)",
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
  await pool.query("DELETE FROM ip_geo_cache WHERE looked_up_at < NOW() - $1::interval", [interval]);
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
  const metadata = metadataFields(data);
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
        device: data.device,
        language: data.language,
        clientTimezone: data.clientTimezone,
        ...metadata
      };
      sessions.set(data.sessionId, session);
    }
    Object.assign(session, {
      lastSeen: now,
      ipAddress: data.ipAddress,
      os: data.os,
      browser: data.browser,
      device: data.device,
      language: data.language,
      clientTimezone: data.clientTimezone,
      ...metadata
    });
    session.views += 1;
    totals.pageViews += 1;
    visitEvents.unshift({
      id: String(totals.pageViews),
      sessionId: data.sessionId,
      visitedAt: now,
      ipAddress: data.ipAddress,
      os: data.os,
      browser: data.browser,
      device: data.device,
      language: data.language,
      clientTimezone: data.clientTimezone,
      ...metadata
    });
    pruneMemory();
    return { pageViews: totals.pageViews, uniqueSessions: sessions.size };
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query(
      "INSERT INTO visitor_sessions (session_id, first_seen, last_seen, view_count, ip_address, os, browser, device, language, client_timezone, geo_city, geo_region, geo_country, isp, network_org, asn, ip_timezone, connection_type) " +
      "VALUES ($1, NOW(), NOW(), 1, $2::inet, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) " +
      "ON CONFLICT (session_id) DO UPDATE SET last_seen = NOW(), view_count = visitor_sessions.view_count + 1, " +
      "ip_address = EXCLUDED.ip_address, os = EXCLUDED.os, browser = EXCLUDED.browser, device = EXCLUDED.device, " +
      "language = EXCLUDED.language, client_timezone = EXCLUDED.client_timezone, " +
      "geo_city = COALESCE(EXCLUDED.geo_city, visitor_sessions.geo_city), geo_region = COALESCE(EXCLUDED.geo_region, visitor_sessions.geo_region), " +
      "geo_country = COALESCE(EXCLUDED.geo_country, visitor_sessions.geo_country), isp = COALESCE(EXCLUDED.isp, visitor_sessions.isp), " +
      "network_org = COALESCE(EXCLUDED.network_org, visitor_sessions.network_org), asn = COALESCE(EXCLUDED.asn, visitor_sessions.asn), " +
      "ip_timezone = COALESCE(EXCLUDED.ip_timezone, visitor_sessions.ip_timezone), connection_type = COALESCE(EXCLUDED.connection_type, visitor_sessions.connection_type)",
      [data.sessionId, data.ipAddress, data.os, data.browser, data.device, data.language, data.clientTimezone,
        metadata.geoCity, metadata.geoRegion, metadata.geoCountry, metadata.isp, metadata.networkOrg, metadata.asn,
        metadata.ipTimezone, metadata.connectionType]
    );
    await client.query(
      "INSERT INTO visit_events (session_id, visited_at, ip_address, os, browser, device, language, client_timezone, geo_city, geo_region, geo_country, isp, network_org, asn, ip_timezone, connection_type) " +
      "VALUES ($1, NOW(), $2::inet, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
      [data.sessionId, data.ipAddress, data.os, data.browser, data.device, data.language, data.clientTimezone,
        metadata.geoCity, metadata.geoRegion, metadata.geoCountry, metadata.isp, metadata.networkOrg, metadata.asn,
        metadata.ipTimezone, metadata.connectionType]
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

async function updateHeartbeat(sessionId, ipAddress, geo = null) {
  const metadata = metadataFields(geo || {});
  if (!pool) {
    const session = sessions.get(sessionId);
    if (session) {
      session.lastSeen = new Date().toISOString();
      session.ipAddress = ipAddress;
      Object.assign(session, metadata);
    }
    return;
  }
  await pool.query(
    "UPDATE visitor_sessions SET last_seen = GREATEST(last_seen, NOW()), ip_address = $2::inet, " +
    "geo_city = COALESCE($3, geo_city), geo_region = COALESCE($4, geo_region), geo_country = COALESCE($5, geo_country), " +
    "isp = COALESCE($6, isp), network_org = COALESCE($7, network_org), asn = COALESCE($8, asn), " +
    "ip_timezone = COALESCE($9, ip_timezone), connection_type = COALESCE($10, connection_type) WHERE session_id = $1",
    [sessionId, ipAddress, metadata.geoCity, metadata.geoRegion, metadata.geoCountry, metadata.isp,
      metadata.networkOrg, metadata.asn, metadata.ipTimezone, metadata.connectionType]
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
      geoLookupEnabled: Boolean(IPWHO_API_KEY),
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
    "SELECT session_id AS \"sessionId\", host(ip_address) AS \"ipAddress\", os, browser, device, language, client_timezone AS \"clientTimezone\", " +
    "geo_city AS \"geoCity\", geo_region AS \"geoRegion\", geo_country AS \"geoCountry\", isp, network_org AS \"networkOrg\", asn, " +
    "ip_timezone AS \"ipTimezone\", connection_type AS \"connectionType\", view_count AS views, first_seen AS \"firstSeen\", last_seen AS \"lastSeen\", " +
    "GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (last_seen - first_seen))))::int AS \"durationSeconds\" " +
    "FROM visitor_sessions ORDER BY last_seen DESC LIMIT 100"
  );
  const visitsResult = await pool.query(
    "SELECT id::text AS id, session_id AS \"sessionId\", visited_at AS \"visitedAt\", " +
    "host(ip_address) AS \"ipAddress\", os, browser, device, language, client_timezone AS \"clientTimezone\", " +
    "geo_city AS \"geoCity\", geo_region AS \"geoRegion\", geo_country AS \"geoCountry\", isp, network_org AS \"networkOrg\", asn, " +
    "ip_timezone AS \"ipTimezone\", connection_type AS \"connectionType\" " +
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
    geoLookupEnabled: Boolean(IPWHO_API_KEY),
    retentionDays: LOG_RETENTION_DAYS
  };
}

app.get("/", (_req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));

app.get("/api/config", (_req, res) => {
  res.json({
    profileUrl: PROFILE_URL,
    persistent: Boolean(pool),
    geoLookupEnabled: Boolean(IPWHO_API_KEY),
    retentionDays: LOG_RETENTION_DAYS
  });
});

app.post("/api/view", async (req, res) => {
  const body = req.body && typeof req.body === "object" ? req.body : {};
  const sessionId = parseSessionId(body.sessionId) || crypto.randomUUID();
  const ipAddress = getClientIp(req);
  const geo = await lookupIpMetadata(ipAddress);
  const data = {
    sessionId,
    ipAddress,
    os: cleanLabel(body.os),
    browser: cleanLabel(body.browser),
    device: cleanLabel(body.device),
    language: cleanLabel(body.language, "Unknown"),
    clientTimezone: cleanOptional(body.clientTimezone, 80) || "Unknown",
    ...(geo || {})
  };

  try {
    const counts = await recordPageView(data);
    res.json({
      sessionId,
      ipAddress: data.ipAddress,
      ...metadataFields(data),
      pageViews: counts.pageViews,
      uniqueSessions: counts.uniqueSessions,
      persistent: Boolean(pool),
      geoLookupEnabled: Boolean(IPWHO_API_KEY),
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
    const ipAddress = getClientIp(req);
    const geo = await lookupIpMetadata(ipAddress);
    await updateHeartbeat(sessionId, ipAddress, geo);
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
    console.log("IP geolocation enrichment is " + (IPWHO_API_KEY ? "enabled" : "disabled (set IPWHO_API_KEY to enable)") + ".");
  } else {
    console.warn("DATABASE_URL is not set. Visitor logs are temporary and reset when the server restarts.");
    console.log("IP geolocation enrichment is " + (IPWHO_API_KEY ? "enabled" : "disabled (set IPWHO_API_KEY to enable)") + ".");
    const cleanupTimer = setInterval(pruneMemory, 60 * 60 * 1000);
    cleanupTimer.unref();
  }

  app.listen(PORT, "0.0.0.0", () => console.log("BLACKICE listening on " + PORT));
}

start().catch((error) => {
  console.error("Startup failed. Check DATABASE_URL and the Postgres connection:", error.message);
  process.exit(1);
});
