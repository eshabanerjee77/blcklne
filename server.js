const express = require("express");
const http = require("http");
const crypto = require("crypto");
const path = require("path");
const net = require("net");
const { Pool } = require("pg");
const helmet = require("helmet");
const { rateLimit } = require("express-rate-limit");
const { verifyLedgerIntegrity } = require("./lib/ledger-verifier");

const app = express();
const httpServer = http.createServer({ maxHeaderSize: 16 * 1024 }, app);
httpServer.requestTimeout = 30_000;
httpServer.headersTimeout = 15_000;
httpServer.keepAliveTimeout = 5_000;
httpServer.maxRequestsPerSocket = 1000;
const PORT = process.env.PORT || 3000;
const NODE_ENV = process.env.NODE_ENV || "development";
const IS_PRODUCTION = NODE_ENV === "production";
const DASHBOARD_USERNAME = process.env.DASHBOARD_USERNAME || "";
const DASHBOARD_PASSWORD = process.env.DASHBOARD_PASSWORD || "";
const DASHBOARD_IP_ALLOWLIST = (process.env.DASHBOARD_IP_ALLOWLIST || "").split(",").map((v) => v.trim()).filter(Boolean);
const PROFILE_URL = process.env.PROFILE_URL || "";
const PUBLIC_ORIGIN = (process.env.PUBLIC_ORIGIN || process.env.RENDER_EXTERNAL_URL || "").replace(/\/$/, "");
const IPWHO_API_KEY = process.env.IPWHO_API_KEY || "";
const GEO_CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const DATABASE_URL = process.env.DATABASE_URL || ""; // restricted runtime/writer role
const ANALYTICS_DATABASE_URL = process.env.ANALYTICS_DATABASE_URL || ""; // read-only dashboard role
const LOG_CHAIN_SECRET = process.env.LOG_CHAIN_SECRET || "";
const SESSION_SECRET = process.env.SESSION_SECRET || "";
const LOG_RETENTION_DAYS = Math.min(365, Math.max(1, Number.parseInt(process.env.LOG_RETENTION_DAYS || "30", 10) || 30));
const TRUST_PROXY_HOPS = Number.isInteger(Number(process.env.TRUST_PROXY_HOPS))
  ? Math.min(5, Math.max(0, Number(process.env.TRUST_PROXY_HOPS)))
  : 1;
const COOKIE_NAME = IS_PRODUCTION ? "__Host-blackice_sid" : "blackice_sid";
let integrityFailure = null;
let integrityLastVerifiedAt = null;
let integrityCheckInProgress = false;

const apiLimiter = rateLimit({ windowMs: 60 * 1000, limit: 90, standardHeaders: "draft-8", legacyHeaders: false });
const viewLimiter = rateLimit({ windowMs: 60 * 1000, limit: 20, standardHeaders: "draft-8", legacyHeaders: false });
const heartbeatLimiter = rateLimit({ windowMs: 60 * 1000, limit: 12, standardHeaders: "draft-8", legacyHeaders: false });
const profileClickLimiter = rateLimit({ windowMs: 60 * 1000, limit: 8, standardHeaders: "draft-8", legacyHeaders: false });
const dashboardAuthLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 6,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  skipSuccessfulRequests: true,
  message: "Too many dashboard authentication attempts. Try again later."
});

app.disable("x-powered-by");
app.set("trust proxy", TRUST_PROXY_HOPS);
const cspDirectives = {
  defaultSrc: ["'self'"],
  baseUri: ["'none'"],
  objectSrc: ["'none'"],
  frameAncestors: ["'none'"],
  formAction: ["'self'"],
  scriptSrc: ["'self'", "https://cdn.jsdelivr.net"],
  styleSrc: ["'self'", "https://fonts.googleapis.com"],
  imgSrc: ["'self'", "data:"],
  fontSrc: ["'self'", "data:", "https://fonts.gstatic.com"],
  connectSrc: ["'self'"]
};
if (IS_PRODUCTION) cspDirectives.upgradeInsecureRequests = [];

app.use(helmet({
  contentSecurityPolicy: { useDefaults: false, directives: cspDirectives },
  crossOriginEmbedderPolicy: false,
  referrerPolicy: { policy: "no-referrer" },
  hsts: IS_PRODUCTION ? { maxAge: 31536000, includeSubDomains: true, preload: false } : false
}));
app.use((req, res, next) => {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()");
  next();
});
app.get("/healthz", (_req, res) => res.status(200).type("text/plain").send("ok"));
app.use((req, res, next) => {
  if (IS_PRODUCTION && !req.secure) return res.status(400).send("HTTPS is required.");
  return next();
});
app.use(express.json({ limit: "8kb", strict: true, type: ["application/json", "application/*+json"] }));
app.use("/api/", apiLimiter);
app.use("/api/", (req, res, next) => {
  if (integrityFailure && req.method !== "GET" && req.method !== "HEAD") {
    return res.status(503).json({ error: "Visitor logging is paused because the integrity check failed. An administrator must investigate." });
  }
  return next();
});
app.use((req, res, next) => {
  // The dashboard shell is served only through the authenticated /dashboard route.
  if (req.path === "/dashboard.html") return res.status(404).end();
  next();
});
app.use(express.static(path.join(__dirname, "public"), { index: false, dotfiles: "deny", fallthrough: true }));

function makePool(connectionString, max = 5) {
  return connectionString ? new Pool({
    connectionString,
    max,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 8000,
    statement_timeout: 10000,
    query_timeout: 12000,
    application_name: "blackice"
  }) : null;
}

const pool = makePool(DATABASE_URL, 5);
const analyticsPool = makePool(ANALYTICS_DATABASE_URL || DATABASE_URL, 3);

// Local runs without DATABASE_URL use memory only. Configure DATABASE_URL on Render for durable logs.
const sessions = new Map();
const visitEvents = [];
const totals = { pageViews: 0, profileClicks: 0 };
const geoCache = new Map();

function cleanLabel(value, fallback = "Unknown") {
  if (typeof value !== "string") return fallback;
  const label = value.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, 40);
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
  // Trust only Express's configured proxy chain. Never accept CF-Connecting-IP
  // or X-Forwarded-For directly from an arbitrary caller.
  const candidate = String(req.ip || req.socket.remoteAddress || "").trim();
  if (!net.isIP(candidate)) return null;
  return candidate.startsWith("::ffff:") ? candidate.slice(7) : candidate;
}

function requireSameOrigin(req, res, next) {
  const origin = req.get("origin");
  if (!origin) return next(); // Non-browser clients do not send Origin; rate limits still apply.
  if (!PUBLIC_ORIGIN) {
    if (IS_PRODUCTION) return res.status(503).json({ error: "Public origin is not configured." });
    return next();
  }
  try {
    if (new URL(origin).origin !== new URL(PUBLIC_ORIGIN).origin) {
      return res.status(403).json({ error: "Cross-origin request rejected." });
    }
  } catch (_) {
    return res.status(403).json({ error: "Invalid request origin." });
  }
  return next();
}

function safeEqual(left, right) {
  const a = crypto.createHash("sha256").update(String(left)).digest();
  const b = crypto.createHash("sha256").update(String(right)).digest();
  return crypto.timingSafeEqual(a, b);
}

function hmacHex(secret, value) {
  return crypto.createHmac("sha256", secret).update(value).digest("hex");
}

function readCookie(req, name) {
  const raw = req.headers.cookie || "";
  for (const part of raw.split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0) continue;
    if (part.slice(0, separator).trim() === name) {
      try { return decodeURIComponent(part.slice(separator + 1).trim()); } catch (_) { return null; }
    }
  }
  return null;
}

function verifyVisitorToken(token) {
  if (typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [sessionId, expiryText, signature] = parts;
  if (!parseSessionId(sessionId) || !/^\d{10}$/.test(expiryText)) return null;
  const expiresAt = Number(expiryText);
  const now = Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(expiresAt) || expiresAt <= now || expiresAt > now + 86400 + 60) return null;
  const signedValue = sessionId + "." + expiryText;
  return safeEqual(signature, hmacHex(SESSION_SECRET, signedValue)) ? sessionId : null;
}

function issueVisitorSession(req, res) {
  const currentSession = verifyVisitorToken(readCookie(req, COOKIE_NAME));
  if (currentSession) return currentSession;

  const sessionId = crypto.randomUUID();
  const expiresAt = Math.floor(Date.now() / 1000) + 86400;
  const signedValue = sessionId + "." + expiresAt;
  const token = signedValue + "." + hmacHex(SESSION_SECRET, signedValue);
  const secure = IS_PRODUCTION ? "; Secure" : "";
  res.append("Set-Cookie", COOKIE_NAME + "=" + encodeURIComponent(token) + "; Path=/; HttpOnly; SameSite=Strict; Max-Age=86400" + secure);
  return sessionId;
}

function getVisitorSession(req) {
  return verifyVisitorToken(readCookie(req, COOKIE_NAME));
}

function hashEventPayload(values) {
  return crypto.createHash("sha256").update(JSON.stringify(values)).digest("hex");
}

async function appendIntegrityEvent(client, eventType, recordId, payloadValues) {
  if (!LOG_CHAIN_SECRET || Buffer.byteLength(LOG_CHAIN_SECRET, "utf8") < 32) {
    throw new Error("LOG_CHAIN_SECRET must contain at least 32 bytes before logging can proceed.");
  }
  const headResult = await client.query(
    "SELECT last_hash FROM blackice_ledger_head WHERE singleton_id = 1 FOR UPDATE"
  );
  if (!headResult.rows[0]) throw new Error("BLACKICE integrity ledger has not been initialized.");
  const previousHash = String(headResult.rows[0].last_hash).trim();
  const idResult = await client.query("SELECT nextval(pg_get_serial_sequence('public.security_event_ledger', 'id')) AS id");
  const id = String(idResult.rows[0].id);
  const recordedAt = new Date();
  const payloadHash = hashEventPayload(payloadValues);
  const material = JSON.stringify([id, eventType, recordedAt.toISOString(), String(recordId), payloadHash, previousHash]);
  const eventHash = hmacHex(LOG_CHAIN_SECRET, material);
  await client.query(
    "INSERT INTO security_event_ledger (id, recorded_at, event_type, record_id, payload_hash, prev_hash, event_hash) " +
    "VALUES ($1::bigint, $2::timestamptz, $3, $4::bigint, $5, $6, $7)",
    [id, recordedAt.toISOString(), eventType, String(recordId), payloadHash, previousHash, eventHash]
  );
  await client.query("UPDATE blackice_ledger_head SET last_hash = $1, updated_at = NOW() WHERE singleton_id = 1", [eventHash]);
  return eventHash;
}

async function verifyIntegrity() {
  if (!pool) return { verified: 0 };
  if (!analyticsPool) throw new Error("A separate read-only analytics connection is required to verify the event chain.");
  if (integrityCheckInProgress) return null;
  integrityCheckInProgress = true;
  let verifierClient = null;
  try {
    verifierClient = await analyticsPool.connect();
    const result = await verifyLedgerIntegrity(verifierClient, LOG_CHAIN_SECRET);
    integrityFailure = null;
    integrityLastVerifiedAt = new Date().toISOString();
    return result;
  } catch (error) {
    integrityFailure = error;
    throw error;
  } finally {
    if (verifierClient) verifierClient.release();
    integrityCheckInProgress = false;
  }
}

async function pruneDatabase() {
  if (!pool) return;
  // Verify before pruning: never let routine retention erase evidence of a broken chain.
  await verifyIntegrity();
  // The writer can invoke only this bounded retention function; it has no direct DELETE privilege.
  await pool.query("SELECT public.blackice_prune_expired_records()");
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
    const eventResult = await client.query(
      "INSERT INTO visit_events (session_id, visited_at, ip_address, os, browser, device, language, client_timezone, geo_city, geo_region, geo_country, isp, network_org, asn, ip_timezone, connection_type) " +
      "VALUES ($1, NOW(), $2::inet, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) RETURNING id, visited_at, host(ip_address) AS ip_address",
      [data.sessionId, data.ipAddress, data.os, data.browser, data.device, data.language, data.clientTimezone,
        metadata.geoCity, metadata.geoRegion, metadata.geoCountry, metadata.isp, metadata.networkOrg, metadata.asn,
        metadata.ipTimezone, metadata.connectionType]
    );
    const eventRow = eventResult.rows[0];
    const payload = [data.sessionId, eventRow.ip_address || null, data.os, data.browser, data.device, data.language,
      data.clientTimezone, metadata.geoCity, metadata.geoRegion, metadata.geoCountry, metadata.isp,
      metadata.networkOrg, metadata.asn, metadata.ipTimezone, metadata.connectionType,
      new Date(eventRow.visited_at).toISOString()];
    await appendIntegrityEvent(client, "VISIT", eventRow.id, payload);
    await client.query("COMMIT");
    return { pageViews: null, uniqueSessions: null };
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
      retentionDays: LOG_RETENTION_DAYS,
      integrityStatus: integrityFailure ? "FAILED" : "NOT_PERSISTENT",
      integrityLastVerifiedAt
    };
  }

  if (!analyticsPool) throw new Error("ANALYTICS_DATABASE_URL is required for dashboard access.");
  const countResult = await analyticsPool.query(
    "SELECT (SELECT COUNT(*) FROM visit_events) AS page_views, " +
    "(SELECT COUNT(*) FROM visitor_sessions) AS unique_sessions, " +
    "(SELECT COUNT(*) FROM profile_click_events) AS profile_clicks"
  );
  const breakdownResult = await analyticsPool.query(
    "SELECT 'os' AS kind, os AS label, COUNT(*) AS count FROM visitor_sessions GROUP BY os " +
    "UNION ALL SELECT 'browser', browser, COUNT(*) FROM visitor_sessions GROUP BY browser " +
    "UNION ALL SELECT 'device', device, COUNT(*) FROM visitor_sessions GROUP BY device"
  );
  const breakdown = { os: {}, browser: {}, device: {} };
  for (const row of breakdownResult.rows) breakdown[row.kind][row.label] = Number(row.count);

  const recentResult = await analyticsPool.query(
    "SELECT session_id AS \"sessionId\", host(ip_address) AS \"ipAddress\", os, browser, device, language, client_timezone AS \"clientTimezone\", " +
    "geo_city AS \"geoCity\", geo_region AS \"geoRegion\", geo_country AS \"geoCountry\", isp, network_org AS \"networkOrg\", asn, " +
    "ip_timezone AS \"ipTimezone\", connection_type AS \"connectionType\", view_count AS views, first_seen AS \"firstSeen\", last_seen AS \"lastSeen\", " +
    "GREATEST(0, FLOOR(EXTRACT(EPOCH FROM (last_seen - first_seen))))::int AS \"durationSeconds\" " +
    "FROM visitor_sessions ORDER BY last_seen DESC LIMIT 100"
  );
  const integrityResult = await analyticsPool.query(
    "SELECT last_hash AS \"lastHash\", base_hash AS \"baseHash\", updated_at AS \"updatedAt\" FROM blackice_ledger_head WHERE singleton_id = 1"
  );
  const visitsResult = await analyticsPool.query(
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
    integrity: integrityResult.rows[0] || null,
    integrityStatus: integrityFailure ? "FAILED" : "VERIFIED_AT_LAST_CHECK",
    integrityLastVerifiedAt,
    persistent: true,
    geoLookupEnabled: Boolean(IPWHO_API_KEY),
    retentionDays: LOG_RETENTION_DAYS
  };
}

app.get("/", (_req, res) => {
  res.set("Cache-Control", "no-store");
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.get("/api/config", (_req, res) => {
  res.set("Cache-Control", "no-store");
  res.json({
    profileUrl: PROFILE_URL,
    persistent: Boolean(pool),
    geoLookupEnabled: Boolean(IPWHO_API_KEY),
    retentionDays: LOG_RETENTION_DAYS
  });
});

app.post("/api/view", viewLimiter, requireSameOrigin, async (req, res) => {
  const body = req.body && typeof req.body === "object" ? req.body : {};
  const sessionId = issueVisitorSession(req, res);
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

app.post("/api/heartbeat", heartbeatLimiter, requireSameOrigin, async (req, res) => {
  const sessionId = getVisitorSession(req);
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

app.post("/api/profile-click", profileClickLimiter, requireSameOrigin, async (_req, res) => {
  try {
    if (pool) {
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const result = await client.query("INSERT INTO profile_click_events (clicked_at) VALUES (NOW()) RETURNING id, clicked_at");
        const row = result.rows[0];
        await appendIntegrityEvent(client, "PROFILE_CLICK", row.id, [new Date(row.clicked_at).toISOString()]);
        await client.query("COMMIT");
      } catch (error) {
        await client.query("ROLLBACK").catch(() => {});
        throw error;
      } finally {
        client.release();
      }
    } else totals.profileClicks += 1;
    res.json({ ok: true });
  } catch (error) {
    console.error("Unable to record profile click:", error.message);
    res.status(503).json({ error: "Analytics temporarily unavailable." });
  }
});

function requireDashboard(req, res, next) {
  if (!DASHBOARD_PASSWORD || Buffer.byteLength(DASHBOARD_PASSWORD, "utf8") < 32) {
    return res.status(503).send("Dashboard is not configured with a strong password.");
  }
  const clientIp = getClientIp(req);
  if (DASHBOARD_IP_ALLOWLIST.length && !DASHBOARD_IP_ALLOWLIST.includes(clientIp)) {
    return res.status(403).send("Dashboard access is restricted.");
  }
  const header = req.headers.authorization || "";
  if (!header.startsWith("Basic ")) {
    res.set("WWW-Authenticate", 'Basic realm="BLACKICE Dashboard", charset="UTF-8"');
    return res.status(401).send("Authentication required.");
  }
  let supplied = "";
  try { supplied = Buffer.from(header.slice(6), "base64").toString("utf8"); } catch (_) {}
  const separator = supplied.indexOf(":");
  const suppliedUser = separator >= 0 ? supplied.slice(0, separator) : "";
  const suppliedPassword = separator >= 0 ? supplied.slice(separator + 1) : "";
  const userMatches = safeEqual(suppliedUser, DASHBOARD_USERNAME);
  const passwordMatches = safeEqual(suppliedPassword, DASHBOARD_PASSWORD);
  const valid = userMatches && passwordMatches;
  if (!valid) {
    res.set("WWW-Authenticate", 'Basic realm="BLACKICE Dashboard", charset="UTF-8"');
    return res.status(401).send("Authentication required.");
  }
  res.set("Cache-Control", "no-store, private");
  res.set("Pragma", "no-cache");
  next();
}

app.get("/dashboard", dashboardAuthLimiter, requireDashboard, (_req, res) => {
  res.set("Cache-Control", "no-store, private");
  res.sendFile(path.join(__dirname, "public", "dashboard.html"));
});
app.get("/api/analytics", dashboardAuthLimiter, requireDashboard, async (_req, res) => {
  try {
    res.set("Cache-Control", "no-store, private");
    res.json(await getAnalytics());
  } catch (error) {
    console.error("Unable to load analytics:", error.message);
    res.status(503).json({ error: "Unable to load analytics." });
  }
});

// Express JSON parser errors should not leak stack traces or request bodies.
app.use((error, _req, res, next) => {
  if (error && (error.type === "entity.too.large" || error.type === "entity.parse.failed")) {
    return res.status(error.type === "entity.too.large" ? 413 : 400).json({ error: "Invalid or oversized request body." });
  }
  return next(error);
});

app.use((error, _req, res, _next) => {
  console.error("Unhandled request error:", error && error.message ? error.message : "unknown");
  res.status(500).json({ error: "Internal server error." });
});

async function start() {
  if (IS_PRODUCTION) {
    if (!DATABASE_URL) throw new Error("DATABASE_URL is required in production; in-memory logging is not durable.");
    if (!DASHBOARD_USERNAME || DASHBOARD_USERNAME.length < 8) {
      throw new Error("Set a non-default DASHBOARD_USERNAME of at least 8 characters.");
    }
    if (!DASHBOARD_PASSWORD || Buffer.byteLength(DASHBOARD_PASSWORD, "utf8") < 32) {
      throw new Error("Set DASHBOARD_PASSWORD to a unique random secret of at least 32 bytes.");
    }
    if (!PUBLIC_ORIGIN) {
      throw new Error("Set PUBLIC_ORIGIN to the exact https:// origin of this deployment.");
    }
    try {
      const originUrl = new URL(PUBLIC_ORIGIN);
      if (originUrl.protocol !== "https:" || originUrl.origin !== PUBLIC_ORIGIN) throw new Error("not an HTTPS origin");
    } catch (_) {
      throw new Error("PUBLIC_ORIGIN must be an exact HTTPS origin, for example https://your-site.onrender.com.");
    }
    if (!SESSION_SECRET || Buffer.byteLength(SESSION_SECRET, "utf8") < 32) {
      throw new Error("Set SESSION_SECRET to at least 32 random bytes (for signed visitor cookies).");
    }
    if (pool && (!LOG_CHAIN_SECRET || Buffer.byteLength(LOG_CHAIN_SECRET, "utf8") < 32)) {
      throw new Error("Set LOG_CHAIN_SECRET to at least 32 random bytes before enabling persistent logs.");
    }
    if (pool && !ANALYTICS_DATABASE_URL) {
      throw new Error("Set ANALYTICS_DATABASE_URL to a separate read-only database role for the dashboard.");
    }
  }

  if (pool && Buffer.byteLength(LOG_CHAIN_SECRET, "utf8") < 32) {
    throw new Error("LOG_CHAIN_SECRET must be at least 32 bytes whenever persistent logging is enabled.");
  }

  if (pool) {
    const ready = await pool.query(
      "SELECT p.retention_days, h.last_hash FROM blackice_retention_policy p CROSS JOIN blackice_ledger_head h WHERE p.singleton_id = 1 AND h.singleton_id = 1"
    );
    if (!ready.rows[0]) throw new Error("BLACKICE schema is not installed. Run npm run migrate from a secure deployment shell first.");
    if (Number(ready.rows[0].retention_days) !== LOG_RETENTION_DAYS) {
      throw new Error("LOG_RETENTION_DAYS does not match the database retention policy. Rerun npm run migrate with the desired setting.");
    }
    // Fail closed if the runtime database role cannot execute the bounded retention routine.
    await pruneDatabase();
    const integrityTimer = setInterval(() => {
      verifyIntegrity().catch((error) => console.error("INTEGRITY ALERT — visitor writes paused:", error.message));
    }, 15 * 60 * 1000);
    integrityTimer.unref();
    const cleanupTimer = setInterval(() => {
      pruneDatabase().catch((error) => console.error("Log cleanup failed:", error.message));
    }, 24 * 60 * 60 * 1000);
    cleanupTimer.unref();
    console.log("Visitor logs use PostgreSQL; retention is " + LOG_RETENTION_DAYS + " days.");
    console.log("Integrity chain is enabled; the signing secret is held outside PostgreSQL.");
    console.log("IP geolocation enrichment is " + (IPWHO_API_KEY ? "enabled" : "disabled (set IPWHO_API_KEY to enable)") + ".");
  } else {
    console.warn("DATABASE_URL is not set. Visitor logs are temporary and reset when the server restarts.");
    console.log("IP geolocation enrichment is " + (IPWHO_API_KEY ? "enabled" : "disabled (set IPWHO_API_KEY to enable)") + ".");
    const cleanupTimer = setInterval(pruneMemory, 60 * 60 * 1000);
    cleanupTimer.unref();
  }

  httpServer.listen(PORT, "0.0.0.0", () => console.log("BLACKICE listening on " + PORT));
}

start().catch((error) => {
  console.error("Startup failed:", error.message);
  process.exit(1);
});
