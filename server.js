const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const Database = require("better-sqlite3");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const ADMIN_TOKEN = process.env.ADMIN_TOKEN;

if (!ADMIN_TOKEN || ADMIN_TOKEN.length < 24) {
  console.error("Defina ADMIN_TOKEN com pelo menos 24 caracteres no ambiente.");
  process.exit(1);
}

app.use(helmet());
app.use(express.json({ limit: "10kb" }));
app.use(express.static(path.join(__dirname, "public")));
app.use("/api/", rateLimit({ windowMs: 60_000, limit: 60 }));

const fs = require("fs");
const dataDir = path.join(__dirname, "data");
fs.mkdirSync(dataDir, { recursive: true });
const db = new Database(path.join(dataDir, "keys.sqlite"));
db.pragma("journal_mode = WAL");
db.exec(`
  CREATE TABLE IF NOT EXISTS keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key_hash TEXT NOT NULL UNIQUE,
    key_hint TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    device_hash TEXT
  )
`);
const columns = db.prepare("PRAGMA table_info(keys)").all().map(c => c.name);
if (!columns.includes("device_hash")) db.exec("ALTER TABLE keys ADD COLUMN device_hash TEXT");

const hashKey = value => crypto.createHash("sha256").update(value).digest("hex");
const makeKey = () => {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = crypto.randomBytes(20);
  let out = "";
  for (let i = 0; i < 20; i++) out += chars[bytes[i] % chars.length];
  return out.match(/.{1,5}/g).join("-");
};
const adminOnly = (req, res, next) => {
  const token = (req.get("authorization") || "").replace(/^Bearer\s+/i, "");
  const a = Buffer.from(token);
  const b = Buffer.from(ADMIN_TOKEN);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(401).json({ error: "Token administrativo inválido." });
  }
  next();
};

app.post("/api/verify", (req, res) => {
  const key = String(req.body.key || "").trim().toUpperCase();
  const deviceId = String(req.body.deviceId || "");
  if (!/^[A-Z2-9]{5}(?:-[A-Z2-9]{5}){3}$/.test(key)) {
    return res.json({ valid: false, message: "Formato de key inválido." });
  }
  if (!/^[a-f0-9-]{36}$/i.test(deviceId)) {
    return res.status(400).json({ valid: false, message: "Identificador deste navegador inválido." });
  }
  const row = db.prepare("SELECT id, expires_at, revoked, device_hash FROM keys WHERE key_hash = ?").get(hashKey(key));
  if (!row) return res.json({ valid: false, message: "Key não encontrada." });
  if (row.revoked) return res.json({ valid: false, message: "Esta key foi revogada." });
  if (Date.now() >= Date.parse(row.expires_at)) {
    return res.json({ valid: false, message: "Esta key expirou." });
  }
  const deviceHash = hashKey(deviceId);
  if (!row.device_hash) {
    db.prepare("UPDATE keys SET device_hash = ? WHERE id = ? AND device_hash IS NULL").run(deviceHash, row.id);
    const refreshed = db.prepare("SELECT device_hash FROM keys WHERE id = ?").get(row.id);
    if (refreshed.device_hash !== deviceHash) {
      return res.json({ valid: false, message: "Esta key acabou de ser ativada em outro dispositivo." });
    }
    return res.json({ valid: true, bound: true, message: "Key ativada e vinculada a este navegador.", expiresAt: row.expires_at });
  }
  if (row.device_hash !== deviceHash) {
    return res.json({ valid: false, message: "Esta key já está vinculada a outro dispositivo." });
  }
  res.json({ valid: true, bound: true, message: "Key válida neste dispositivo.", expiresAt: row.expires_at });
});

app.post("/api/admin/keys", adminOnly, (req, res) => {
  const days = Number(req.body.days);
  const count = Number(req.body.count || 1);
  if (![1, 7, 30, 90, 365].includes(days)) {
    return res.status(400).json({ error: "Escolha uma validade permitida." });
  }
  if (!Number.isInteger(count) || count < 1 || count > 50) {
    return res.status(400).json({ error: "A quantidade deve ser de 1 a 50." });
  }
  const createdAt = new Date();
  const expiresAt = new Date(createdAt.getTime() + days * 86400000).toISOString();
  const insert = db.prepare(
    "INSERT INTO keys (key_hash, key_hint, created_at, expires_at) VALUES (?, ?, ?, ?)"
  );
  const generated = [];
  const transaction = db.transaction(() => {
    for (let i = 0; i < count; i++) {
      let key;
      do { key = makeKey(); }
      while (db.prepare("SELECT 1 FROM keys WHERE key_hash = ?").get(hashKey(key)));
      insert.run(hashKey(key), key.slice(-5), createdAt.toISOString(), expiresAt);
      generated.push(key);
    }
  });
  transaction();
  res.status(201).json({ keys: generated, expiresAt });
});

app.get("/api/admin/keys", adminOnly, (req, res) => {
  const rows = db.prepare(
    "SELECT id, key_hint AS hint, created_at AS createdAt, expires_at AS expiresAt, revoked,
           CASE WHEN device_hash IS NULL THEN 0 ELSE 1 END AS bound
    FROM keys ORDER BY id DESC LIMIT 300"
  ).all();
  res.json({ keys: rows });
});

app.post("/api/admin/keys/:id/revoke", adminOnly, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: "ID inválido." });
  const result = db.prepare("UPDATE keys SET revoked = 1 WHERE id = ?").run(id);
  if (!result.changes) return res.status(404).json({ error: "Key não encontrada." });
  res.json({ ok: true });
});

app.listen(PORT, () => console.log(`Key Generator disponível em http://localhost:${PORT}`));
