// Nextmon — servidor público (Render).
// Serve o jogo (public/) e as ações POST /actions no mesmo domínio HTTPS.
// Saves separados por aparelho: o cliente manda uma chave aleatória
// (playerKey); aqui guardamos só o HASH dela com um segredo do servidor.
// A senha do ADM vem SÓ de variável de ambiente secreta. Nada de segredo,
// save do dono ou dado pessoal neste arquivo.
import { createServer } from "node:http";
import { readFile, stat } from "node:fs/promises";
import { extname, join, normalize } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash, pbkdf2Sync, timingSafeEqual } from "node:crypto";
import { checkSave } from "./saveGuard.mjs";

const ROOT = fileURLToPath(new URL(".", import.meta.url));
const PUBLIC_DIR = ROOT; // pacote celular: arquivos soltos, sem pastas
const PORT = Number(process.env.PORT) || 10000;
const IS_PROD = process.env.NODE_ENV === "production";
const DATABASE_URL = process.env.DATABASE_URL?.trim() || "";
const PEPPER = process.env.NEXTMON_PLAYER_KEY_PEPPER?.trim() || "";
const ADM_PASSWORD = process.env.NEXTMON_ADM_PASSWORD?.trim() || "";
const ADM_SALT_HEX = process.env.NEXTMON_ADM_SALT_HEX?.trim() || "";
const ADM_HASH_HEX = process.env.NEXTMON_ADM_HASH_HEX?.trim() || "";
const ADM_ITERATIONS = Math.min(600000, Math.max(100000,
  Number(process.env.NEXTMON_ADM_ITERATIONS) || 210000));
const ADM_WINDOW_MS = 24 * 3600_000;

if (IS_PROD && !DATABASE_URL) {
  console.error("[nextmon] DATABASE_URL faltando: configure o Postgres no Render.");
  process.exit(1);
}
if (IS_PROD && !PEPPER) {
  console.error("[nextmon] NEXTMON_PLAYER_KEY_PEPPER faltando (variável secreta).");
  process.exit(1);
}
if (!ADM_PASSWORD && !(ADM_SALT_HEX && ADM_HASH_HEX)) {
  console.warn("[nextmon] ADM fechado: defina NEXTMON_ADM_PASSWORD no Render.");
}

class UserError extends Error {}
const sha256 = (s) => createHash("sha256").update(s).digest("hex");
const playerHashOf = (key) => sha256(`${PEPPER || "nextmon-local-dev"}:${key}`);
const nowIso = (ms) => new Date(ms).toISOString();

// ---------------------------------------------------------------- banco
// Com DATABASE_URL usa Postgres (Render). Sem ela (só teste local) usa
// memória: some ao fechar — nunca use assim no Render.
const mem = {
  players: new Map(), saves: new Map(), backups: new Map(),
  guard: { fails: 0, lockUntil: 0, lastVerifiedAt: 0, totalFails: 0 },
  security: [], feedback: [], rates: new Map(), nextFeedbackId: 1,
  nextSecurityId: 1,
};
let pool = null;
async function initDb() {
  if (!DATABASE_URL) return;
  const { default: pg } = await import("pg");
  pool = new pg.Pool({
    connectionString: DATABASE_URL, max: 5,
    ssl: /localhost|127\.0\.0\.1/.test(DATABASE_URL)
      ? false : { rejectUnauthorized: false },
  });
  await pool.query(`
    CREATE TABLE IF NOT EXISTS players (
      key_hash TEXT PRIMARY KEY, adm_verified_at BIGINT NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      last_seen_at TIMESTAMPTZ NOT NULL DEFAULT now());
    CREATE TABLE IF NOT EXISTS player_saves (
      player_key_hash TEXT NOT NULL, slot INT NOT NULL, data TEXT NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      PRIMARY KEY (player_key_hash, slot));
    CREATE TABLE IF NOT EXISTS player_save_backups (
      player_key_hash TEXT NOT NULL, slot INT NOT NULL, data TEXT NOT NULL,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      PRIMARY KEY (player_key_hash, slot));
    CREATE TABLE IF NOT EXISTS adm_guard (
      id INT PRIMARY KEY, fails INT NOT NULL DEFAULT 0,
      lock_until BIGINT NOT NULL DEFAULT 0,
      last_verified_at BIGINT NOT NULL DEFAULT 0,
      total_fails INT NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS security_events (
      id SERIAL PRIMARY KEY, kind TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '',
      slot INT, player_key_hash TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now());
    CREATE TABLE IF NOT EXISTS feedback_reports (
      id SERIAL PRIMARY KEY, protocol TEXT NOT NULL, kind TEXT NOT NULL,
      title TEXT NOT NULL, description TEXT NOT NULL,
      doing TEXT NOT NULL DEFAULT '', player_name TEXT NOT NULL DEFAULT '',
      game_version TEXT NOT NULL, device TEXT NOT NULL DEFAULT '',
      screen_info TEXT NOT NULL DEFAULT '', save_slot INT,
      player_key_hash TEXT, game_location TEXT NOT NULL DEFAULT '',
      image_data TEXT, image_mime TEXT, status TEXT NOT NULL DEFAULT 'novo',
      owner_note TEXT NOT NULL DEFAULT '', rating INT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now());
    CREATE TABLE IF NOT EXISTS rate_limits (
      key TEXT PRIMARY KEY, window_start BIGINT NOT NULL,
      count INT NOT NULL DEFAULT 0,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT now());`);
}
const q = (sql, params) => pool.query(sql, params);

async function ensurePlayer(hash) {
  if (pool) {
    await q(`INSERT INTO players (key_hash) VALUES ($1)
      ON CONFLICT (key_hash) DO UPDATE SET last_seen_at = now()`, [hash]);
  } else if (!mem.players.has(hash)) {
    mem.players.set(hash, { admVerifiedAt: 0 });
  }
}
async function admVerifiedAt(hash) {
  if (pool) {
    const r = await q("SELECT adm_verified_at FROM players WHERE key_hash=$1", [hash]);
    return Number(r.rows[0]?.adm_verified_at ?? 0);
  }
  return mem.players.get(hash)?.admVerifiedAt ?? 0;
}
async function setAdmVerified(hash, now) {
  await ensurePlayer(hash);
  if (pool) await q("UPDATE players SET adm_verified_at=$2 WHERE key_hash=$1", [hash, now]);
  else mem.players.get(hash).admVerifiedAt = now;
}
async function getGuard() {
  if (pool) {
    const r = await q("SELECT * FROM adm_guard WHERE id=1");
    const g = r.rows[0];
    return g ? { fails: g.fails, lockUntil: Number(g.lock_until),
      lastVerifiedAt: Number(g.last_verified_at), totalFails: g.total_fails }
      : { fails: 0, lockUntil: 0, lastVerifiedAt: 0, totalFails: 0 };
  }
  return { ...mem.guard };
}
async function setGuard(g) {
  if (pool) {
    await q(`INSERT INTO adm_guard (id,fails,lock_until,last_verified_at,total_fails)
      VALUES (1,$1,$2,$3,$4) ON CONFLICT (id) DO UPDATE SET
      fails=$1, lock_until=$2, last_verified_at=$3, total_fails=$4`,
      [g.fails, g.lockUntil, g.lastVerifiedAt, g.totalFails]);
  } else mem.guard = { ...g };
}
async function rateLimit(key, limit, windowMs) {
  const now = Date.now();
  let row;
  if (pool) {
    const r = await q("SELECT window_start,count FROM rate_limits WHERE key=$1", [key]);
    row = r.rows[0] ? { start: Number(r.rows[0].window_start), count: r.rows[0].count } : null;
  } else row = mem.rates.get(key) ?? null;
  let next;
  if (!row || now - row.start >= windowMs) next = { start: now, count: 1 };
  else if (row.count >= limit) return false;
  else next = { start: row.start, count: row.count + 1 };
  if (pool) {
    await q(`INSERT INTO rate_limits (key,window_start,count) VALUES ($1,$2,$3)
      ON CONFLICT (key) DO UPDATE SET window_start=$2,count=$3,updated_at=now()`,
      [key, next.start, next.count]);
  } else mem.rates.set(key, next);
  return true;
}
async function logSecurity(kind, detail, slot = null, hash = null) {
  try {
    if (pool) {
      await q(`INSERT INTO security_events (kind,detail,slot,player_key_hash)
        VALUES ($1,$2,$3,$4)`, [kind, String(detail).slice(0, 400), slot, hash]);
      await q(`DELETE FROM security_events WHERE id NOT IN
        (SELECT id FROM security_events ORDER BY id DESC LIMIT 500)`);
    } else {
      mem.security.push({ id: mem.nextSecurityId++, kind,
        detail: String(detail).slice(0, 400), slot, createdAt: Date.now() });
      mem.security = mem.security.slice(-500);
    }
  } catch { /* registro nunca quebra o jogo */ }
}

const saveKey = (hash, slot) => `${hash}:${slot}`;
async function readRow(table, hash, slot) {
  if (pool) {
    const r = await q(`SELECT data, updated_at FROM ${table}
      WHERE player_key_hash=$1 AND slot=$2`, [hash, slot]);
    return r.rows[0] ? { data: r.rows[0].data,
      updatedAt: new Date(r.rows[0].updated_at).toISOString() } : null;
  }
  const map = table === "player_saves" ? mem.saves : mem.backups;
  const row = map.get(saveKey(hash, slot));
  return row ? { data: row.data, updatedAt: nowIso(row.updatedAt) } : null;
}
async function writeRow(table, hash, slot, data) {
  if (pool) {
    await q(`INSERT INTO ${table} (player_key_hash,slot,data) VALUES ($1,$2,$3)
      ON CONFLICT (player_key_hash,slot)
      DO UPDATE SET data=$3, updated_at=now()`, [hash, slot, data]);
  } else {
    const map = table === "player_saves" ? mem.saves : mem.backups;
    map.set(saveKey(hash, slot), { data, updatedAt: Date.now() });
  }
}
async function backupSave(hash, slot, data, force = false) {
  const prev = await readRow("player_save_backups", hash, slot);
  if (!force && prev && Date.now() - Date.parse(prev.updatedAt) < 5 * 60_000) return;
  await writeRow("player_save_backups", hash, slot, data);
}
async function deleteSave(hash, slot) {
  if (pool) await q("DELETE FROM player_saves WHERE player_key_hash=$1 AND slot=$2", [hash, slot]);
  else mem.saves.delete(saveKey(hash, slot));
}

// ------------------------------------------------------------- validação
function needPlayerKey(args) {
  const key = typeof args?.playerKey === "string" ? args.playerKey.trim() : "";
  if (!/^[A-Za-z0-9_-]{32,128}$/.test(key)) {
    throw new UserError("Abre o jogo pelo link oficial pra salvar teu mundo.");
  }
  return playerHashOf(key);
}
function needSlot(args) {
  const slot = args?.slot ?? 1;
  if (![1, 2, 3].includes(slot)) throw new UserError("Mundo inválido.");
  return slot;
}
function needPassword(args) {
  const p = typeof args?.password === "string" ? args.password : "";
  if (p.length < 1 || p.length > 64) throw new UserError("Senha inválida.");
  return p.trim();
}
function text(v, max, min = 0) {
  const s = typeof v === "string"
    ? v.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "").trim() : "";
  if (s.length < min || s.length > max) throw new UserError("Texto inválido.");
  return s;
}
function passwordOk(password) {
  if (ADM_SALT_HEX && ADM_HASH_HEX) {
    const got = pbkdf2Sync(password, Buffer.from(ADM_SALT_HEX, "hex"),
      ADM_ITERATIONS, 32, "sha256");
    const want = Buffer.from(ADM_HASH_HEX, "hex");
    return got.length === want.length && timingSafeEqual(got, want);
  }
  if (!ADM_PASSWORD) return false;
  const a = createHash("sha256").update(password).digest();
  const b = createHash("sha256").update(ADM_PASSWORD).digest();
  return timingSafeEqual(a, b);
}
async function admAuth(password, hash) {
  const guard = await getGuard();
  const now = Date.now();
  if (guard.lockUntil > now) return { ok: false, locked: true };
  if (passwordOk(password)) {
    await setAdmVerified(hash, now);
    await setGuard({ fails: 0, lockUntil: 0, lastVerifiedAt: now,
      totalFails: guard.totalFails });
    return { ok: true, locked: false };
  }
  const fails = guard.fails + 1;
  const lockUntil = fails >= 3 ? now + 60_000 : 0;
  await setGuard({ fails: lockUntil ? 0 : fails, lockUntil,
    lastVerifiedAt: guard.lastVerifiedAt, totalFails: guard.totalFails + 1 });
  await logSecurity(lockUntil ? "adm-bloqueado" : "adm-senha-errada",
    lockUntil ? "3 senhas erradas seguidas: ADM bloqueado por 1 minuto."
      : "Senha do ADM errada.", null, hash);
  return { ok: false, locked: lockUntil > now };
}
const admRecent = async (hash) => {
  const last = await admVerifiedAt(hash);
  return last > 0 && Date.now() - last < ADM_WINDOW_MS;
};

// -------------------------------------------------------------- feedback
function imageMagicOk(bytes, mime) {
  if (mime === "image/jpeg") return bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
  if (mime === "image/png") return bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47;
  if (mime === "image/webp") {
    return bytes.length > 12 && bytes.toString("ascii", 0, 4) === "RIFF"
      && bytes.toString("ascii", 8, 12) === "WEBP";
  }
  return false;
}
async function insertFeedback(r) {
  if (pool) {
    const res = await q(`INSERT INTO feedback_reports
      (protocol,kind,title,description,doing,player_name,game_version,device,
       screen_info,save_slot,player_key_hash,game_location,image_data,
       image_mime,status,owner_note,rating)
      VALUES ('pendente',$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,'novo','',$14)
      RETURNING id`, [r.kind, r.title, r.description, r.doing, r.playerName,
      r.gameVersion, r.device, r.screenInfo, r.saveSlot, r.hash,
      r.gameLocation, r.imageData, r.imageMime, r.rating]);
    const id = res.rows[0].id;
    const protocol = `NX-${String(id).padStart(4, "0")}`;
    await q("UPDATE feedback_reports SET protocol=$2 WHERE id=$1", [id, protocol]);
    return protocol;
  }
  const id = mem.nextFeedbackId++;
  const protocol = `NX-${String(id).padStart(4, "0")}`;
  mem.feedback.push({ id, protocol, ...r, status: "novo", ownerNote: "",
    createdAt: Date.now() });
  return protocol;
}
async function recentFeedback() {
  const since = Date.now() - 3600_000;
  if (pool) {
    const r = await q(`SELECT title,description,player_key_hash,protocol,created_at
      FROM feedback_reports WHERE created_at > to_timestamp($1/1000.0)
      ORDER BY id DESC LIMIT 120`, [since]);
    return r.rows.map((x) => ({ title: x.title, description: x.description,
      hash: x.player_key_hash, protocol: x.protocol,
      createdAt: new Date(x.created_at).getTime() }));
  }
  return mem.feedback.filter((f) => f.createdAt > since).slice(-120);
}
async function listFeedbackRows() {
  if (pool) {
    const r = await q("SELECT * FROM feedback_reports ORDER BY id DESC LIMIT 100");
    return r.rows.map((x) => ({
      id: x.id, protocol: x.protocol, kind: x.kind, title: x.title,
      description: x.description, doing: x.doing, playerName: x.player_name,
      gameVersion: x.game_version, device: x.device, screenInfo: x.screen_info,
      saveSlot: x.save_slot, gameLocation: x.game_location,
      imageUrl: x.image_data ? `data:${x.image_mime};base64,${x.image_data}` : null,
      status: x.status, ownerNote: x.owner_note, rating: x.rating,
      createdAt: new Date(x.created_at).toISOString(),
    }));
  }
  return [...mem.feedback].reverse().slice(0, 100).map((f) => ({
    id: f.id, protocol: f.protocol, kind: f.kind, title: f.title,
    description: f.description, doing: f.doing, playerName: f.playerName,
    gameVersion: f.gameVersion, device: f.device, screenInfo: f.screenInfo,
    saveSlot: f.saveSlot, gameLocation: f.gameLocation,
    imageUrl: f.imageData ? `data:${f.imageMime};base64,${f.imageData}` : null,
    status: f.status, ownerNote: f.ownerNote, rating: f.rating,
    createdAt: nowIso(f.createdAt),
  }));
}

// ----------------------------------------------------------------- ações
const actions = {
  async listSaves(args) {
    const hash = needPlayerKey(args);
    await ensurePlayer(hash);
    const slots = [];
    for (const slot of [1, 2, 3]) {
      const row = await readRow("player_saves", hash, slot);
      slots.push({ slot, data: row?.data ?? null, updatedAt: row?.updatedAt ?? null });
    }
    return { slots };
  },
  async getSave(args) {
    const hash = needPlayerKey(args);
    const row = await readRow("player_saves", hash, needSlot(args));
    return { data: row?.data ?? null, updatedAt: row?.updatedAt ?? null };
  },
  async saveGame(args) {
    const hash = needPlayerKey(args);
    const slot = needSlot(args);
    if (typeof args.data !== "string" || args.data.length < 2
        || args.data.length > 2_000_000) throw new UserError("Save inválido.");
    if (!(await rateLimit(`save:${hash}`, 240, 60_000))) {
      return { ok: false, corrected: false, stale: false, seq: 0, data: null,
        error: "Muitas gravações seguidas. Espera um pouquinho e tenta salvar de novo." };
    }
    await ensurePlayer(hash);
    const previous = (await readRow("player_saves", hash, slot))?.data ?? null;
    const check = checkSave(args.data, { now: Date.now(),
      admVerified: await admRecent(hash), previousJson: previous });
    if (!check.ok) {
      await logSecurity("save-recusado", check.error, slot, hash);
      return { ok: false, error: check.error, corrected: false, stale: false, seq: 0, data: null };
    }
    if (check.stale) {
      // Sessão antiga (outro aparelho/aba/lobby velho): nada é
      // gravado e o cliente adota o save atual do servidor (v37).
      await logSecurity("save-sessao-antiga", check.corrections.join("; "), slot, hash);
      return { ok: true, error: "", corrected: true, stale: true, seq: check.seq, data: check.data };
    }
    if (previous && previous !== check.data) await backupSave(hash, slot, previous);
    await writeRow("player_saves", hash, slot, check.data);
    if (check.corrections.length) {
      await logSecurity("save-corrigido", check.corrections.join("; "), slot, hash);
    }
    if (check.warnings.length) {
      await logSecurity("save-suspeito", check.warnings.join("; "), slot, hash);
    }
    return { ok: true, error: "", corrected: check.corrections.length > 0, stale: false, seq: check.seq, data: null };
  },
  async resetGame(args) {
    const hash = needPlayerKey(args);
    const slot = needSlot(args);
    if (!(await rateLimit(`reset:${hash}`, 30, 3600_000))) return { ok: false };
    const existing = await readRow("player_saves", hash, slot);
    if (existing) await backupSave(hash, slot, existing.data, true);
    await deleteSave(hash, slot);
    await logSecurity("mundo-apagado", `Mundo ${slot} apagado (backup guardado).`, slot, hash);
    return { ok: true };
  },
  async verifyAdm(args) {
    return admAuth(needPassword(args), needPlayerKey(args));
  },
};

Object.assign(actions, {
  async submitFeedback(args) {
    const hash = needPlayerKey(args);
    const kind = ["bug", "sugestao", "outro"].includes(args.kind) ? args.kind : null;
    if (!kind) throw new UserError("Tipo de relato inválido.");
    const title = text(args.title, 90, 3);
    const description = text(args.description, 2000, 5);
    const rating = args.rating == null ? null : args.rating;
    if (rating !== null && (!Number.isInteger(rating) || rating < 0 || rating > 5)) {
      throw new UserError("Nota inválida.");
    }
    const saveSlot = args.saveSlot == null ? null : args.saveSlot;
    if (saveSlot !== null && ![1, 2, 3].includes(saveSlot)) {
      throw new UserError("Mundo inválido.");
    }
    await ensurePlayer(hash);
    const playerOk = await rateLimit(`feedback:${hash}`, 6, 3600_000);
    const globalOk = playerOk && await rateLimit("feedback:global", 60, 3600_000);
    if (!playerOk || !globalOk) {
      await logSecurity("feedback-spam", "Limite de relatos por hora atingido.", null, hash);
      return { ok: false, protocol: "",
        error: "Muitos relatos agora há pouco. Tenta de novo daqui a um tempinho." };
    }
    const dupe = (await recentFeedback()).find((r) => r.title === title
      && r.description === description && r.hash === hash
      && Date.now() - r.createdAt < 5 * 60_000);
    if (dupe) return { ok: true, protocol: dupe.protocol, error: "" };
    let imageData = null, imageMime = null;
    if (args.imageBase64 || args.imageMime) {
      if (typeof args.imageBase64 !== "string" || args.imageBase64.length > 1_400_000
          || !["image/jpeg", "image/png", "image/webp"].includes(args.imageMime)) {
        return { ok: false, protocol: "", error: "A captura veio incompleta. Tenta anexar de novo." };
      }
      const bytes = Buffer.from(args.imageBase64, "base64");
      if (bytes.length > 1_000_000) {
        return { ok: false, protocol: "", error: "A captura ficou grande demais (máx. 1 MB). Tenta uma imagem menor." };
      }
      if (!imageMagicOk(bytes, args.imageMime)) {
        await logSecurity("feedback-imagem-invalida",
          `Arquivo não é ${args.imageMime} de verdade.`, null, hash);
        return { ok: false, protocol: "", error: "Esse arquivo não é uma imagem válida (JPG, PNG ou WebP)." };
      }
      imageData = args.imageBase64; imageMime = args.imageMime;
    }
    const protocol = await insertFeedback({ kind, title, description, hash,
      doing: text(args.doing ?? "", 500), playerName: text(args.playerName ?? "", 40),
      gameVersion: text(args.gameVersion, 40, 1), device: text(args.device ?? "", 160),
      screenInfo: text(args.screenInfo ?? "", 80), saveSlot,
      gameLocation: text(args.gameLocation ?? "", 80),
      imageData, imageMime, rating });
    return { ok: true, protocol, error: "" };
  },
  async listFeedback(args) {
    const hash = needPlayerKey(args);
    if (!(await admAuth(needPassword(args), hash)).ok) return { ok: false, reports: [] };
    return { ok: true, reports: await listFeedbackRows() };
  },
  async updateFeedback(args) {
    const hash = needPlayerKey(args);
    if (!(await admAuth(needPassword(args), hash)).ok) return { ok: false };
    if (!Number.isInteger(args.id) || args.id <= 0
        || !["novo", "analise", "corrigido", "arquivado"].includes(args.status)) {
      throw new UserError("Relato inválido.");
    }
    const note = text(args.ownerNote ?? "", 1000);
    if (pool) {
      await q("UPDATE feedback_reports SET status=$2, owner_note=$3 WHERE id=$1",
        [args.id, args.status, note]);
    } else {
      const f = mem.feedback.find((x) => x.id === args.id);
      if (f) { f.status = args.status; f.ownerNote = note; }
    }
    return { ok: true };
  },
});

Object.assign(actions, {
  async listSecurity(args) {
    const hash = needPlayerKey(args);
    if (!(await admAuth(needPassword(args), hash)).ok) {
      return { ok: false, events: [], backups: [], totalAdmFails: 0 };
    }
    let events;
    if (pool) {
      const r = await q(`SELECT id,kind,detail,slot,created_at
        FROM security_events ORDER BY id DESC LIMIT 60`);
      events = r.rows.map((x) => ({ id: x.id, kind: x.kind, detail: x.detail,
        slot: x.slot, createdAt: new Date(x.created_at).toISOString() }));
    } else {
      events = [...mem.security].reverse().slice(0, 60).map((e) => ({
        id: e.id, kind: e.kind, detail: e.detail, slot: e.slot,
        createdAt: nowIso(e.createdAt) }));
    }
    const backups = [];
    for (const slot of [1, 2, 3]) {
      const b = await readRow("player_save_backups", hash, slot);
      if (b) backups.push({ slot, updatedAt: b.updatedAt });
    }
    return { ok: true, events, backups,
      totalAdmFails: (await getGuard()).totalFails };
  },
  async restoreSaveBackup(args) {
    const hash = needPlayerKey(args);
    const slot = needSlot(args);
    if (!(await admAuth(needPassword(args), hash)).ok) {
      return { ok: false, error: "Senha incorreta." };
    }
    const backup = await readRow("player_save_backups", hash, slot);
    if (!backup) return { ok: false, error: "Esse mundo ainda não tem backup guardado." };
    const current = await readRow("player_saves", hash, slot);
    await writeRow("player_saves", hash, slot, backup.data);
    if (current) await backupSave(hash, slot, current.data, true);
    await logSecurity("backup-restaurado",
      `Mundo ${slot} restaurado do backup.`, slot, hash);
    return { ok: true, error: "" };
  },
});

// ------------------------------------------------------------------ HTTP
const MIME = { ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
  ".json": "application/json", ".webmanifest": "application/manifest+json",
  ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
  ".webp": "image/webp", ".svg": "image/svg+xml", ".ico": "image/x-icon" };
const SECURITY_HEADERS = {
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
  "content-security-policy": "default-src 'self'; script-src 'self' 'sha256-YcWj5Dq7ip7ppKMMx9l0i7NgZ1VewRuHzZA5mphbv8o='; "
    + "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
    + "media-src 'self' blob:; connect-src 'self'; worker-src 'self'; "
    + "manifest-src 'self'; object-src 'none'; base-uri 'self'; "
    + "frame-ancestors 'none'; form-action 'self'",
};
function sendJson(res, status, obj) {
  res.writeHead(status, { ...SECURITY_HEADERS,
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store" });
  res.end(JSON.stringify(obj));
}
async function serveStatic(req, res, pathname) {
  let rel = decodeURIComponent(pathname);
  if (rel === "/") rel = "/index.html";
  // Pacote celular (sem pastas): /assets/x e /icons/x viram só x.
  // Só arquivos do jogo são servidos; servidor e config ficam fechados.
  const baseName = rel.split("/").filter(Boolean).pop() ?? "";
  const allowed = baseName === "index.html" || baseName === "sw.js"
    || baseName === "manifest.webmanifest"
    // APK Android (TWA): verificação Digital Asset Links. O pedido
    // /.well-known/assetlinks.json vira o arquivo plano assetlinks.json
    // da raiz (só existe depois que a chave do APK é criada — ver
    // LEIA-ME-V23.txt). Sem ele servido, o APK abre com a barra do Chrome.
    || baseName === "assetlinks.json"
    || /\.(?:png|jpe?g|webp|svg|ico|css)$/i.test(baseName)
    || /^index-[A-Za-z0-9_-]+\.js$/i.test(baseName);
  if (!allowed) { res.writeHead(404, SECURITY_HEADERS); return res.end("Não encontrado."); }
  const filePath = normalize(join(PUBLIC_DIR, baseName));
  if (!filePath.startsWith(PUBLIC_DIR)) { res.writeHead(403); return res.end(); }
  try {
    const info = await stat(filePath);
    if (!info.isFile()) throw new Error("not file");
    const body = await readFile(filePath);
    const base = filePath.split("/").pop();
    const cache = ["index.html", "sw.js", "manifest.webmanifest", "assetlinks.json"].includes(base)
      ? "no-cache" : "public, max-age=31536000, immutable";
    res.writeHead(200, { ...SECURITY_HEADERS,
      "content-type": MIME[extname(filePath)] ?? "application/octet-stream",
      "cache-control": cache });
    return res.end(req.method === "HEAD" ? undefined : body);
  } catch {
    if ((req.headers.accept ?? "").includes("text/html")) {
      const body = await readFile(join(PUBLIC_DIR, "index.html"));
      res.writeHead(200, { ...SECURITY_HEADERS,
        "content-type": MIME[".html"], "cache-control": "no-cache" });
      return res.end(body);
    }
    res.writeHead(404, SECURITY_HEADERS);
    return res.end("Não encontrado.");
  }
}

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url ?? "/", "http://localhost");
    if (url.pathname === "/healthz") {
      if (pool) await q("SELECT 1");
      return sendJson(res, 200, { ok: true, database: pool ? "postgres" : "memoria-local" });
    }
    if (url.pathname === "/actions" || url.pathname === "/actions/") {
      if (req.method !== "POST") return sendJson(res, 405, { error: "Método inválido." });
      const ip = String(req.headers["x-forwarded-for"] ?? req.socket.remoteAddress ?? "")
        .split(",")[0].trim();
      if (!(await rateLimit(`ip:${sha256(ip)}`, 900, 60_000))) {
        return sendJson(res, 429, { error: "Muitos pedidos seguidos. Espera um pouquinho." });
      }
      const chunks = [];
      let size = 0;
      for await (const chunk of req) {
        size += chunk.length;
        if (size > 3_500_000) return sendJson(res, 413, { error: "Pedido grande demais." });
        chunks.push(chunk);
      }
      let body;
      try { body = JSON.parse(Buffer.concat(chunks).toString("utf8")); }
      catch { return sendJson(res, 400, { error: "Pedido inválido." }); }
      const handler = actions[body?.action];
      if (!handler) return sendJson(res, 400, { error: "Ação desconhecida." });
      try {
        return sendJson(res, 200, { data: await handler(body.args ?? {}) });
      } catch (err) {
        if (err instanceof UserError) return sendJson(res, 400, { error: err.message });
        console.error("[nextmon] erro na ação", body.action, err?.message);
        return sendJson(res, 500, { error: "O servidor tropeçou. Tenta de novo daqui a pouco." });
      }
    }
    if (req.method === "GET" || req.method === "HEAD") {
      return serveStatic(req, res, url.pathname);
    }
    res.writeHead(405, SECURITY_HEADERS);
    return res.end();
  } catch (err) {
    console.error("[nextmon] erro", err?.message);
    if (!res.headersSent) return sendJson(res, 500, { error: "Erro no servidor." });
    return res.end();
  }
});

await initDb();
server.listen(PORT, "0.0.0.0", () => {
  console.log(`[nextmon] ouvindo na porta ${PORT} (banco: ${pool ? "Postgres" : "memória local"})`);
});
