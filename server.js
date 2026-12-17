const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const express = require('express');
const multer = require('multer');
const bcrypt = require('bcryptjs');
const QRCode = require('qrcode');
const { Pool } = require('pg');

const app = express();
app.disable('x-powered-by');          // ne pas divulguer le moteur (Express)
app.set('trust proxy', 1);            // vraie IP client via X-Forwarded-For (Caddy)
app.use(express.json());
app.use(express.urlencoded({ extended: false })); // formulaires HTML
const port = process.env.PORT || 8000;
// Mode debug coupe hors developpement : vrai uniquement si NODE_ENV=development.
const isDev = process.env.NODE_ENV === 'development';
const BCRYPT_ROUNDS = 12;             // cout du hachage (lent volontairement)
const SESSION_TTL_MS = 3600 * 1000;   // expiration de session : 1 h
// Flag Secure du cookie : a activer en production (HTTPS). En local (http),
// un cookie Secure ne serait pas renvoye par le navigateur.
const COOKIE_SECURE = process.env.COOKIE_SECURE === 'true';

// Cle de chiffrement des secrets TOTP au repos (AES-256-GCM, 32 octets).
const TOTP_ENC_KEY = Buffer.from(
  process.env.TOTP_ENC_KEY || '0'.repeat(64), 'hex');
const TOTP_WINDOW = 1; // tolerance d'horloge : +/- 1 pas de 30 s

// CORS : liste blanche d'origines EXACTES. Vide par defaut = aucun en-tete CORS.
const CORS_ALLOWED = (process.env.CORS_ALLOWED_ORIGINS || '')
  .split(',').map((s) => s.trim()).filter(Boolean);

// Politique de mot de passe : LONGUEUR minimale, aucune regle de complexite
// (conforme aux recommandations modernes type NIST : longueur > complexite).
const MIN_PASSWORD_LENGTH = 10;

// Limitation des tentatives de connexion (anti-brute-force), en memoire.
const LOGIN_WINDOW_MS = 15 * 60 * 1000; // 15 minutes
const MAX_FAILS_PER_ACCOUNT = 5;        // par e-mail
const MAX_FAILS_PER_IP = 20;            // par adresse IP
const loginFails = new Map();           // cle -> { count, resetAt }

function isBlocked(key, max) {
  const e = loginFails.get(key);
  return !!e && Date.now() < e.resetAt && e.count >= max;
}
function recordFail(key) {
  const now = Date.now();
  let e = loginFails.get(key);
  if (!e || now > e.resetAt) { e = { count: 0, resetAt: now + LOGIN_WINDOW_MS }; loginFails.set(key, e); }
  e.count++;
}
function resetFails(key) { loginFails.delete(key); }

// Hash leurre : si l'e-mail n'existe pas, on compare quand meme contre ce hash
// pour que la reponse prenne le MEME temps (pas de fuite par le timing).
const DUMMY_HASH = bcrypt.hashSync('dummy-password-not-used', BCRYPT_ROUNDS);

// --- Upload verrouille : configuration ------------------------------------
// Les fichiers sont stockes HORS du dossier public : aucune route statique ne
// sert ce dossier, seul /files/:id (controle) y donne acces.
const UPLOAD_DIR = path.join(__dirname, 'uploads');
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const MAX_UPLOAD = 2 * 1024 * 1024; // taille maximale : 2 Mo
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_UPLOAD, files: 1 },
});

// Liste blanche : on identifie le type par le CONTENU (magic bytes),
// pas par l'extension ni le type MIME declare par le client.
const ALLOWED_TYPES = [
  { type: 'image/jpeg', ext: 'jpg',
    sniff: (b) => b.length > 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff },
  { type: 'image/png', ext: 'png',
    sniff: (b) => b.length > 8 && b[0] === 0x89 && b[1] === 0x50 &&
                  b[2] === 0x4e && b[3] === 0x47 },
];

// En-tetes de securite poses sur TOUTES les reponses.
app.use((req, res, next) => {
  // CSP : seules nos propres ressources sont autorisees ; scripts externes et
  // inline interdits ; le site ne peut pas etre mis dans une iframe.
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
    "img-src 'self' data:; object-src 'none'; base-uri 'self'; " +
    "form-action 'self'; frame-ancestors 'none'"
  );
  // Le navigateur respecte le type annonce, sans "deviner" (anti MIME-sniffing).
  res.setHeader('X-Content-Type-Options', 'nosniff');
  // Clickjacking : complement de frame-ancestors pour les vieux navigateurs.
  res.setHeader('X-Frame-Options', 'DENY');
  // Ne fuite pas l'URL complete (chemin, query) vers les sites externes.
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  // Coupe les API puissantes dont l'app n'a pas besoin.
  res.setHeader('Permissions-Policy', 'geolocation=(), camera=(), microphone=(), payment=()');
  next();
});

// CORS ferme : aucun en-tete par defaut (l'app est servie par la meme origine).
// Si une liste blanche est configuree, on autorise UNIQUEMENT les origines
// exactes qui y figurent -- jamais '*', jamais l'origine reflechie, jamais 'null'.
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin && CORS_ALLOWED.includes(origin)) {
    // Faux positif Semgrep : on ne reflete QUE si origin est dans la liste blanche.
    // nosemgrep
    res.setHeader('Access-Control-Allow-Origin', origin); // origine exacte autorisee
    res.setHeader('Vary', 'Origin');                      // le cache varie selon l'origine
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    if (req.method === 'OPTIONS') {
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-CSRF-Token');
      return res.status(204).end();
    }
  }
  // Origine inconnue (ou pas de liste blanche) : on ne pose AUCUN en-tete CORS.
  next();
});

// --- Protection CSRF : toute requete qui MODIFIE doit prouver son origine ---
// Les methodes sures (GET/HEAD/OPTIONS) ne modifient rien -> pas de verif.
// Les autres (POST/PUT/PATCH/DELETE) doivent : (1) venir de notre origine,
// (2) presenter le jeton CSRF (cookie == valeur envoyee : double-submit).
app.use((req, res, next) => {
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') {
    return next();
  }
  // (1) Controle de l'Origin quand il est present (requetes navigateur).
  const origin = req.headers.origin;
  if (origin) {
    let ok = false;
    try { ok = new URL(origin).host === req.headers.host; } catch { /* origine invalide */ }
    if (!ok) return res.status(403).json({ ok: false, error: 'origine refusee (CSRF)' });
  }
  // (2) Jeton CSRF : le cookie doit egaler la valeur envoyee (header, champ ou query).
  const cookieToken = parseCookies(req).csrf;
  const sent = req.headers['x-csrf-token'] || req.body?._csrf || req.query?._csrf;
  if (!cookieToken || !sent || !safeEqualStr(cookieToken, sent)) {
    return res.status(403).json({ ok: false, error: 'jeton CSRF manquant ou invalide' });
  }
  next();
});

// ========================================================================
//  JOURNAL DE SECURITE (A09) : connexions echouees, refus 403, actions admin.
//  Jamais de mot de passe, de jeton/cookie ni de corps de requete.
//  L'e-mail est MASQUE (donnee personnelle reduite au minimum utile).
// ========================================================================
const recentLoginFails = new Map(); // ip -> [timestamps] (fenetre glissante 60s)

function maskEmail(value) {
  const e = String(value || '');
  const at = e.indexOf('@');
  if (at < 1) return e ? '***' : '';
  return e[0] + '***' + e.slice(at); // ex. "a***@rempart.local"
}

// Une ligne JSON structuree sur stdout (collectee par Docker / un agregateur).
function logSecurity(event, fields) {
  console.log(JSON.stringify({
    ts: new Date().toISOString(), log: 'security', event, ...fields,
  }));
}

app.use((req, res, next) => {
  const reqPath = req.path; // capture AVANT tout routage monte (/admin le tronque)
  res.on('finish', () => {
    const base = { ip: req.ip, method: req.method, path: reqPath, status: res.statusCode };
    const userId = req.user && req.user.id;

    if (req.method === 'POST' && reqPath === '/login' &&
        (res.statusCode === 401 || res.statusCode === 429)) {
      // Connexion echouee (mauvais identifiants) OU bloquee (trop de tentatives).
      // E-mail MASQUE, jamais le mot de passe.
      const outcome = res.statusCode === 429 ? 'rate_limited' : 'invalid';
      logSecurity('login_failed', { ...base, outcome, email: maskEmail(req.body && req.body.email) });
      // Alerte : 10 echecs en 60 s depuis la meme IP (une fois au franchissement).
      const now = Date.now();
      const arr = (recentLoginFails.get(req.ip) || []).filter((t) => now - t < 60000);
      arr.push(now);
      recentLoginFails.set(req.ip, arr);
      if (arr.length === 10) {
        logSecurity('login_alert', { ...base, alert: '10 echecs de connexion en 60s' });
      }
    } else if (res.statusCode === 403) {
      // Refus d'acces (role, IDOR, CSRF, origine...).
      logSecurity('access_denied', { ...base, ...(userId ? { userId } : {}) });
    } else if (reqPath.startsWith('/admin') && res.statusCode < 400) {
      // Action admin reussie.
      logSecurity('admin_action', { ...base, ...(userId ? { userId } : {}) });
    }
  });
  next();
});

// Reponse d'erreur GENERIQUE (jamais de trace technique cote utilisateur).
// errorId relie la reponse de l'utilisateur au detail journalise cote serveur.
function respondError(req, res, status, message, errorId) {
  res.status(status);
  const wantsJson =
    (req.headers.accept || '').includes('application/json') ||
    req.path.startsWith('/api') || req.path === '/health';
  if (wantsJson) {
    res.json({ ok: false, error: message, ...(errorId ? { errorId } : {}) });
  } else {
    res.type('html').send(`<!doctype html>
<html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Erreur - Rempart</title>
<style>body{font:16px system-ui,sans-serif;background:#0f1222;color:#e8e8f0;
display:grid;place-items:center;min-height:100vh;margin:0}.c{text-align:center;
padding:2rem;max-width:34rem}a{color:#ff9a62}</style></head>
<body><main class="c">
  <h1>Oups, une erreur est survenue</h1>
  <p>${escapeHtml(message)}</p>
  ${errorId ? `<p style="color:#8a90b5">Reference : ${escapeHtml(errorId)}</p>` : ''}
  <p><a href="/">Retour a l'accueil</a></p>
</main></body></html>`);
  }
}

// Genere (ou recupere) le jeton CSRF, pose dans un cookie lisible (double-submit).
// Le cookie n'est PAS HttpOnly : les formulaires/JS de MEME origine doivent le lire
// pour le renvoyer. Une page cross-site, elle, ne peut ni le lire ni le deviner.
function ensureCsrf(req, res) {
  let token = parseCookies(req).csrf;
  if (!token) {
    token = crypto.randomBytes(32).toString('hex');
    res.append('Set-Cookie', `csrf=${token}; SameSite=Lax; Path=/`);
  }
  return token;
}

// Comparaison a temps constant de deux chaines.
function safeEqualStr(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

// ---- 2FA TOTP (RFC 6238) + chiffrement du secret au repos ----------------
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
function base32Encode(buf) {
  let bits = 0, value = 0, out = '';
  for (const b of buf) {
    value = (value << 8) | b; bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}
function base32Decode(str) {
  str = str.replace(/=+$/, '').toUpperCase();
  let bits = 0, value = 0; const out = [];
  for (const c of str) {
    const i = B32.indexOf(c); if (i < 0) continue;
    value = (value << 5) | i; bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  return Buffer.from(out);
}
// HOTP (RFC 4226) puis TOTP (pas de 30 s).
function hotp(secret, counter, digits = 6) {
  const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(counter));
  const h = crypto.createHmac('sha1', secret).update(b).digest();
  const o = h[19] & 0xf;
  const bin = ((h[o] & 0x7f) << 24) | ((h[o + 1] & 0xff) << 16) |
              ((h[o + 2] & 0xff) << 8) | (h[o + 3] & 0xff);
  return String(bin % 10 ** digits).padStart(digits, '0');
}
// Verifie un code TOTP avec une tolerance d'horloge (+/- TOTP_WINDOW pas).
function verifyTotp(secretB32, token) {
  const secret = base32Decode(secretB32);
  const counter = Math.floor(Date.now() / 1000 / 30);
  for (let w = -TOTP_WINDOW; w <= TOTP_WINDOW; w++) {
    if (safeEqualStr(hotp(secret, counter + w), String(token))) return true;
  }
  return false;
}
// Chiffre / dechiffre le secret TOTP (AES-256-GCM) : jamais en clair en base.
function encryptSecret(plain) {
  const iv = crypto.randomBytes(12);
  // authTagLength fixe a 16 octets : on verifie un tag de pleine longueur.
  const c = crypto.createCipheriv('aes-256-gcm', TOTP_ENC_KEY, iv, { authTagLength: 16 });
  const enc = Buffer.concat([c.update(plain, 'utf8'), c.final()]);
  return [iv.toString('hex'), c.getAuthTag().toString('hex'), enc.toString('hex')].join(':');
}
function decryptSecret(stored) {
  const [ivH, tagH, dataH] = stored.split(':');
  const d = crypto.createDecipheriv('aes-256-gcm', TOTP_ENC_KEY, Buffer.from(ivH, 'hex'), { authTagLength: 16 });
  d.setAuthTag(Buffer.from(tagH, 'hex'));
  return Buffer.concat([d.update(Buffer.from(dataH, 'hex')), d.final()]).toString('utf8');
}

// Echappe une donnee pour l'inserer comme TEXTE dans du HTML.
// (equivalent d'un template qui echappe : < devient &lt;, etc.)
function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
}

// Connexion a la base via une variable d'environnement.
// L'app se connecte avec un compte au MOINDRE PRIVILEGE (lecture seule),
// pas avec le superutilisateur de la base.
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  connectionTimeoutMillis: 3000, // echoue vite si la base est injoignable
});
// FERME EN CAS DE PANNE : une erreur de connexion (base coupee) ne doit PAS
// crasher le process. On la journalise ; les requetes en cours echouent et sont
// transformees en refus generique par le gestionnaire d'erreur global.
pool.on('error', (err) => {
  console.error(JSON.stringify({
    ts: new Date().toISOString(), log: 'security', event: 'db_pool_error',
    message: err.message,
  }));
});

// Page de garde
app.get('/', (req, res) => {
  ensureCsrf(req, res); // pose le cookie CSRF des la 1re visite
  res.type('html').send(`<!doctype html>
<html lang="fr">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Rempart - Forteresse</title>
  <style>
    body { font: 16px system-ui, sans-serif; background: #0f1222; color: #e8e8f0;
           display: grid; place-items: center; min-height: 100vh; margin: 0; }
    .card { text-align: center; padding: 2rem; max-width: 36rem; }
    h1 { font-size: 2rem; margin: 0 0 .5rem; }
    a { color: #ff9a62; }
    code { background:#1b2040; padding:.1rem .3rem; border-radius:4px; }
  </style>
</head>
<body>
  <main class="card">
    <h1>Rempart est debout</h1>
    <p>Base : <a href="/health">/health</a></p>
    <p>Recherche JSON (requete parametree) :
       <a href="/products?q=clavier">/products?q=clavier</a></p>
    <p>Recherche HTML (sortie echappee) :
       <a href="/search?q=clavier">/search?q=clavier</a></p>
    <p>Upload verrouille (JPEG/PNG only) : <a href="/upload">/upload</a></p>
    <p>Compte (inscription / connexion / deconnexion) :
       <a href="/account">/account</a></p>
  </main>
</body>
</html>`);
});

// Fournit le jeton CSRF (et pose le cookie) : a lire avant toute action.
app.get('/csrf', (req, res) => {
  const token = ensureCsrf(req, res);
  res.json({ ok: true, csrfToken: token });
});

// Sonde de sante : prouve que l'app parle a la base.
app.get('/health', async (req, res) => {
  try {
    const r = await pool.query('SELECT 1 AS ok');
    res.json({ status: 'ok', db: r.rows[0].ok === 1 ? 'up' : 'unknown' });
  } catch (err) {
    // Message generique cote client ; le detail reste dans les logs du serveur.
    console.error('[health]', err);
    res.status(503).json({ status: 'error', db: 'down' });
  }
});

// --- Recherche de produits : REQUETE PARAMETREE ---------------------------
// La donnee (q) ne touche jamais le texte de la requete : elle est passee
// SEPAREMENT, dans le tableau [ ... ], a la place du placeholder $1.
app.get('/products', async (req, res) => {
  const q = (req.query.q || '').toString();
  try {
    const result = await pool.query(
      'SELECT id, name, price FROM products WHERE name ILIKE $1 ORDER BY id',
      ['%' + q + '%']            // <-- la donnee voyage ici, pas dans le SQL
    );
    res.json({ query: q, count: result.rows.length, results: result.rows });
  } catch (err) {
    console.error('[products]', err);
    res.status(500).json({ error: 'internal_error' });
  }
});

// --- Page de resultats HTML : SORTIE ECHAPPEE -----------------------------
// La donnee utilisateur (q) et les noms de produits sont inseres via
// escapeHtml() : ils sortent en TEXTE, jamais interpretes comme du HTML.
app.get('/search', async (req, res) => {
  const q = (req.query.q || '').toString();
  try {
    const result = await pool.query(
      'SELECT id, name, price FROM products WHERE name ILIKE $1 ORDER BY id',
      ['%' + q + '%']
    );
    const items = result.rows
      .map((p) => `<li>${escapeHtml(p.name)} — ${escapeHtml(p.price)} EUR</li>`)
      .join('');
    res.type('html').send(`<!doctype html>
<html lang="fr">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Recherche - Rempart</title>
  <style>
    body { font: 16px system-ui, sans-serif; background:#0f1222; color:#e8e8f0;
           margin:0; padding:2rem; }
    a { color:#ff9a62; } ul { line-height:1.8; }
    .echo { background:#1b2040; padding:.4rem .6rem; border-radius:6px; }
  </style>
</head>
<body>
  <p><a href="/">&larr; Accueil</a></p>
  <h1>Resultats de recherche</h1>
  <p>Vous avez cherche : <span class="echo">${escapeHtml(q)}</span></p>
  <ul>${items || '<li>Aucun resultat</li>'}</ul>
</body>
</html>`);
  } catch (err) {
    console.error('[search]', err);
    res.status(500).type('html').send('Erreur interne');
  }
});

// --- Upload verrouille : formulaire ---------------------------------------
app.get('/upload', (req, res) => {
  const csrf = ensureCsrf(req, res);
  res.type('html').send(`<!doctype html>
<html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Upload - Rempart</title>
<style>body{font:16px system-ui,sans-serif;background:#0f1222;color:#e8e8f0;
margin:0;padding:2rem}a{color:#ff9a62}</style></head>
<body>
  <p><a href="/">&larr; Accueil</a></p>
  <h1>Upload verrouille</h1>
  <p>Accepte uniquement JPEG / PNG (contenu verifie), max 2 Mo.</p>
  <form method="post" action="/upload?_csrf=${csrf}" enctype="multipart/form-data">
    <input type="file" name="file" required>
    <button type="submit">Envoyer</button>
  </form>
</body></html>`);
});

// --- Upload verrouille : reception ----------------------------------------
app.post('/upload', (req, res) => {
  upload.single('file')(req, res, (err) => {
    if (err) {
      if (err.code === 'LIMIT_FILE_SIZE') {
        return res.status(413).json({ ok: false, error: 'fichier trop volumineux (max 2 Mo)' });
      }
      return res.status(400).json({ ok: false, error: 'upload invalide' });
    }
    if (!req.file) return res.status(400).json({ ok: false, error: 'aucun fichier' });

    // Verifier le CONTENU, pas l'extension ni le type declare par le client.
    const buf = req.file.buffer;
    const match = ALLOWED_TYPES.find((a) => a.sniff(buf));
    if (!match) {
      return res.status(415).json({
        ok: false,
        error: 'type refuse : seul un vrai JPEG ou PNG est accepte',
        recu: req.file.originalname,
      });
    }

    // Renommer : nom aleatoire + extension derivee du CONTENU verifie.
    const stored = crypto.randomBytes(16).toString('hex') + '.' + match.ext;
    fs.writeFileSync(path.join(UPLOAD_DIR, stored), buf);
    res.json({ ok: true, stored, type: match.type, url: '/files/' + stored });
  });
});

// --- Upload verrouille : telechargement sans danger -----------------------
app.get('/files/:id', (req, res) => {
  const id = req.params.id;
  // Nom strict (anti path traversal) : 32 hex + .jpg/.png, rien d'autre.
  if (!/^[a-f0-9]{32}\.(jpg|png)$/.test(id)) return res.status(400).end();
  // id valide par la regex stricte ci-dessus (32 hex + .jpg/.png) : pas de traversal.
  // nosemgrep
  const full = path.join(UPLOAD_DIR, id);
  if (!fs.existsSync(full)) return res.status(404).end();

  const type = id.endsWith('.png') ? 'image/png' : 'image/jpeg';
  res.setHeader('Content-Type', type);
  // nosniff : le navigateur ne "devine" pas un autre type que celui annonce.
  res.setHeader('X-Content-Type-Options', 'nosniff');
  // attachment : le fichier est telecharge, jamais rendu/execute dans la page.
  res.setHeader('Content-Disposition', `attachment; filename="${id}"`);
  fs.createReadStream(full).pipe(res);
});

// ========================================================================
//  AUTHENTIFICATION : inscription / connexion / deconnexion
//  - mot de passe hache avec bcrypt (lent + sel integre), jamais en clair
//  - session cote SERVEUR : le cookie ne porte qu'un identifiant aleatoire
// ========================================================================

// Store de session cote serveur : sid -> { userId, expiresAt }.
// Le cookie ne contient qu'un identifiant opaque, aucune donnee sensible.
const sessions = new Map();

// Cree une NOUVELLE session (id aleatoire) : appele a chaque connexion, donc
// l'identifiant est REGENERE au login (parade contre la fixation de session).
function createSession(userId) {
  const sid = crypto.randomBytes(32).toString('hex');
  sessions.set(sid, { userId, expiresAt: Date.now() + SESSION_TTL_MS });
  return sid;
}

// Renvoie la session si elle existe ET n'est pas expiree, sinon null.
function getSession(sid) {
  const s = sid && sessions.get(sid);
  if (!s) return null;
  if (Date.now() > s.expiresAt) { sessions.delete(sid); return null; } // expiration
  return s;
}

// Detruit la session COTE SERVEUR (le jeton ne vaut plus rien, meme copie).
function destroySession(sid) { if (sid) sessions.delete(sid); }

// Balayage periodique des sessions expirees.
setInterval(() => {
  const now = Date.now();
  for (const [sid, s] of sessions) if (now > s.expiresAt) sessions.delete(sid);
}, 10 * 60 * 1000).unref();

function parseCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach((c) => {
    const i = c.indexOf('=');
    if (i > -1) out[c.slice(0, i).trim()] = decodeURIComponent(c.slice(i + 1).trim());
  });
  return out;
}

function wantsJson(req) {
  return (req.headers.accept || '').includes('application/json') ||
         (req.headers['content-type'] || '').includes('application/json');
}

// --- Inscription ----------------------------------------------------------
app.post('/register', async (req, res, next) => {
  const email = (req.body?.email || '').toString().trim();
  const password = (req.body?.password || '').toString();
  try {
    if (!email || password.length < MIN_PASSWORD_LENGTH) {
      return reply(req, res, 400, {
        ok: false,
        error: `email requis, mot de passe >= ${MIN_PASSWORD_LENGTH} caracteres`,
      });
    }
    // bcrypt : hachage lent, avec sel genere automatiquement et inclus au hash.
    const hash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    // On n'insere QUE le hash. Le mot de passe en clair n'est jamais stocke.
    const result = await pool.query(
      'INSERT INTO app_users (email, pass_hash) VALUES ($1, $2) RETURNING id',
      [email, hash]
    );
    // NB : on ne journalise jamais le mot de passe (ni req.body).
    console.log(`[register] nouvel utilisateur id=${result.rows[0].id}`);
    startSession(res, result.rows[0].id);
    return reply(req, res, 201, { ok: true, user: { id: result.rows[0].id, email } }, '/account');
  } catch (err) {
    if (err.code === '23505') { // email deja pris (contrainte unique)
      return reply(req, res, 409, { ok: false, error: 'email deja utilise' });
    }
    next(err);
  }
});

// --- Connexion ------------------------------------------------------------
app.post('/login', async (req, res, next) => {
  const email = (req.body?.email || '').toString().trim();
  const password = (req.body?.password || '').toString();
  const ipKey = 'ip:' + req.ip;
  const emailKey = 'email:' + email.toLowerCase();
  try {
    // Limitation : trop d'echecs par compte OU par IP -> on freine (429).
    if (isBlocked(emailKey, MAX_FAILS_PER_ACCOUNT) || isBlocked(ipKey, MAX_FAILS_PER_IP)) {
      return reply(req, res, 429, { ok: false, error: 'trop de tentatives, reessayez plus tard' });
    }

    // email = PARAMETRE $1 : "' OR '1'='1" reste une simple chaine, pas de bypass.
    const result = await pool.query(
      'SELECT id, email, pass_hash, role FROM app_users WHERE email = $1',
      [email]
    );
    const user = result.rows[0];
    // Si l'e-mail n'existe pas, on compare quand meme contre un hash leurre :
    // meme temps de reponse -> impossible de deviner l'existence du compte.
    const okPass = await bcrypt.compare(password, user ? user.pass_hash : DUMMY_HASH);

    if (!user || !okPass) {
      // Echec : on incremente les compteurs, et on renvoie le MEME message
      // (qu'il s'agisse d'un e-mail inconnu ou d'un mauvais mot de passe).
      recordFail(emailKey);
      recordFail(ipKey);
      return reply(req, res, 401, { ok: false, error: 'identifiants invalides' });
    }

    // --- 2e facteur : si la 2FA est activee, exiger un code TOTP ou de secours.
    const totp = (await pool.query(
      'SELECT secret_enc, enabled FROM user_totp WHERE user_id = $1', [user.id])).rows[0];
    if (totp && totp.enabled) {
      const code = (req.body?.code || '').toString().trim();
      if (!code) {
        return reply(req, res, 401, { ok: false, need2fa: true, error: 'code 2FA requis' });
      }
      const okTotp = verifyTotp(decryptSecret(totp.secret_enc), code);
      const okBackup = okTotp ? false : await consumeBackupCode(user.id, code);
      if (!okTotp && !okBackup) {
        recordFail(emailKey); recordFail(ipKey);
        return reply(req, res, 401, { ok: false, need2fa: true, error: 'code 2FA invalide' });
      }
    }

    resetFails(emailKey); // succes : on remet le compteur du compte a zero
    startSession(res, user.id);
    return reply(req, res, 200,
      { ok: true, user: { id: user.id, email: user.email, role: user.role } }, '/account');
  } catch (err) {
    next(err);
  }
});

// Verifie un code de secours (compare bcrypt sur les codes NON utilises) et,
// s'il correspond, le marque consomme (usage unique). Renvoie true/false.
async function consumeBackupCode(userId, code) {
  const rows = (await pool.query(
    'SELECT id, code_hash FROM backup_codes WHERE user_id = $1 AND used_at IS NULL',
    [userId])).rows;
  for (const row of rows) {
    if (await bcrypt.compare(code, row.code_hash)) {
      await pool.query('UPDATE backup_codes SET used_at = now() WHERE id = $1', [row.id]);
      return true;
    }
  }
  return false;
}

// --- Deconnexion ----------------------------------------------------------
app.post('/logout', (req, res) => {
  // Destruction COTE SERVEUR : la session est supprimee du store...
  destroySession(parseCookies(req).session);
  // ...et le cookie est efface cote navigateur (Max-Age=0).
  res.setHeader('Set-Cookie', 'session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');
  return reply(req, res, 200, { ok: true }, '/account');
});

// --- Qui suis-je (etat de session) ---------------------------------------
app.get('/me', async (req, res, next) => {
  const userId = getSession(parseCookies(req).session)?.userId;
  if (!userId) return res.status(401).json({ ok: false, error: 'non connecte' });
  try {
    const r = await pool.query('SELECT id, email, role FROM app_users WHERE id = $1', [userId]);
    if (!r.rows[0]) return res.status(401).json({ ok: false, error: 'non connecte' });
    res.json({ ok: true, user: r.rows[0] });
  } catch (err) { next(err); }
});

// --- Page compte (formulaires HTML) --------------------------------------
app.get('/account', async (req, res, next) => {
  const userId = getSession(parseCookies(req).session)?.userId;
  const csrf = ensureCsrf(req, res); // jeton CSRF, injecte dans chaque formulaire
  const hidden = `<input type="hidden" name="_csrf" value="${csrf}">`;
  try {
    let who = null;
    if (userId) {
      const r = await pool.query('SELECT email FROM app_users WHERE id = $1', [userId]);
      who = r.rows[0]?.email || null;
    }
    const body = who
      ? `<p>Connecte en <strong>${escapeHtml(who)}</strong>.</p>
         <p><a href="/2fa/setup">Activer la double authentification (2FA)</a></p>
         <form method="post" action="/logout">${hidden}<button>Se deconnecter</button></form>`
      : `<h2>Inscription</h2>
         <form method="post" action="/register">${hidden}
           <input name="email" type="email" placeholder="email" required>
           <input name="password" type="password" placeholder="mot de passe (>= 10)" required>
           <button>S'inscrire</button>
         </form>
         <h2>Connexion</h2>
         <form method="post" action="/login">${hidden}
           <input name="email" type="email" placeholder="email" required>
           <input name="password" type="password" placeholder="mot de passe" required>
           <button>Se connecter</button>
         </form>`;
    res.type('html').send(`<!doctype html>
<html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Compte - Rempart</title>
<style>body{font:16px system-ui,sans-serif;background:#0f1222;color:#e8e8f0;
margin:0;padding:2rem}a{color:#ff9a62}input{display:block;margin:.3rem 0;padding:.4rem}
form{margin:.5rem 0 1.5rem}</style></head>
<body><p><a href="/">&larr; Accueil</a></p><h1>Compte</h1>${body}</body></html>`);
  } catch (err) { next(err); }
});

// ========================================================================
//  CONTROLE D'ACCES PAR ROLE (cote serveur)
//  Deux roles : 'user' (defaut) et 'admin'.
//  Tout ce qui est sous /admin est REFUSE PAR DEFAUT : la garde s'applique
//  au prefixe entier, donc une nouvelle route /admin/... est fermee tant
//  qu'on ne l'ouvre pas explicitement a un admin.
// ========================================================================

// Charge l'utilisateur courant (id, email, role) depuis la session serveur.
async function loadUser(req) {
  const s = getSession(parseCookies(req).session);
  if (!s) return null;
  const r = await pool.query(
    'SELECT id, email, role FROM app_users WHERE id = $1', [s.userId]);
  return r.rows[0] || null;
}

// GARDE : exige une session valide ET le role admin. C'EST ICI le controle.
// Montee sur le prefixe '/admin' -> couvre toutes les routes admin, meme
// futures (refus par defaut).
app.use('/admin', async (req, res, next) => {
  try {
    const user = await loadUser(req);
    if (!user) {
      return res.status(401).json({ ok: false, error: 'authentification requise' });
    }
    req.user = user; // attache tot : le journal sait qui a ete refuse ou a agi
    if (user.role !== 'admin') {
      // Un simple utilisateur est REFUSE par le serveur (403), pas juste masque.
      return res.status(403).json({ ok: false, error: 'acces refuse : role admin requis' });
    }
    next();
  } catch (err) { next(err); }
});

// Page admin (atteinte uniquement si la garde ci-dessus a laisse passer).
app.get('/admin', (req, res) => {
  res.json({ ok: true, section: 'admin', vous: req.user.email, role: req.user.role });
});

// Route admin : liste des utilisateurs (donnee sensible, reservee aux admins).
app.get('/admin/users', async (req, res, next) => {
  try {
    const r = await pool.query('SELECT id, email, role FROM app_users ORDER BY id');
    res.json({ ok: true, users: r.rows });
  } catch (err) { next(err); }
});

// ========================================================================
//  RESSOURCES PAR UTILISATEUR (anti-IDOR) : chaque note appartient a un user.
//  Toute lecture / modification verifie le proprietaire cote serveur.
// ========================================================================

// Creation : SEUL le champ "text" est accepte (pas de mass assignment).
// Le proprietaire est l'utilisateur AUTHENTIFIE, jamais une valeur du body.
app.post('/notes', async (req, res, next) => {
  try {
    const user = await loadUser(req);
    if (!user) return res.status(401).json({ ok: false, error: 'authentification requise' });
    const text = (req.body?.text || '').toString();
    if (!text) return res.status(400).json({ ok: false, error: 'text requis' });
    // On n'utilise QUE text + user.id. Tout autre champ du body (user_id, id,
    // role...) est IGNORE : impossible de s'attribuer la note d'un autre.
    const r = await pool.query(
      'INSERT INTO notes (user_id, text) VALUES ($1, $2) RETURNING id, user_id, text',
      [user.id, text]
    );
    res.status(201).json({ ok: true, note: r.rows[0] });
  } catch (err) { next(err); }
});

// Liste : uniquement SES notes.
app.get('/notes', async (req, res, next) => {
  try {
    const user = await loadUser(req);
    if (!user) return res.status(401).json({ ok: false, error: 'authentification requise' });
    const r = await pool.query(
      'SELECT id, user_id, text FROM notes WHERE user_id = $1 ORDER BY id', [user.id]);
    res.json({ ok: true, notes: r.rows });
  } catch (err) { next(err); }
});

// Lecture d'une note : verifie le PROPRIETAIRE.
app.get('/notes/:id', async (req, res, next) => {
  try {
    const user = await loadUser(req);
    if (!user) return res.status(401).json({ ok: false, error: 'authentification requise' });
    if (!/^\d+$/.test(req.params.id)) return res.status(404).json({ ok: false, error: 'introuvable' });
    const r = await pool.query('SELECT id, user_id, text FROM notes WHERE id = $1', [req.params.id]);
    const note = r.rows[0];
    if (!note) return res.status(404).json({ ok: false, error: 'introuvable' });
    // >>> LA LIGNE QUI VERIFIE LE PROPRIETAIRE <<<
    if (note.user_id !== user.id) {
      return res.status(403).json({ ok: false, error: 'acces refuse : ce n est pas votre ressource' });
    }
    res.json({ ok: true, note });
  } catch (err) { next(err); }
});

// Modification : verifie le proprietaire DANS la requete (WHERE user_id = ...),
// et n'ecrit QUE "text" (pas de mass assignment).
app.put('/notes/:id', async (req, res, next) => {
  try {
    const user = await loadUser(req);
    if (!user) return res.status(401).json({ ok: false, error: 'authentification requise' });
    if (!/^\d+$/.test(req.params.id)) return res.status(404).json({ ok: false, error: 'introuvable' });
    const text = (req.body?.text || '').toString();
    if (!text) return res.status(400).json({ ok: false, error: 'text requis' });
    const r = await pool.query(
      'UPDATE notes SET text = $1 WHERE id = $2 AND user_id = $3 RETURNING id, user_id, text',
      [text, req.params.id, user.id]
    );
    // 0 ligne = la note n'existe pas OU n'appartient pas a l'utilisateur.
    if (r.rowCount === 0) {
      return res.status(403).json({ ok: false, error: 'acces refuse : ce n est pas votre ressource' });
    }
    res.json({ ok: true, note: r.rows[0] });
  } catch (err) { next(err); }
});

// ========================================================================
//  2FA TOTP : activation par QR code, confirmee par un premier code.
// ========================================================================

// Construit la page d'activation 2FA (QR + formulaire de confirmation protege CSRF).
async function totpSetupPage(user, secretB32, csrf) {
  const label = encodeURIComponent(`Rempart:${user.email}`);
  const otpauth = `otpauth://totp/${label}?secret=${secretB32}&issuer=Rempart&period=30&digits=6`;
  const qr = await QRCode.toDataURL(otpauth);
  return `<!doctype html>
<html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Activer la 2FA - Rempart</title>
<style>body{font:16px system-ui,sans-serif;background:#0f1222;color:#e8e8f0;
margin:0;padding:2rem}a{color:#ff9a62}code{background:#1b2040;padding:.1rem .3rem;border-radius:4px}
input{padding:.4rem;margin:.3rem 0}</style></head>
<body>
  <p><a href="/account">&larr; Compte</a></p>
  <h1>Activer la double authentification</h1>
  <p>1. Scanne ce QR code avec ton application d'authentification :</p>
  <img src="${qr}" alt="QR code TOTP" width="200" height="200">
  <p>Ou saisis la cle manuellement : <code>${escapeHtml(secretB32)}</code></p>
  <p>2. Entre le code affiche par l'application pour confirmer :</p>
  <form method="post" action="/2fa/confirm">
    <input type="hidden" name="_csrf" value="${csrf}">
    <input name="code" inputmode="numeric" placeholder="123456" required>
    <button>Confirmer</button>
  </form>
</body></html>`;
}

// Petite page HTML (etats "deja active" / "demarrer l'activation").
function totpSimplePage(title, bodyHtml) {
  return `<!doctype html>
<html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)} - Rempart</title>
<style>body{font:16px system-ui,sans-serif;background:#0f1222;color:#e8e8f0;
margin:0;padding:2rem}a{color:#ff9a62}button{padding:.4rem .8rem}</style></head>
<body><p><a href="/account">&larr; Compte</a></p>${bodyHtml}</body></html>`;
}

// GET /2fa/setup : page SURE, en LECTURE SEULE. N'ecrit RIEN et ne touche jamais un
// facteur actif. Un GET doit etre sans effet de bord : un site tiers ne peut donc plus
// desactiver/remplacer la 2FA en faisant naviguer la victime ici (correctif audit C1).
app.get('/2fa/setup', async (req, res, next) => {
  try {
    const user = await loadUser(req);
    if (!user) return res.redirect(303, '/account');
    const csrf = ensureCsrf(req, res);
    const row = (await pool.query(
      'SELECT secret_enc, enabled FROM user_totp WHERE user_id = $1', [user.id])).rows[0];

    // Deja active : on ne regenere RIEN (un GET ne doit jamais desactiver la 2FA).
    if (row && row.enabled) {
      return res.type('html').send(totpSimplePage('2FA active',
        '<h1>Double authentification active</h1><p>La 2FA est deja activee sur ce compte.</p>'));
    }
    // Activation deja commencee : reafficher le QR du secret EXISTANT (pas de nouveau secret).
    if (row && !row.enabled) {
      return res.type('html').send(await totpSetupPage(user, decryptSecret(row.secret_enc), csrf));
    }
    // Aucun secret : proposer de DEMARRER l'activation via un POST protege par CSRF.
    return res.type('html').send(totpSimplePage('Activer la 2FA',
      `<h1>Activer la double authentification</h1>
       <p>Genere un secret, puis scanne le QR code.</p>
       <form method="post" action="/2fa/setup">
         <input type="hidden" name="_csrf" value="${csrf}">
         <button>Demarrer l'activation</button>
       </form>`));
  } catch (err) { next(err); }
});

// POST /2fa/setup : DEMARRE / REGENERE le secret en attente. Methode MODIFIANTE -> passe
// par le controle CSRF (double-submit). Refuse si la 2FA est deja active : on ne remplace
// jamais un facteur actif sans desactivation explicite.
app.post('/2fa/setup', async (req, res, next) => {
  try {
    const user = await loadUser(req);
    if (!user) return res.status(401).json({ ok: false, error: 'authentification requise' });
    const existing = (await pool.query(
      'SELECT enabled FROM user_totp WHERE user_id = $1', [user.id])).rows[0];
    if (existing && existing.enabled) {
      return res.status(409).json({ ok: false, error: '2FA deja active' });
    }
    // Nouveau secret aleatoire (20 octets) -> base32, stocke CHIFFRE, enabled=false.
    const secretB32 = base32Encode(crypto.randomBytes(20));
    await pool.query(
      `INSERT INTO user_totp (user_id, secret_enc, enabled) VALUES ($1, $2, false)
       ON CONFLICT (user_id) DO UPDATE SET secret_enc = $2, enabled = false`,
      [user.id, encryptSecret(secretB32)]
    );
    const csrf = ensureCsrf(req, res);
    res.type('html').send(await totpSetupPage(user, secretB32, csrf));
  } catch (err) { next(err); }
});

// Confirmation : verifie le premier code, active la 2FA, genere les codes de secours.
app.post('/2fa/confirm', async (req, res, next) => {
  try {
    const user = await loadUser(req);
    if (!user) return res.status(401).json({ ok: false, error: 'authentification requise' });
    const code = (req.body?.code || '').toString();

    const row = (await pool.query(
      'SELECT secret_enc FROM user_totp WHERE user_id = $1', [user.id])).rows[0];
    if (!row) return res.status(400).json({ ok: false, error: 'aucune activation en cours' });

    const secretB32 = decryptSecret(row.secret_enc);
    if (!verifyTotp(secretB32, code)) {
      return res.status(400).json({ ok: false, error: 'code invalide' });
    }

    // Codes de secours : generes une fois, HACHES (bcrypt) en base, montres ici.
    const codes = Array.from({ length: 8 }, () => crypto.randomBytes(5).toString('hex'));
    const hashes = await Promise.all(codes.map((c) => bcrypt.hash(c, BCRYPT_ROUNDS)));

    // FERME EN CAS DE PANNE : activer la 2FA, supprimer les anciens codes et
    // inserer les nouveaux doivent reussir ENSEMBLE. Une transaction garantit que
    // si une seule etape plante, TOUT est annule (ROLLBACK) et on refuse.
    // (Avant : un .catch(() => {}) avalait l'echec du DELETE -> les anciens codes
    // survivaient a cote des nouveaux. C'etait un "echoue ouvert".)
    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query('UPDATE user_totp SET enabled = true WHERE user_id = $1', [user.id]);
      await client.query('DELETE FROM backup_codes WHERE user_id = $1', [user.id]);
      for (const h of hashes) {
        await client.query('INSERT INTO backup_codes (user_id, code_hash) VALUES ($1, $2)', [user.id, h]);
      }
      await client.query('COMMIT');
    } catch (txErr) {
      await client.query('ROLLBACK').catch(() => {});
      throw txErr; // -> catch du handler -> refus generique ; rien n'est a moitie fait
    } finally {
      client.release();
    }

    res.json({ ok: true, enabled: true, backup_codes: codes,
      note: 'Garde ces codes de secours en lieu sur : ils ne seront plus jamais affiches.' });
  } catch (err) { next(err); }
});

// Cree une session serveur et pose le cookie durci.
//   HttpOnly  : inaccessible au JavaScript (anti-vol par XSS)
//   SameSite=Lax : pas envoye sur les requetes cross-site (anti-CSRF)
//   Secure    : (prod HTTPS) envoye uniquement sur une connexion chiffree
//   Max-Age   : expiration cote navigateur, alignee sur le TTL serveur
function startSession(res, userId) {
  const sid = createSession(userId);
  const attrs = [
    `session=${sid}`, 'HttpOnly', 'SameSite=Lax', 'Path=/',
    `Max-Age=${SESSION_TTL_MS / 1000}`,
  ];
  if (COOKIE_SECURE) attrs.push('Secure');
  res.setHeader('Set-Cookie', attrs.join('; '));
}

// Repond en JSON (API) ou par une redirection (formulaire HTML).
function reply(req, res, status, json, redirectTo) {
  if (wantsJson(req) || !redirectTo) return res.status(status).json(json);
  return res.redirect(303, redirectTo);
}

// Cree l'utilisateur de demo au demarrage (hash bcrypt calcule a l'execution).
async function ensureDemoUser() {
  const hash = await bcrypt.hash('Demo#1234', BCRYPT_ROUNDS);
  await pool.query(
    `INSERT INTO app_users (email, pass_hash, role) VALUES ($1, $2, 'admin')
     ON CONFLICT (email) DO NOTHING`,
    ['demo@rempart.local', hash]
  );
  console.log('[init] utilisateur de demo pret (demo@rempart.local)');
}

// 404 : page generique, pas de details sur ce qui existe ou non.
app.use((req, res) => {
  respondError(req, res, 404, 'Page introuvable.');
});

// Gestionnaire d'erreur GLOBAL (doit avoir 4 arguments).
// Le DETAIL (message + pile) est journalise cote serveur ; l'utilisateur ne
// recoit qu'un message neutre et une reference pour le support.
app.use((err, req, res, next) => {
  const errorId = crypto.randomBytes(6).toString('hex');
  // -> va dans les journaux du serveur, PAS dans la reponse.
  console.error(`[error ${errorId}]`, err.stack || err);

  if (res.headersSent) return next(err);
  const status = err.status || err.statusCode || 500;
  const safeStatus = status >= 400 && status < 500 ? status : 500;
  // Hors dev, message strictement generique. En dev seulement, on aide le
  // developpeur avec le message (jamais la pile) dans la reponse.
  const message = isDev
    ? `Une erreur est survenue : ${err.message}`
    : 'Une erreur est survenue. Reessayez plus tard.';
  respondError(req, res, safeStatus, message, errorId);
});

app.listen(port, () => {
  console.log(`Rempart app en ecoute sur http://localhost:${port}`);
  ensureDemoUser().catch((e) => console.error('[init] demo user:', e.message));
});
