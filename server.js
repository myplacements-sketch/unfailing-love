const express = require('express');
const cookieParser = require('cookie-parser');
const crypto = require('crypto');
const { createClient } = require('@libsql/client');
const app = express();

app.use(express.json());
app.use(cookieParser());

// Security headers
app.use((req, res, next) => {
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  next();
});

const APP_PIN = process.env.APP_PIN;
const SESSION_SECRET = process.env.SESSION_SECRET;
const TURSO_URL = process.env.TURSO_URL;
const TURSO_TOKEN = process.env.TURSO_TOKEN;

if (!APP_PIN || !SESSION_SECRET || !TURSO_URL || !TURSO_TOKEN) {
  console.error('Missing required environment variables: APP_PIN, SESSION_SECRET, TURSO_URL, TURSO_TOKEN');
  process.exit(1);
}

const db = createClient({ url: TURSO_URL, authToken: TURSO_TOKEN });
const DEFAULT_STATE = { bookings: [], invCounter: 1, customItems: {}, config: {}, invh: [], enquiries: [] };

function signSession(value) {
  return crypto.createHmac('sha256', SESSION_SECRET).update(value).digest('hex');
}
function makeSessionToken() {
  const expires = Date.now() + 8 * 60 * 60 * 1000;
  const payload = `authenticated.${expires}`;
  return `${payload}.${signSession(payload)}`;
}
function validSessionToken(token) {
  if (!token || typeof token !== 'string') return false;
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== 'authenticated') return false;
  const payload = `${parts[0]}.${parts[1]}`;
  const expected = signSession(payload);
  const a = Buffer.from(parts[2]);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;
  const expires = Number(parts[1]);
  return Number.isFinite(expires) && expires > Date.now();
}
function isAuthenticated(req) {
  return validSessionToken(req.cookies.ul_session);
}

async function ensureStateTable() {
  await db.execute(`CREATE TABLE IF NOT EXISTS ul_app_state (id TEXT PRIMARY KEY, data TEXT NOT NULL, updated_at TEXT NOT NULL)`);
  const row = await db.execute({ sql: 'SELECT data FROM ul_app_state WHERE id = ?', args: ['main'] });
  if (!row.rows.length) {
    await db.execute({ sql: 'INSERT INTO ul_app_state (id, data, updated_at) VALUES (?, ?, ?)', args: ['main', JSON.stringify(DEFAULT_STATE), new Date().toISOString()] });
  }
}

const loginAttempts = new Map();
function loginKey(req) { return req.ip || req.socket.remoteAddress || 'unknown'; }
function rateLimited(req) {
  const key = loginKey(req);
  const now = Date.now();
  let entry = loginAttempts.get(key);
  if (!entry || now - entry.first > 15 * 60 * 1000) { entry = { first: now, count: 0, blockedUntil: 0 }; loginAttempts.set(key, entry); }
  return entry.blockedUntil > now;
}
function recordFailedLogin(req) {
  const key = loginKey(req); const now = Date.now();
  let entry = loginAttempts.get(key) || { first: now, count: 0, blockedUntil: 0 };
  entry.count += 1;
  if (entry.count >= 8) entry.blockedUntil = now + 15 * 60 * 1000;
  loginAttempts.set(key, entry);
}
function clearFailedLogins(req) { loginAttempts.delete(loginKey(req)); }

const APP_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">
<title>Unfailing Love Events — Event Manager</title>
<style>
@import url('https://fonts.googleapis.com/css2?family=Cormorant+Garamond:ital,wght@0,400;0,600;0,700;1,400;1,600&family=Jost:wght@300;400;500;600;700&display=swap');
:root{
  --pk:#C8907E;--pk2:#C8907E;--pk3:#C8907E;--pk-light:#F5EBE8;--pk-mid:#E8CECA;
  --tq:#C8907E;--tq2:#C8907E;--tq3:#C8907E;--tq-light:#F5EBE8;--tq-mid:#E8CECA;
  --green:#16a34a;--green-light:#dcfce7;
  --red:#dc2626;--red-light:#fee2e2;
  --yellow:#d97706;--yellow-light:#fef9c4;
  --blue:#1a6eb5;--blue-light:#e8f2fb;
  --gray:#8C7670;--gray-light:#FAF5F2;--gray-mid:#EDE0DB;
  --dark:#2E1E1A;--white:#ffffff;
  --radius:14px;--shadow:0 2px 14px rgba(0,0,0,0.09);--shadow-lg:0 6px 24px rgba(0,0,0,0.14);
  --font-serif:'Cormorant Garamond',Georgia,serif;
  --font-sans:'Jost',sans-serif;
}
*{box-sizing:border-box;margin:0;padding:0;-webkit-tap-highlight-color:transparent;}
body{font-family:var(--font-sans);background:#FAF5F2;color:var(--dark);min-height:100vh;padding-bottom:20px;}

/* ── LOGIN ── */
#login-screen{position:fixed;inset:0;z-index:1000;background:linear-gradient(160deg,#120A08 0%,#251210 45%,#120E0C 100%);display:flex;flex-direction:column;align-items:center;justify-content:center;padding:20px;}
#login-screen.hidden{display:none;}
.login-brand-wrap{text-align:center;margin-bottom:36px;}
.login-shells{font-size:28px;letter-spacing:4px;margin-bottom:2px;opacity:0.85;}
.login-brand{font-family:var(--font-serif);font-size:30px;font-weight:600;color:#fff;letter-spacing:2px;line-height:1.1;}
.login-brand-tag{font-size:11px;color:rgba(255,255,255,0.4);letter-spacing:3px;text-transform:uppercase;margin-top:4px;}
.pin-area{width:100%;max-width:280px;}
.pin-label{font-size:11px;font-weight:600;color:rgba(255,255,255,0.5);text-align:center;margin-bottom:12px;text-transform:uppercase;letter-spacing:2px;}
.pin-dots{display:flex;justify-content:center;gap:14px;margin-bottom:22px;}
.pin-dot{width:15px;height:15px;border-radius:50%;background:rgba(255,255,255,0.15);border:2px solid rgba(255,255,255,0.25);transition:all 0.15s;}
.pin-dot.filled{background:var(--pk);border-color:var(--pk);}
.pin-pad{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;}
.pin-btn{background:rgba(255,255,255,0.08);border:1px solid rgba(255,255,255,0.12);border-radius:50%;width:66px;height:66px;font-family:var(--font-sans);font-size:22px;font-weight:600;color:#fff;cursor:pointer;transition:all 0.1s;margin:0 auto;display:flex;align-items:center;justify-content:center;}
.pin-btn:active{background:rgba(200,144,126,0.30);transform:scale(0.93);}
.pin-error{color:#ff9fc5;font-size:12px;text-align:center;margin-top:10px;min-height:20px;font-weight:600;}
.login-footer{position:absolute;bottom:20px;font-size:10px;color:rgba(255,255,255,0.2);font-family:var(--font-serif);font-style:italic;}

/* ── NAV ── */
.nav{background:linear-gradient(135deg,var(--pk3),var(--pk2));padding:0;position:sticky;top:0;z-index:100;box-shadow:0 2px 10px rgba(122,80,96,0.20);}
.nav-top{display:flex;align-items:center;justify-content:space-between;padding:10px 14px 8px;}
.nav-title{color:#fff;font-family:var(--font-serif);font-weight:600;font-size:18px;font-style:italic;letter-spacing:0.5px;}
.nav-title .shells{font-family:initial;font-style:normal;font-size:14px;letter-spacing:3px;}
.nav-user{background:rgba(0,0,0,0.15);border-radius:20px;padding:4px 10px 4px 6px;display:flex;align-items:center;gap:6px;cursor:pointer;}
.nav-user-name{font-size:11px;font-weight:600;color:#fff;}
.nav-tabs{display:flex;overflow-x:auto;scrollbar-width:none;border-top:1px solid rgba(255,255,255,0.18);}
.nav-tabs::-webkit-scrollbar{display:none;}
.tab{flex:1;min-width:60px;padding:8px 4px 7px;text-align:center;font-size:10px;font-weight:600;color:rgba(255,255,255,0.6);cursor:pointer;border-bottom:3px solid transparent;white-space:nowrap;transition:all 0.2s;font-family:var(--font-sans);}
.tab.active{color:#fff;border-bottom-color:var(--tq);}
.tab span{display:block;font-size:15px;margin-bottom:2px;}

/* ── PAGES ── */
.page{display:none;padding:14px;max-width:620px;margin:0 auto;}
.page.active{display:block;}
.card{background:#FDF8F5;border-radius:var(--radius);box-shadow:var(--shadow);padding:14px;margin-bottom:12px;}
.page-title{font-family:var(--font-serif);font-weight:600;font-size:20px;margin-bottom:12px;color:var(--pk2);font-style:italic;}

/* ── BUTTONS ── */
.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;padding:9px 16px;border-radius:10px;border:none;font-weight:600;font-size:13px;cursor:pointer;transition:all 0.15s;font-family:var(--font-sans);}
.btn:active{opacity:0.85;transform:scale(0.97);}
.btn-pk{background:var(--pk);color:#fff;}
.btn-tq{background:var(--tq);color:#fff;}
.btn-sm{padding:6px 12px;font-size:12px;border-radius:8px;}
.btn-xs{padding:4px 9px;font-size:11px;border-radius:7px;}
.btn-ghost{background:var(--gray-light);color:var(--dark);}
.btn-red{background:var(--red-light);color:var(--red);}
.btn-green{background:var(--green-light);color:var(--green);border:1.5px solid #16a34a40;}
.btn-blue{background:var(--blue-light);color:var(--blue);}
.btn-yellow{background:var(--yellow-light);color:var(--yellow);}
.btn-wa{background:#25d366;color:#fff;}
.btn-pk-light{background:var(--pk-light);color:var(--pk2);border:1.5px solid var(--pk-mid);}
.btn-tq-light{background:var(--tq-light);color:var(--tq3);border:1.5px solid var(--tq-mid);}
.btn-nav-orange{background:#ff6f00;color:#fff;}
.btn-dgreen{background:#2e7d32;color:#fff;}
.btn-dblue{background:#1565c0;color:#fff;}

/* ── FORMS ── */
.form-group{margin-bottom:12px;}
label{display:block;font-size:11px;font-weight:700;color:var(--gray);margin-bottom:4px;text-transform:uppercase;letter-spacing:0.5px;}
input,select,textarea{width:100%;padding:10px 12px;border:1.5px solid var(--gray-mid);border-radius:9px;font-size:14px;font-family:var(--font-sans);background:#fff;color:var(--dark);outline:none;transition:border 0.15s;}
input:focus,select:focus,textarea:focus{border-color:var(--pk);}
textarea{resize:vertical;min-height:60px;}

/* ── BADGES ── */
.badge{display:inline-block;padding:3px 9px;border-radius:20px;font-size:11px;font-weight:700;}
.badge-confirmed{background:var(--green-light);color:var(--green);}
.badge-pending{background:var(--yellow-light);color:var(--yellow);}
.badge-collection{background:var(--tq-light);color:var(--tq3);}
.badge-delivery{background:var(--blue-light);color:var(--blue);}
.badge-cancelled{background:var(--red-light);color:var(--red);}
.badge-done{background:#e3f2fd;color:#1565c0;}

/* ── BOOKING CARDS ── */
.book-card{background:#fff;border-radius:var(--radius);box-shadow:var(--shadow);padding:12px;margin-bottom:10px;border-left:4px solid var(--gray-mid);transition:transform 0.1s;}
.book-card:active{transform:scale(0.99);}
.book-card.confirmed{border-left-color:var(--green);}
.book-card.pending{border-left-color:var(--yellow);}
.book-card.collection{border-left-color:var(--tq);}
.book-card.delivery{border-left-color:var(--blue);}
.book-card.cancelled{border-left-color:var(--red);opacity:0.7;}
.book-card.done{border-left-color:#1565c0;}
.book-name{font-weight:700;font-size:15px;}
.book-meta{font-size:12px;color:var(--gray);margin-top:4px;}
.book-actions{display:flex;gap:6px;margin-top:10px;flex-wrap:wrap;}

/* ── STATS ── */
.stats-grid{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:12px;}
.stat-card{background:#fff;border-radius:var(--radius);box-shadow:var(--shadow);padding:14px;text-align:center;}
.stat-num{font-size:28px;font-weight:900;color:var(--pk);line-height:1;}
.stat-label{font-size:11px;color:var(--gray);font-weight:600;margin-top:2px;}

/* ── CALENDAR ── */
.cal-grid{display:grid;grid-template-columns:repeat(7,1fr);gap:3px;}
.cal-day-hdr{text-align:center;font-size:10px;font-weight:700;color:var(--gray);padding:4px 0;}
.cal-day{min-height:40px;border-radius:9px;padding:4px;cursor:pointer;background:#fff;border:1.5px solid transparent;position:relative;}
.cal-day:hover{border-color:var(--pk);}
.cal-day.today{border-color:var(--pk2);background:var(--pk-light);}
.cal-day.has-booking{background:var(--pk-light);}
.cal-day-num{font-size:12px;font-weight:700;}
.cal-count{font-size:8px;font-weight:900;background:var(--pk);color:#fff;border-radius:8px;padding:0 3px;position:absolute;top:2px;right:2px;line-height:1.5;}
.cal-empty{min-height:40px;}

/* ── DELIVERY ── */
.wk-day-header{display:flex;align-items:center;gap:8px;padding:10px 14px;background:linear-gradient(135deg,#3D5040,#5E7055);color:#fff;border-radius:var(--radius) var(--radius) 0 0;font-weight:700;font-size:14px;}
.wk-day-count{background:rgba(255,255,255,0.25);padding:2px 8px;border-radius:12px;font-size:11px;margin-left:auto;}
.wk-day-body{background:#fff;border-radius:0 0 14px 14px;padding:10px;margin-bottom:12px;box-shadow:var(--shadow);}
.time-grid{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:8px;}
.time-lbl{font-size:10px;font-weight:700;text-transform:uppercase;color:var(--gray);margin-bottom:3px;}
.deliv-tag{display:inline-block;padding:2px 8px;border-radius:10px;font-size:10px;font-weight:800;}

/* ── INVENTORY DROPDOWNS ── */
.inv-category{background:#fff;border-radius:var(--radius);box-shadow:var(--shadow);margin-bottom:10px;overflow:hidden;}
.inv-cat-header{display:flex;align-items:center;justify-content:space-between;padding:12px 14px;cursor:pointer;background:linear-gradient(135deg,var(--pk-light),var(--tq-light));border-bottom:1px solid var(--gray-mid);}
.inv-cat-title{font-weight:700;font-size:14px;color:var(--pk2);}
.inv-cat-body{padding:10px 14px;display:none;}
.inv-cat-body.open{display:block;}
.inv-item-row{display:flex;align-items:center;justify-content:space-between;padding:8px 0;border-bottom:1px solid var(--gray-light);}
.inv-item-row:last-child{border-bottom:none;}
.inv-item-name{font-size:13px;font-weight:500;color:var(--dark);}
.inv-item-check{width:20px;height:20px;accent-color:var(--pk);cursor:pointer;}

/* ── MISC ── */
.search-wrap{position:relative;margin-bottom:12px;}
.search-wrap input{padding-left:36px;}
.search-icon{position:absolute;left:12px;top:50%;transform:translateY(-50%);color:var(--gray);}
.filter-row{display:flex;gap:6px;overflow-x:auto;padding-bottom:6px;margin-bottom:10px;scrollbar-width:none;}
.filter-row::-webkit-scrollbar{display:none;}
.filter-chip{padding:5px 12px;border-radius:20px;border:1.5px solid var(--gray-mid);background:#fff;font-size:11px;font-weight:700;cursor:pointer;white-space:nowrap;transition:all 0.15s;}
.filter-chip.active{background:var(--pk);color:#fff;border-color:var(--pk);}
.upcoming-item{display:flex;gap:10px;padding:10px 0;border-bottom:1px solid var(--gray-mid);}
.upcoming-item:last-child{border-bottom:none;}
.upcoming-date{background:var(--pk);color:#fff;border-radius:8px;padding:6px 8px;text-align:center;min-width:44px;}
.upcoming-date-day{font-size:18px;font-weight:900;line-height:1;}
.upcoming-date-mo{font-size:10px;font-weight:700;}
.empty{text-align:center;padding:40px 20px;color:var(--gray);}
.empty-icon{font-size:48px;margin-bottom:12px;}
.section-title{font-size:11px;font-weight:800;color:var(--gray);text-transform:uppercase;letter-spacing:0.5px;margin-bottom:8px;}
.date-range{display:flex;gap:8px;margin-bottom:10px;}
.date-range input{flex:1;}
.smart-area{background:var(--pk-light);border-radius:10px;padding:12px;margin-bottom:14px;border:1px solid var(--pk-mid);}
.smart-area label{color:var(--pk2);}

/* ── NOTE CHECKS ── */
.note-check-label{display:flex;align-items:center;gap:8px;margin-bottom:6px;text-transform:none;font-size:13px;color:var(--dark);letter-spacing:0;font-weight:400;cursor:pointer;}
.note-check-label input{width:18px;height:18px;accent-color:var(--pk);flex-shrink:0;}
.note-group-title{font-size:11px;font-weight:700;color:var(--gray);text-transform:uppercase;letter-spacing:0.5px;margin:12px 0 8px;}

/* ── INVOICE ── */
.inv-header{display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:16px;padding-bottom:14px;border-bottom:3px solid var(--pk);}
.inv-logo{font-family:var(--font-serif);font-size:20px;font-weight:600;color:var(--pk2);font-style:italic;}
.inv-section{margin-bottom:14px;}
.inv-section-title{font-size:10px;font-weight:700;color:var(--gray);text-transform:uppercase;letter-spacing:1px;margin-bottom:6px;}
.inv-row{display:flex;justify-content:space-between;padding:7px 0;border-bottom:1px solid var(--gray-light);font-size:13px;}
.inv-row:last-child{border-bottom:none;}
.inv-total-box{background:var(--pk);color:#fff;border-radius:10px;padding:12px 16px;display:flex;justify-content:space-between;align-items:center;margin-top:8px;}
.inv-balance-box{background:var(--green-light);color:var(--green);border-radius:10px;padding:12px 16px;display:flex;justify-content:space-between;align-items:center;margin-top:6px;}
.inv-footer{margin-top:16px;padding-top:12px;border-top:1px solid var(--gray-mid);font-size:11px;color:var(--gray);text-align:center;line-height:1.6;}
.tc-section{margin-top:16px;padding-top:14px;border-top:2px solid var(--pk-mid);font-size:10.5px;color:#444;line-height:1.7;}
.tc-title{font-family:var(--font-serif);font-size:13px;font-weight:600;color:var(--pk2);margin-bottom:8px;text-align:center;font-style:italic;}
.tc-heading{font-weight:700;font-size:10.5px;color:var(--dark);margin:8px 0 3px;text-transform:uppercase;letter-spacing:0.5px;}

/* ── MODAL ── */
.modal-bg{display:none;position:fixed;inset:0;background:rgba(0,0,0,0.55);z-index:200;align-items:flex-end;}
.modal-bg.open{display:flex;}
.modal{background:#FDF8F5;border-radius:18px 18px 0 0;width:100%;max-height:93vh;overflow-y:auto;padding:18px 16px 32px;animation:slideUp 0.25s ease;}
.modal-handle{width:40px;height:4px;background:#ddd;border-radius:2px;margin:0 auto 16px;}
.modal-title{font-family:var(--font-serif);font-weight:600;font-size:20px;margin-bottom:14px;color:var(--pk2);font-style:italic;}
@keyframes slideUp{from{transform:translateY(100%);}to{transform:translateY(0);}}

/* ── INV MODAL TABS ── */
.inv-modal-tabs{display:flex;border-bottom:2px solid var(--gray-mid);margin-bottom:14px;gap:0;}
.inv-modal-tab{flex:1;padding:8px 4px;text-align:center;font-size:12px;font-weight:700;color:var(--gray);cursor:pointer;border-bottom:3px solid transparent;margin-bottom:-2px;transition:all 0.15s;}
.inv-modal-tab.active{color:var(--pk2);border-bottom-color:var(--pk2);}

/* ── SETUP ── */
.setup-section{border-bottom:1px solid var(--gray-mid);padding-bottom:14px;margin-bottom:14px;}
.setup-section:last-child{border-bottom:none;}

/* ── HISTORY ── */
.inv-hist-item{display:flex;align-items:center;justify-content:space-between;padding:10px 0;border-bottom:1px solid var(--gray-mid);}
.inv-hist-item:last-child{border-bottom:none;}
.inv-hist-num{font-weight:800;font-size:13px;}
.inv-hist-meta{font-size:11px;color:var(--gray);margin-top:2px;}
.inv-hist-badge{padding:2px 8px;border-radius:20px;font-size:10px;font-weight:800;}
.inv-hist-invoice{background:var(--pk-light);color:var(--pk2);}
.inv-hist-quote{background:var(--blue-light);color:var(--blue);}

/* ── INVENTORY MULTI-SELECT in booking ── */
.inv-select-cat{background:var(--gray-light);border-radius:10px;margin-bottom:8px;overflow:hidden;}
.inv-select-header{display:flex;align-items:center;justify-content:space-between;padding:9px 12px;cursor:pointer;background:linear-gradient(90deg,var(--pk-light),var(--tq-light));}
.inv-select-title{font-size:12px;font-weight:700;color:var(--pk2);}
.inv-select-count{font-size:10px;color:var(--pk);font-weight:700;}
.inv-select-body{display:none;padding:8px 12px;}
.inv-select-body.open{display:block;}
.inv-select-row{display:flex;align-items:center;gap:8px;padding:6px 0;border-bottom:1px solid var(--gray-mid);}
.inv-select-row:last-child{border-bottom:none;}
.inv-select-row input[type=checkbox]{width:17px;height:17px;accent-color:var(--pk);flex-shrink:0;}
.inv-select-label{font-size:13px;flex:1;}
.inv-edit-btn{padding:3px 8px;border-radius:6px;border:1.5px solid var(--pk-mid);background:#fff;font-size:10px;font-weight:700;color:var(--pk2);cursor:pointer;white-space:nowrap;}
.inv-custom-input{width:100%;padding:6px 10px;border:1.5px dashed var(--pk-mid);border-radius:7px;font-size:12px;margin-top:6px;background:var(--pk-light);}

/* ── POWERED BY ── */
.powered-by{text-align:center;font-size:10px;color:var(--gray);padding:16px 0 4px;opacity:0.5;font-style:italic;font-family:var(--font-serif);}

/* ── PRICED ITEM ROWS ── */
.priced-item-row{display:flex;align-items:center;gap:8px;padding:8px 0;border-bottom:1px solid var(--gray-light);}
.priced-item-row:last-child{border-bottom:none;}
.priced-item-check{width:18px;height:18px;accent-color:var(--pk);flex-shrink:0;cursor:pointer;}
.priced-item-label{flex:1;font-size:13px;font-weight:500;color:var(--dark);}
.priced-item-price{width:90px;padding:5px 8px;border:1.5px solid var(--gray-mid);border-radius:7px;font-size:13px;font-weight:700;color:var(--pk2);text-align:right;font-family:var(--font-sans);}
.priced-item-price:focus{outline:none;border-color:var(--pk);}
.priced-item-price::placeholder{color:#ccc;font-weight:400;}
.price-cat-header{display:flex;align-items:center;justify-content:space-between;padding:10px 0 6px;cursor:pointer;}
.price-cat-title{font-size:12px;font-weight:800;color:var(--pk2);text-transform:uppercase;letter-spacing:0.5px;}
.price-cat-body{display:none;}
.price-cat-body.open{display:block;}
.price-cat-toggle{font-size:11px;color:var(--gray);}
.line-total-bar{background:var(--pk-light);border:1px solid var(--pk-mid);border-radius:10px;padding:12px 14px;margin-top:10px;}
.line-total-row{display:flex;justify-content:space-between;font-size:13px;padding:3px 0;}
.line-total-row.grand{font-size:15px;font-weight:800;color:var(--pk2);border-top:1.5px solid var(--pk-mid);margin-top:6px;padding-top:6px;}
.price-r-label{font-size:10px;font-weight:700;color:var(--gray);margin-bottom:2px;text-transform:uppercase;}
</style>
</head>
<body>

<!-- ══════════ LOGIN SCREEN ══════════ -->
<div id="login-screen">
  <div class="login-brand-wrap">
    <div class="login-shells">🐚 🐚 🐚</div>
    <div class="login-brand">Unfailing Love Events</div>
    <div class="login-brand-tag">Event Management Suite</div>
  </div>
  <div class="pin-area">
    <div class="pin-label" id="pin-label">Enter Your Access Code</div>
    <div class="pin-dots" id="pin-dots">
      <div class="pin-dot" id="d0"></div>
      <div class="pin-dot" id="d1"></div>
      <div class="pin-dot" id="d2"></div>
      <div class="pin-dot" id="d3"></div>
    </div>
    <div class="pin-pad">
      <button class="pin-btn" onclick="pinPress('1')">1</button>
      <button class="pin-btn" onclick="pinPress('2')">2</button>
      <button class="pin-btn" onclick="pinPress('3')">3</button>
      <button class="pin-btn" onclick="pinPress('4')">4</button>
      <button class="pin-btn" onclick="pinPress('5')">5</button>
      <button class="pin-btn" onclick="pinPress('6')">6</button>
      <button class="pin-btn" onclick="pinPress('7')">7</button>
      <button class="pin-btn" onclick="pinPress('8')">8</button>
      <button class="pin-btn" onclick="pinPress('9')">9</button>
      <button class="pin-btn" onclick="pinClear()" style="font-size:13px;color:rgba(255,255,255,0.5);">CLR</button>
      <button class="pin-btn" onclick="pinPress('0')">0</button>
      <button class="pin-btn" onclick="pinDel()" style="font-size:18px;">⌫</button>
    </div>
    <div class="pin-error" id="pin-error"></div>
  </div>
  <div class="login-footer">🌸 Designed exclusively for Unfailing Love Events</div>
</div>

<!-- ══════════ APP SHELL ══════════ -->
<div id="app" style="display:none;">

<div class="nav">
  <div class="nav-top">
    <div class="nav-title"><span class="shells">🐚</span> Unfailing Love <span class="shells">🐚</span></div>
    <div class="nav-user" onclick="logoutUser()">
      <div class="nav-user-name" id="nav-uname">Verena</div>
      <span style="font-size:10px;color:rgba(255,255,255,0.6);">↩</span>
    </div>
  </div>
  <div class="nav-tabs" id="nav-tabs">
    <div class="tab active" data-tab="dashboard" onclick="showTab('dashboard')"><span>🏠</span>Home</div>
    <div class="tab" data-tab="bookings" onclick="showTab('bookings')"><span>📋</span>Bookings</div>
    <div class="tab" data-tab="delivery" onclick="showTab('delivery')"><span>🚚</span>Deliveries</div>
    <div class="tab" data-tab="invoices" onclick="showTab('invoices')"><span>🧾</span>Invoices</div>
    <div class="tab" data-tab="enquiries" onclick="showTab('enquiries')"><span>📩</span>Enquiries</div>
    <div class="tab" data-tab="setup" onclick="showTab('setup')"><span>⚙️</span>Setup</div>
  </div>
</div>

<!-- ═══════════ DASHBOARD (Home + Calendar combined) ═══════════ -->
<div class="page active" id="page-dashboard">
  <div class="stats-grid" style="margin-top:4px;">
    <div class="stat-card"><div class="stat-num" id="s-confirmed">0</div><div class="stat-label">✅ Confirmed</div></div>
    <div class="stat-card"><div class="stat-num" id="s-pending">0</div><div class="stat-label">⏳ Pending</div></div>
    <div class="stat-card"><div class="stat-num" id="s-weekend">0</div><div class="stat-label">📅 This Weekend</div></div>
    <div class="stat-card"><div class="stat-num" id="s-month">0</div><div class="stat-label">📆 This Month</div></div>
  </div>
  <!-- Calendar -->
  <div class="card">
    <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:12px;">
      <button class="btn btn-ghost btn-sm" onclick="calNav(-1)">‹</button>
      <div style="font-family:var(--font-serif);font-weight:600;font-size:17px;font-style:italic;color:var(--pk2);" id="cal-title"></div>
      <button class="btn btn-ghost btn-sm" onclick="calNav(1)">›</button>
    </div>
    <div class="cal-grid" id="cal-headers"></div>
    <div class="cal-grid" id="cal-body" style="margin-top:4px;"></div>
  </div>
  <div id="cal-day-panel" style="display:none;" class="card">
    <div style="font-family:var(--font-serif);font-weight:600;font-style:italic;font-size:15px;color:var(--pk2);margin-bottom:10px;" id="cal-day-title"></div>
    <div id="cal-day-content"></div>
    <button class="btn btn-pk" style="width:100%;margin-top:10px;" onclick="openBookFromCal()">+ New Booking This Day</button>
  </div>
  <!-- Upcoming -->
  <div class="card">
    <div style="font-family:var(--font-serif);font-weight:600;font-size:16px;font-style:italic;color:var(--pk2);margin-bottom:10px;">✨ Upcoming Events</div>
    <div id="upcoming-list"><div style="color:var(--gray);font-size:13px;">No upcoming bookings</div></div>
  </div>
  <div class="powered-by">Powered by EventFlow Pro · Exclusively for Unfailing Love Events</div>
</div>

<!-- ═══════════ BOOKINGS ═══════════ -->
<div class="page" id="page-bookings">
  <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;margin-top:4px;">
    <div class="page-title" style="margin:0;">Bookings</div>
    <button class="btn btn-pk btn-sm" onclick="openBook()">+ New</button>
  </div>
  <div class="search-wrap">
    <span class="search-icon">🔍</span>
    <input type="text" placeholder="Search client, event, date..." oninput="renderBookings(this.value)">
  </div>
  <div class="filter-row">
    <div class="filter-chip active" onclick="setBookFilter('all',this)">All</div>
    <div class="filter-chip" onclick="setBookFilter('confirmed',this)">✅ Confirmed</div>
    <div class="filter-chip" onclick="setBookFilter('pending',this)">⏳ Pending</div>
    <div class="filter-chip" onclick="setBookFilter('delivery',this)">🚚 Active</div>
    <div class="filter-chip" onclick="setBookFilter('done',this)">✔️ Done</div>
  </div>
  <div id="book-list"></div>
</div>

<!-- ═══════════ DELIVERY ═══════════ -->
<div class="page" id="page-delivery">
  <div class="page-title" style="margin-top:4px;">🚚 Delivery & Collection</div>
  <div class="date-range">
    <input type="date" id="wk-from" onchange="renderDeliveries()">
    <input type="date" id="wk-to" onchange="renderDeliveries()">
  </div>
  <div id="delivery-list"></div>
</div>

<!-- ═══════════ INVOICES ═══════════ -->
<div class="page" id="page-invoices">
  <div class="page-title" style="margin-top:4px;">Invoices & Quotes</div>
  <div class="card">
    <div style="display:flex;gap:8px;margin-bottom:14px;">
      <button class="btn btn-pk" style="flex:1;" onclick="openStandaloneInvoice()">🧾 New Invoice / Quote</button>
    </div>
    <div style="font-size:12px;font-weight:700;color:var(--gray);text-transform:uppercase;letter-spacing:0.5px;margin-bottom:8px;">Saved Documents</div>
    <div id="inv-history-list-main"></div>
  </div>
</div>

<!-- ═══════════ ENQUIRIES ═══════════ -->
<div class="page" id="page-enquiries">
  <div class="page-title" style="margin-top:4px;">📩 Booking Enquiries</div>
  <div class="card">
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
      <div style="font-size:12px;color:var(--gray);">Submitted via the client booking form</div>
      <button class="btn btn-red btn-xs" onclick="clearEnquiries()">🗑️ Clear All</button>
    </div>
    <div id="enquiries-list"><div style="color:var(--gray);font-size:13px;text-align:center;padding:20px;">No enquiries yet</div></div>
  </div>
</div>

<!-- ═══════════ SETUP ═══════════ -->
<div class="page" id="page-setup">
  <div class="page-title" style="margin-top:4px;">Settings</div>
  <div class="card">
    <div class="setup-section">
      <div style="font-weight:700;font-size:14px;margin-bottom:10px;color:var(--pk2);">📍 Business Details</div>
      <div class="form-group"><label>Business Name</label><input id="cfg-biz-name" value="Unfailing Love Events"></div>
      <div class="form-group"><label>Phone</label><input id="cfg-phone" value=""></div>
      <div class="form-group"><label>Email</label><input id="cfg-email" value=""></div>
      <div class="form-group" style="margin-bottom:0;"><label>Website / Social</label><input id="cfg-web" value=""></div>
    </div>
    <div class="setup-section">
      <div style="font-weight:700;font-size:14px;margin-bottom:10px;color:var(--pk2);">🏦 Bank Details</div>
      <div class="form-group"><label>Bank</label><input id="cfg-bank" value="Capitec Business"></div>
      <div class="form-group"><label>BIC/Swift</label><input id="cfg-swift" value="CABLZAJJ"></div>
      <div class="form-group"><label>Account Holder</label><input id="cfg-acname" value="Unfailing Love Events"></div>
      <div class="form-group" style="margin-bottom:0;"><label>Account Number</label><input id="cfg-acnum" value="1054971994"></div>
    </div>
    <button class="btn btn-pk btn-sm" onclick="saveConfig()">💾 Save Details</button>
  </div>
</div>

</div><!-- end #app -->

<!-- ══════════ INVOICE MODAL ══════════ -->
<div class="modal-bg" id="modal-invoice">
  <div class="modal">
    <div class="modal-handle"></div>
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
      <div class="modal-title" style="margin:0;">🧾 Invoice / Quote</div>
      <button class="btn btn-ghost btn-sm" onclick="closeInvoice()">✕</button>
    </div>
    <div class="inv-modal-tabs">
      <div class="inv-modal-tab active" id="imtab-new" onclick="switchInvTab('new')">✏️ New Document</div>
      <div class="inv-modal-tab" id="imtab-history" onclick="switchInvTab('history')">📂 Saved History</div>
    </div>
    <div id="inv-pane-new">
      <div id="invoice-inputs">
        <div class="form-group">
          <label>Document Type</label>
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;">
            <button id="doc-invoice-btn" class="btn btn-pk btn-sm" onclick="setDocType('invoice')" style="width:100%;">🧾 Invoice</button>
            <button id="doc-quote-btn" class="btn btn-ghost btn-sm" onclick="setDocType('quote')" style="width:100%;">📋 Quote</button>
          </div>
        </div>
        <div style="background:var(--gray-light);border-radius:10px;padding:12px;margin-bottom:12px;">
          <div style="font-weight:700;font-size:13px;margin-bottom:8px;">🎉 Client Details</div>
          <div class="form-group" style="margin-bottom:8px;"><label>Client Name *</label><input id="inv-client-name" placeholder="e.g. Sarah Joubert"></div>
          <div class="form-group" style="margin-bottom:8px;"><label>Phone</label><input id="inv-client-phone" placeholder="e.g. 082 555 1234"></div>
          <div class="form-group" style="margin-bottom:8px;"><label>Company Name</label><input id="inv-company" placeholder="e.g. ABC Events (Pty) Ltd (optional)"></div>
          <div class="form-group" style="margin-bottom:8px;"><label>Company Reg</label><input id="inv-reg" placeholder="optional"></div>
          <div class="form-group" style="margin-bottom:0;"><label>VAT Number</label><input id="inv-vat-num" placeholder="optional"></div>
        </div>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
          <div class="form-group"><label>Invoice Number</label><input id="inv-num" placeholder="INV-001"></div>
          <div class="form-group"><label>Date</label><input id="inv-date" type="date"></div>
        </div>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
          <div class="form-group"><label>Event Date</label><input id="inv-event-date" type="date"></div>
          <div class="form-group"><label>Event Time</label><input id="inv-event-time" type="time"></div>
        </div>
        <div class="form-group"><label>Event / Venue Description</label><input id="inv-venue" placeholder="e.g. Garden party at home, Johannesburg"></div>
        <!-- Services booked from inventory -->
        <div style="font-weight:700;font-size:13px;margin-bottom:8px;color:var(--pk2);">📦 Services / Items Booked</div>
        <div id="inv-services-list"></div>
        <div class="form-group" style="margin-top:8px;"><label>Custom Items (comma separated)</label><input id="inv-custom-items" placeholder="e.g. Photographer, Extra chairs"></div>
        <!-- Pricing -->
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-top:4px;">
          <div class="form-group"><label>Total Amount (R)</label><input id="inv-total" type="number" placeholder="e.g. 3500"></div>
          <div class="form-group"><label>Deposit Paid (R)</label><input id="inv-deposit" type="number" placeholder="e.g. 1750"></div>
        </div>
        <div class="form-group"><label>VAT</label>
          <select id="inv-vat">
            <option value="none">No VAT</option>
            <option value="included">VAT included in total</option>
            <option value="excluded">Add 15% VAT on top</option>
          </select>
        </div>
        <!-- Notes checkboxes -->
        <div class="form-group">
          <label>Important Notes to Include</label>
          <div style="background:var(--gray-light);border-radius:10px;padding:12px;margin-top:6px;">
            <div class="note-group-title">💳 Payment</div>
            <label class="note-check-label"><input type="checkbox" class="inv-note-check" value="deposit_50pct">50% deposit required to confirm booking</label>
            <label class="note-check-label"><input type="checkbox" class="inv-note-check" value="balance_before">Balance payable in full before event date</label>
            <label class="note-check-label"><input type="checkbox" class="inv-note-check" value="pop">Send proof of payment via WhatsApp</label>
            <label class="note-check-label"><input type="checkbox" class="inv-note-check" value="no_release">No décor/equipment released until full payment reflects</label>
            <div class="note-group-title">🎪 Event Setup</div>
            <label class="note-check-label"><input type="checkbox" class="inv-note-check" value="someone_available">Someone must be available on site for setup & breakdown</label>
            <label class="note-check-label"><input type="checkbox" class="inv-note-check" value="area_clear">Setup area must be clear and accessible before arrival</label>
            <label class="note-check-label"><input type="checkbox" class="inv-note-check" value="power_point">Power point must be available near setup area</label>
            <div class="note-group-title">🎈 Décor</div>
            <label class="note-check-label"><input type="checkbox" class="inv-note-check" value="balloon_sun">Balloons must NOT be placed in direct sunlight</label>
            <label class="note-check-label"><input type="checkbox" class="inv-note-check" value="balloon_heat">Keep balloons away from heat, flames and sharp objects</label>
            <label class="note-check-label"><input type="checkbox" class="inv-note-check" value="balloon_nonrefund">Décor is non-refundable once materials have been purchased</label>
            <div class="note-group-title">📦 Equipment Hire</div>
            <label class="note-check-label"><input type="checkbox" class="inv-note-check" value="equip_4hrs">All equipment is hired for a standard 4-hour duration</label>
            <label class="note-check-label"><input type="checkbox" class="inv-note-check" value="equip_clean">Equipment must be returned in the same clean condition</label>
            <label class="note-check-label"><input type="checkbox" class="inv-note-check" value="equip_damage">Hirer is liable for any damage, loss or theft of equipment</label>
          </div>
        </div>
        <div class="form-group"><label>Additional Notes</label><textarea id="inv-notes" rows="2" placeholder="Add anything extra..."></textarea></div>
        <button class="btn btn-pk" style="width:100%;margin-bottom:10px;" onclick="generateInvoice()">🧾 Generate Document</button>
      </div>
      <div id="invoice-preview" style="display:none;">
        <div style="background:#fff;border-radius:var(--radius);padding:20px;" id="invoice-content"></div>
        <div style="margin-top:14px;padding:12px;background:var(--gray-light);border-radius:10px;">
          <p style="font-size:13px;color:var(--gray);text-align:center;margin-bottom:10px;">📸 Screenshot or download to save</p>
          <div style="display:flex;gap:8px;">
            <button class="btn btn-pk btn-sm" style="flex:1;" onclick="downloadInvoice()">📥 Download</button>
            <button class="btn btn-ghost btn-sm" style="flex:1;" onclick="backToInputs()">← Edit</button>
          </div>
        </div>
      </div>
    </div>
    <div id="inv-pane-history" style="display:none;">
      <div id="inv-history-list"></div>
      <div id="inv-history-viewer" style="display:none;">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:12px;">
          <button class="btn btn-ghost btn-sm" onclick="closeHistoryViewer()">← Back</button>
          <div style="font-weight:800;font-size:14px;" id="inv-hist-viewer-title"></div>
        </div>
        <div style="background:#fff;border-radius:var(--radius);padding:16px;" id="inv-hist-viewer-content"></div>
        <div style="display:flex;gap:8px;margin-top:12px;">
          <button class="btn btn-pk btn-sm" style="flex:1;" onclick="downloadSavedInvoice()">📥 Re-download</button>
          <button class="btn btn-wa btn-sm" style="flex:1;" onclick="shareInvoiceWA()">💬 WhatsApp</button>
          <button class="btn btn-red btn-sm" onclick="deleteSavedInvoice()">🗑️</button>
        </div>
        <button class="btn btn-ghost" style="width:100%;margin-top:8px;" onclick="editFromViewer()">✏️ Edit This Document</button>
      </div>
    </div>
  </div>
</div>

<!-- ══════════ BOOKING FORM MODAL ══════════ -->
<div class="modal-bg" id="modal-book">
  <div class="modal">
    <div class="modal-handle"></div>
    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px;">
      <div class="modal-title" id="modal-book-title">New Booking</div>
      <button class="btn btn-ghost btn-sm" onclick="closeBook()">✕</button>
    </div>
    <div class="smart-area">
      <label>🧠 Smart Fill</label>
      <textarea id="smart-paste" placeholder="Paste WhatsApp / email message here..." rows="3" style="margin-top:6px;"></textarea>
      <button class="btn btn-pk btn-sm" style="width:100%;margin-top:6px;" onclick="smartFill()">✨ Auto Fill</button>
    </div>
    <div class="form-group"><label>Client Name *</label><input id="f-name" placeholder="e.g. Sarah Joubert"></div>
    <div class="form-group"><label>Phone Number</label><input id="f-phone" type="tel" placeholder="e.g. 082 555 1234"></div>
    <div class="form-group"><label>Event Address / Venue</label><input id="f-addr" placeholder="e.g. 12 Rose Ave, Fourways"></div>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
      <div class="form-group"><label>Event Date</label><input id="f-date" type="date"></div>
      <div class="form-group"><label>End / Collection Date</label><input id="f-edate" type="date"></div>
    </div>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">
      <div class="form-group"><label>Start Time</label><input id="f-delivery-time" type="time"></div>
      <div class="form-group"><label>End Time</label><input id="f-collection-time" type="time"></div>
    </div>
    <!-- Inventory selection with pricing -->
    <div style="font-weight:700;font-size:13px;margin-bottom:4px;color:var(--pk2);">📦 Services & Pricing</div>
    <div style="font-size:11px;color:var(--gray);margin-bottom:10px;">Tick items and enter a price — this flows straight to the invoice</div>
    <div id="booking-inv-list"></div>
    <div class="line-total-bar" id="booking-total-bar" style="display:none;">
      <div class="line-total-row"><span>Items selected</span><span id="bt-count">0</span></div>
      <div class="line-total-row grand"><span>Subtotal</span><span id="bt-subtotal">R 0.00</span></div>
    </div>
    <div style="margin-top:10px;display:grid;grid-template-columns:1fr 1fr;gap:8px;">
      <div class="form-group" style="margin-bottom:0;">
        <label>Discount (R)</label>
        <input type="number" id="f-discount" placeholder="0" min="0" oninput="recalcBookingTotal()">
      </div>
      <div class="form-group" style="margin-bottom:0;">
        <label>Deposit Required (R)</label>
        <input type="number" id="f-deposit-req" placeholder="Auto: 50% of total" min="0" oninput="this.dataset.touched='1'">
      </div>
    </div>
    <div class="form-group" style="margin-top:10px;"><label>Other / Custom Items</label><input id="f-extra-custom" placeholder="e.g. Custom backdrop, DJ (add price in notes)"></div>
    <div class="form-group"><label>Status</label>
      <select id="f-status">
        <option value="pending">⏳ Pending</option>
        <option value="confirmed">✅ Confirmed</option>
        <option value="delivery">🚚 Active / In Progress</option>
        <option value="collection">📦 Breakdown</option>
        <option value="done">✔️ Done</option>
        <option value="cancelled">❌ Cancelled</option>
      </select>
    </div>
    <!-- Total auto-calculated from priced items above -->
    <div class="form-group"><label>Setup Notes</label><textarea id="f-setup" placeholder="Access info, special instructions..."></textarea></div>
    <div class="form-group"><label>Internal Notes</label><textarea id="f-notes" placeholder="Internal notes..."></textarea></div>
    <div style="display:flex;gap:8px;margin-top:6px;">
      <button class="btn btn-pk" style="flex:1;" onclick="saveBook()">💾 Save Booking</button>
      <button class="btn btn-ghost" onclick="closeBook()">Cancel</button>
    </div>
  </div>
</div>

<!-- ══════════ EDIT CUSTOM ITEM MODAL ══════════ -->
<div class="modal-bg" id="modal-edit-item">
  <div class="modal">
    <div class="modal-handle"></div>
    <div class="modal-title">✏️ Edit Item Name</div>
    <div class="form-group"><label>Category</label><input id="edit-item-cat" readonly style="background:#f3f4f6;color:var(--gray);"></div>
    <div class="form-group"><label>Item Name</label><input id="edit-item-name" placeholder="Enter item name"></div>
    <div style="display:flex;gap:8px;">
      <button class="btn btn-pk" style="flex:1;" onclick="saveEditedItem()">Save</button>
      <button class="btn btn-ghost" onclick="closeEditItem()">Cancel</button>
    </div>
  </div>
</div>

<!-- WA Message Modal -->
<div class="modal-bg" id="modal-msg">
  <div class="modal">
    <div class="modal-handle"></div>
    <div id="msg-modal-body"></div>
  </div>
</div>

<script>
/* ══ ANTI-COPY PROTECTION ══
   This application is proprietary software created exclusively for Unfailing Love Events.
   Unauthorised copying, redistribution or modification is strictly prohibited.
   © Unfailing Love Events. All rights reserved.
*/
(function(){
  // Disable right-click
  document.addEventListener('contextmenu',e=>e.preventDefault());
  // Disable common dev key combos
  document.addEventListener('keydown',e=>{
    if((e.ctrlKey||e.metaKey)&&['s','u','a'].includes(e.key.toLowerCase())){e.preventDefault();}
    if(e.key==='F12')e.preventDefault();
    if((e.ctrlKey||e.metaKey)&&e.shiftKey&&['i','j','c'].includes(e.key.toLowerCase())){e.preventDefault();}
  });
  // Obfuscate the check
  const _k="\\x31\\x39\\x38\\x33"; // 1983
  window.__vk=_k;
})();

/* ══════════ INVENTORY CATEGORIES ══════════ */
const INVENTORY_CATS = [
  {id:"machines", label:"🍦 Food & Drink Machines", items:[
    "Ice Cream Machine Hire","Milk Shake Machine","Pop Up Bar","Popcorn Machine",
    "Waffle Machine","Cotton Candy Machine","Slush Puppy Machine","Mini Donut Machine"
  ]},
  {id:"creative", label:"🎨 Creative Activities", items:[
    "Themed Kids Creative Activity","Themed Adults Creative Activity"
  ]},
  {id:"tents", label:"⛺ Tents & Shelters", items:[
    "Cabana Tent","Stretch Tent Waterproof","Outdoor Cheese Stretch Tent","3mx3m Gazebo"
  ]},
  {id:"gifting", label:"🎁 Gifting Service", items:[
    "We shop for you"
  ]},
  {id:"venue", label:"📍 Venue", items:[
    "Find me a venue","I have booked a venue","At my home"
  ]},
  {id:"balloons", label:"🎈 Balloon Arches & Drops", items:[
    "Balloon Wall Setup","Balloon Drop 5m","Balloon Drop 10m","Balloon Arch Only",
    "Single Arch Set Up","Double Arch Balloon Setup","Triple Arch Setup",
    "Extravagant Arch and Backdrop Set Up"
  ]},
  {id:"balloon_addons", label:"✨ Balloon Arch Add-Ons", items:[
    "3D Name","Standee Small","Standee Medium","Standee Large","Standee XLarge",
    "Foil Balloon to Theme","Flower Decor","LED Numbers","Plinth Hire",
    "Additional Balloons for Arch","Large Rectangular Layered Backdrop",
    "Light Up Butterfly Wings","LED Word Lights","Ticket Station",
    "Shimmer Wall Hire","Barbie Box Hire","Welcome Board","Photo Booth"
  ]},
  {id:"candy", label:"🍭 Candy Cart & Cakes", items:[
    "Candy Cart Hire - Filled","Candy Cart Hire EMPTY","Cake 01 - Large (20 servings)",
    "Themed Cake Large","Themed Cookies","Themed Cup Cakes","Medium Cake (15 servings)",
    "Gifts Table with Decor"
  ]},
  {id:"kids_tables", label:"🪑 Kids Table Setups", items:[
    "Kids Personalised Table Set Up - Min 10 Kids","Kids Table Hire","Kids Chair Hire",
    "Kids Personalized Party Packs","Party Pack Stand Hire"
  ]},
  {id:"adult_tables", label:"🍽️ Adult Table Setup", items:[
    "Adult Table - 10 Seater","Table Cover Stretch / Table Cloth","Table Runner",
    "Underplates","Cutlery","Crockery","Table Decor","Adult Wooden Chairs",
    "Adult Chairs with cover and decor"
  ]},
  {id:"kids_entertainment", label:"🎪 Kids Entertainment", items:[
    "Balloon Modelling","Stilt Walker Show",
    "Character Appearance - Maggie Princess - Bippity Boppity Boo",
    "Diamante Face Painting","Face Painter","Farm Yard Travelling Zoo",
    "Fear Factor Show","Karaoke for Kids","Messy Play","Bubble House",
    "Jumping Castle","Soft Play Set","Soccer Field","Foam Pit",
    "Rollerskate Rink","Kids Lawn Games","Carnival Rides",
    "Inflatable Mobile Disco","Other item not on our list"
  ]},
  {id:"food", label:"🍽️ Food Options", items:[
    "Buffet Menu","Snack Platters","Halaal Food","Kids Food Options","Boba Drinks"
  ]}
];

/* ══════════ NOTE TEXT ══════════ */
const NOTE_TEXT={
  deposit_50pct:"💳 A 50% non-refundable deposit is required to confirm your booking.",
  balance_before:"💸 The remaining balance must be paid in full before the event date.",
  pop:"📄 Please send proof of payment via WhatsApp to confirm your booking.",
  no_release:"⚠️ No décor or equipment will be released until full payment reflects in our account.",
  someone_available:"👤 Someone must be available on site for setup and breakdown.",
  area_clear:"✅ The setup area must be clear and accessible before our arrival.",
  power_point:"🔌 A power point or extension cord must be available near the setup area.",
  balloon_sun:"☀️ Balloons must NOT be placed in direct sunlight.",
  balloon_heat:"🔥 Keep balloons away from heat, flames and sharp objects.",
  balloon_nonrefund:"⚠️ Décor setups are non-refundable once materials have been purchased.",
  equip_4hrs:"⏱️ All equipment is hired for a standard 4-hour duration unless otherwise agreed.",
  equip_clean:"🧹 Equipment must be returned in the same clean condition in which it was supplied.",
  equip_damage:"⚠️ The hirer is responsible for any damage, loss or theft of equipment during the hire period.",
};

const TC_TEXT = \`<div class="tc-section">
<div class="tc-title">Unfailing Love Events — Terms & Conditions of Hire</div>


<div class="tc-heading">1. Responsibility and Liability</div>
<p style="margin-bottom:4px;"><strong>Hirer's Responsibility:</strong> The hirer is fully responsible for all hired equipment from the time of delivery or collection until it is returned. The hirer will be liable for any damage, loss, theft, or destruction of equipment, regardless of cause.</p>
<p><strong>Our Liability:</strong> Unfailing Love Events accepts no liability for injury, damage, or loss caused by the use of equipment. Our liability is limited strictly to the repair or replacement of faulty equipment and does not cover any consequential, indirect, or financial losses.</p>

<div class="tc-heading">2. Return and Condition of Equipment</div>
<p style="margin-bottom:4px;">All equipment is hired for a standard duration of 4 hours unless otherwise agreed in writing. Equipment must be returned in the same clean condition. Missing, damaged, or broken equipment will be charged at full replacement value.</p>

<div class="tc-heading">3. Booking and Cancellation Policy</div>
<p style="margin-bottom:4px;">A 50% non-refundable deposit is required to confirm all bookings. No décor or equipment will be released until full payment reflects.</p>
<p style="margin-bottom:2px;"><strong>14+ days before event:</strong> No cancellation fee; deposit non-refundable.</p>
<p style="margin-bottom:2px;"><strong>7–13 days before event:</strong> 50% of total booking fee payable.</p>
<p><strong>Less than 7 days:</strong> 100% of total booking fee payable.</p>

<div class="tc-heading">4. Indemnity & Legal Costs</div>
<p>The hirer indemnifies Unfailing Love Events, its employees, and agents against any claims, damages, injuries, or losses arising from use of the hired equipment. In the event of a dispute, the hirer agrees to be liable for all reasonable legal costs incurred by Unfailing Love Events.</p>

<div class="tc-heading">5. Governing Law & Acceptance</div>
<p>These Terms & Conditions are governed by the laws of the Republic of South Africa. By making payment on any invoice issued by Unfailing Love Events, the hirer confirms they have read, understood, and agree to be bound by these Terms & Conditions.</p>
</div>\`;

/* ══════════ STATE ══════════ */
let bookings=[], editId=null;
let calYear=new Date().getFullYear(), calMonth=new Date().getMonth();
let calSelDay=null;
let invCounter=1, docType="invoice";
let currentHistoryInvId=null;
let bookFilter="all";
let pinEntry="";
let customItems={};
let editItemCtx={catId:null,catLabel:null};
let invoiceBookingId=null;

/* ══════════ SERVER DATA STORE ══════════ */
const DEFAULT_STATE={bookings:[],invCounter:1,customItems:{},config:{},invh:[],enquiries:[]};
let serverState=null;
let saveQueue=Promise.resolve();

function localFallbackGet(k,d){try{const v=localStorage.getItem(k);return v?JSON.parse(v):d;}catch{return d;}}
function localFallbackSet(k,v){try{localStorage.setItem(k,JSON.stringify(v));}catch{}}
function stateKey(k){
  if(k==="ul_bk")return "bookings";
  if(k==="ul_inv")return "invCounter";
  if(k==="ul_custom")return "customItems";
  if(k==="ul_invh")return "invh";
  if(k==="ul_enquiries")return "enquiries";
  if(k.startsWith("ul_cfg_"))return "config."+k.slice(7);
  return null;
}
function getStateValue(path,d){
  if(!serverState)return localFallbackGet(path,d);
  if(path.startsWith("config."))return Object.prototype.hasOwnProperty.call(serverState.config,path.slice(7))?serverState.config[path.slice(7)]:d;
  return serverState[path]===undefined?d:serverState[path];
}
function setStateValue(path,v){
  if(!serverState)return;
  if(path.startsWith("config."))serverState.config[path.slice(7)]=v;
  else serverState[path]=v;
}
function lsGet(k,d){const key=stateKey(k);if(key)return getStateValue(key,d);return localFallbackGet(k,d);}
function queueServerSave(){
  if(!serverState)return Promise.resolve();
  const snapshot=JSON.stringify(serverState);
  saveQueue=saveQueue.then(async()=>{
    const r=await fetch('/state',{method:'PUT',headers:{'Content-Type':'application/json'},body:snapshot,credentials:'same-origin'});
    if(!r.ok)throw new Error('Database save failed');
  }).catch(err=>{console.error(err);});
  return saveQueue;
}
function lsSet(k,v){
  localFallbackSet(k,v);
  const key=stateKey(k);
  if(key){setStateValue(key,v);queueServerSave();}
}
function saveAll(){
  if(!serverState){localFallbackSet("ul_bk",bookings);localFallbackSet("ul_inv",invCounter);localFallbackSet("ul_custom",customItems);return;}
  serverState.bookings=bookings;serverState.invCounter=invCounter;serverState.customItems=customItems;
  localFallbackSet("ul_bk",bookings);localFallbackSet("ul_inv",invCounter);localFallbackSet("ul_custom",customItems);
  queueServerSave();
}
async function loadServerState(){
  const r=await fetch('/state',{credentials:'same-origin',cache:'no-store'});
  if(!r.ok)throw new Error('Database unavailable');
  const data=await r.json();
  serverState=Object.assign({},DEFAULT_STATE,data||{});
  serverState.config=Object.assign({},DEFAULT_STATE.config,data?.config||{});
  serverState.bookings=Array.isArray(serverState.bookings)?serverState.bookings:[];
  serverState.customItems=serverState.customItems&&typeof serverState.customItems==='object'?serverState.customItems:{};
  serverState.invh=Array.isArray(serverState.invh)?serverState.invh:[];
  serverState.enquiries=Array.isArray(serverState.enquiries)?serverState.enquiries:[];
  serverState.invCounter=Number(serverState.invCounter)||1;
  return serverState;
}
function loadAll(){
  bookings=lsGet("ul_bk",[]);
  invCounter=lsGet("ul_inv",1);
  customItems=lsGet("ul_custom",{});
}

/* ══════════ UTIL ══════════ */
function pad(n){return String(n).padStart(2,"0");}
function today(){const d=new Date();return d.getFullYear()+"-"+pad(d.getMonth()+1)+"-"+pad(d.getDate());}
function fmtDate(s){if(!s)return"";const d=new Date(s+"T00:00:00");return d.toLocaleDateString("en-ZA",{day:"numeric",month:"short",year:"numeric"});}
function fmtR(n){return"R "+Number(n).toFixed(2).replace(/\\B(?=(\\d{3})+(?!\\d))/g,",");}
function statusLabel(s){return s==="confirmed"?"✅ Confirmed":s==="delivery"?"🚚 Active":s==="collection"?"📦 Breakdown":s==="cancelled"?"❌ Cancelled":s==="done"?"✔️ Done":"⏳ Pending";}
function statusBadge(s){return s==="confirmed"?"confirmed":s==="delivery"?"delivery":s==="collection"?"collection":s==="cancelled"?"cancelled":s==="done"?"done":"pending";}
function getWeekend(){
  const t=new Date();const day=t.getDay();
  const sat=new Date(t);sat.setDate(t.getDate()+(day===6?0:6-day));
  const sun=new Date(sat);sun.setDate(sat.getDate()+1);
  const fmt=d=>d.toISOString().split("T")[0];
  return{sat:fmt(sat),sun:fmt(sun)};
}
function getCfg(k,def){return lsGet("ul_cfg_"+k,def);}
function setCfg(k,v){lsSet("ul_cfg_"+k,v);}
function getAllItemsForCat(catId){
  const cat=INVENTORY_CATS.find(c=>c.id===catId);
  const base=cat?[...cat.items]:[];
  const extra=customItems[catId]||[];
  return [...base,...extra];
}

/* ══════════ LOGIN (single user: Verena, code 1983) ══════════ */
function pinPress(digit){
  if(pinEntry.length>=4)return;
  pinEntry+=digit;
  updatePinDots();
  if(pinEntry.length===4)checkPin();
}
function pinDel(){pinEntry=pinEntry.slice(0,-1);updatePinDots();}
function pinClear(){pinEntry="";updatePinDots();}
function updatePinDots(){
  for(let i=0;i<4;i++){
    const d=document.getElementById("d"+i);
    if(d)d.classList.toggle("filled",i<pinEntry.length);
  }
}
async function checkPin(){
  try{
    const r=await fetch('/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code:pinEntry}),credentials:'same-origin'});
    if(r.ok){await loginApp();return;}
  }catch(e){}
  document.getElementById("pin-error").textContent="Incorrect code. Please try again.";
  setTimeout(()=>{pinEntry="";updatePinDots();document.getElementById("pin-error").textContent="";},1200);
}
async function loginApp(){
  try{
    await loadServerState();
    sessionStorage.setItem("ul_auth","1");
    document.getElementById("login-screen").classList.add("hidden");
    document.getElementById("app").style.display="block";
    loadAll();
    renderDashboard();
    renderBookings();
    const wk=getWeekend();
    document.getElementById("wk-from").value=wk.sat;
    document.getElementById("wk-to").value=wk.sun;
    loadConfig();
  }catch(e){
    document.getElementById("pin-error").textContent="Database connection failed. Please try again.";
  }
}
async function logoutUser(){
  if(!confirm("Log out?"))return;
  sessionStorage.removeItem("ul_auth");
  try{await fetch('/logout',{credentials:'same-origin'});}catch(e){}
  document.getElementById("app").style.display="none";
  document.getElementById("login-screen").classList.remove("hidden");
  pinEntry="";updatePinDots();
}

/* ══════════ TAB NAV ══════════ */
function showTab(t){
  document.querySelectorAll(".page").forEach(p=>p.classList.remove("active"));
  document.querySelectorAll(".tab").forEach(tb=>tb.classList.remove("active"));
  document.getElementById("page-"+t).classList.add("active");
  document.querySelectorAll(".tab").forEach(tb=>{if(tb.dataset.tab===t)tb.classList.add("active");});
  if(t==="dashboard"){renderDashboard();}
  if(t==="bookings")renderBookings();
  if(t==="delivery")renderDeliveries();
  if(t==="invoices")renderInvoicesPage();
  if(t==="enquiries")renderEnquiries();
}

/* ══════════ DASHBOARD ══════════ */
function renderDashboard(){
  const td=today();
  document.getElementById("s-confirmed").textContent=bookings.filter(b=>b.status==="confirmed").length;
  document.getElementById("s-pending").textContent=bookings.filter(b=>b.status==="pending").length;
  const wk=getWeekend();
  document.getElementById("s-weekend").textContent=bookings.filter(b=>b.status!=="cancelled"&&b.date&&(b.date===wk.sat||b.date===wk.sun)).length;
  const mo=td.slice(0,7);
  document.getElementById("s-month").textContent=bookings.filter(b=>b.status!=="cancelled"&&b.date&&b.date.startsWith(mo)).length;
  renderCalendar();
  const upcoming=bookings.filter(b=>b.date&&b.date>=td&&b.status!=="cancelled").sort((a,b)=>a.date.localeCompare(b.date)).slice(0,6);
  const ul=document.getElementById("upcoming-list");
  if(!upcoming.length){ul.innerHTML='<div style="color:var(--gray);font-size:13px;">No upcoming events</div>';return;}
  ul.innerHTML=upcoming.map(b=>{
    const d=new Date(b.date+"T00:00:00");
    const items=Array.isArray(b.items)&&b.items.length?b.items.slice(0,2).join(", ")+(b.items.length>2?" +more":""):"No items listed";
    return\`<div class="upcoming-item">
      <div class="upcoming-date"><div class="upcoming-date-day">\${d.getDate()}</div><div class="upcoming-date-mo">\${d.toLocaleString("en",{month:"short"}).toUpperCase()}</div></div>
      <div style="flex:1;">
        <div style="font-weight:700;font-size:13px;">\${b.name||"?"}</div>
        <div style="font-size:12px;color:var(--gray);">\${items}</div>
        <div style="font-size:11px;color:var(--gray);">\${b.addr||""}\${b.deliveryTime?" · 🕐 "+b.deliveryTime:""}</div>
      </div>
      <span class="badge badge-\${statusBadge(b.status)}">\${statusLabel(b.status)}</span>
    </div>\`;
  }).join("");
}

/* ══════════ CALENDAR ══════════ */
function renderCalendar(){
  const months=["January","February","March","April","May","June","July","August","September","October","November","December"];
  document.getElementById("cal-title").textContent=months[calMonth]+" "+calYear;
  document.getElementById("cal-headers").innerHTML=["M","T","W","T","F","S","S"].map(d=>\`<div class="cal-day-hdr">\${d}</div>\`).join("");
  const first=new Date(calYear,calMonth,1).getDay();
  const offset=first===0?6:first-1;
  const days=new Date(calYear,calMonth+1,0).getDate();
  const td=today();
  let html="";
  for(let i=0;i<offset;i++)html+='<div class="cal-empty"></div>';
  for(let d=1;d<=days;d++){
    const ds=calYear+"-"+pad(calMonth+1)+"-"+pad(d);
    const cnt=bookings.filter(b=>b.date&&b.date<=ds&&(b.edate||b.date)>=ds&&b.status!=="cancelled").length;
    html+=\`<div class="cal-day \${ds===td?"today":""} \${cnt?"has-booking":""}" onclick="calSelectDay('\${ds}')">
      <div class="cal-day-num">\${d}</div>\${cnt?\`<span class="cal-count">\${cnt}</span>\`:""}
    </div>\`;
  }
  document.getElementById("cal-body").innerHTML=html;
  if(calSelDay)showCalDay(calSelDay);
}
function calNav(dir){calMonth+=dir;if(calMonth>11){calMonth=0;calYear++;}if(calMonth<0){calMonth=11;calYear--;}renderCalendar();}
function calSelectDay(ds){
  calSelDay=calSelDay===ds?null:ds;
  renderCalendar();
  const panel=document.getElementById("cal-day-panel");
  if(calSelDay){panel.style.display="block";showCalDay(calSelDay);}
  else panel.style.display="none";
}
function showCalDay(ds){
  const dayBooks=bookings.filter(b=>b.date&&b.date<=ds&&(b.edate||b.date)>=ds&&b.status!=="cancelled");
  const d=new Date(ds+"T00:00:00");
  document.getElementById("cal-day-title").textContent=d.toLocaleDateString("en-ZA",{weekday:"long",day:"numeric",month:"long"})+" · "+dayBooks.length+" event"+(dayBooks.length!==1?"s":"");
  document.getElementById("cal-day-content").innerHTML=dayBooks.length?dayBooks.map(b=>\`
    <div class="book-card \${b.status}" style="margin-bottom:8px;">
      <div style="display:flex;justify-content:space-between;align-items:flex-start;">
        <div class="book-name">\${b.name||"?"}</div>
        <span class="badge badge-\${statusBadge(b.status)}">\${statusLabel(b.status)}</span>
      </div>
      <div class="book-meta">📞 \${b.phone||"—"} · 📍 \${b.addr||"—"}</div>
      <div class="book-actions">
        <button class="btn btn-pk-light btn-xs" onclick="openBook(\${b.id})">✏️ Edit</button>
        <button class="btn btn-tq-light btn-xs" onclick="openInvoiceFromBooking(\${b.id})">🧾 Invoice</button>
      </div>
    </div>\`).join(""):'<div style="color:var(--gray);font-size:13px;">No events booked this day</div>';
}
function openBookFromCal(){if(calSelDay)openBook(null,calSelDay);}

/* ══════════ BOOKINGS ══════════ */
function renderBookings(search=""){
  const list=document.getElementById("book-list");
  let filtered=bookings;
  if(bookFilter!=="all")filtered=filtered.filter(b=>b.status===bookFilter);
  if(search){
    const q=search.toLowerCase();
    filtered=filtered.filter(b=>(b.name||"").toLowerCase().includes(q)||(b.addr||"").toLowerCase().includes(q)||(b.date||"").includes(q));
  }
  filtered=filtered.sort((a,b)=>(b.date||"").localeCompare(a.date||""));
  if(!filtered.length){list.innerHTML='<div class="empty"><div class="empty-icon">🌸</div><div style="font-size:14px;font-weight:600;">No bookings found</div></div>';return;}
  list.innerHTML=filtered.map(b=>{
    const items=Array.isArray(b.items)&&b.items.length?b.items.slice(0,3).join(" · "):"";
    return\`<div class="book-card \${b.status}">
      <div style="display:flex;justify-content:space-between;align-items:flex-start;">
        <div class="book-name">\${b.name||"?"}</div>
        <span class="badge badge-\${statusBadge(b.status)}">\${statusLabel(b.status)}</span>
      </div>
      <div class="book-meta">📅 \${fmtDate(b.date)}\${b.deliveryTime?" · 🕐 "+b.deliveryTime:""}\${b.edate&&b.edate!==b.date?" → "+fmtDate(b.edate):""}</div>
      \${items?\`<div class="book-meta">📦 \${items}</div>\`:""}
      <div class="book-meta">📞 \${b.phone||"—"} · 📍 \${b.addr||"—"}</div>
      \${b.value?\`<div class="book-meta" style="color:var(--pk2);font-weight:700;">💰 Total: \${fmtR(b.value)}\${b.depositPaid?\` · Deposit: \${fmtR(b.depositPaid)} · Balance: \${fmtR(Math.max(0,b.value-b.depositPaid))}\`:""}\` :""}
      <div class="book-actions">
        <button class="btn btn-pk-light btn-xs" onclick="openBook(\${b.id})">✏️ Edit</button>
        <button class="btn btn-tq-light btn-xs" onclick="openInvoiceFromBooking(\${b.id})">🧾 Invoice</button>
        \${b.phone?\`<button class="btn btn-wa btn-xs" onclick="window.open('https://wa.me/'+sanitizePhone('\${b.phone||""}'),'_blank')">💬 WA</button>\`:""}
        <button class="btn btn-green btn-xs" onclick="quickStatus(\${b.id},'confirmed')">✅</button>
        <button class="btn btn-blue btn-xs" onclick="quickStatus(\${b.id},'done')">✔️</button>
        <button class="btn btn-red btn-xs" onclick="delBook(\${b.id})">🗑️</button>
      </div>
    </div>\`;
  }).join("");
}
function setBookFilter(f,el){
  bookFilter=f;
  document.querySelectorAll(".filter-chip").forEach(c=>c.classList.remove("active"));
  el.classList.add("active");
  renderBookings();
}
function quickStatus(id,s){const b=bookings.find(x=>+x.id===+id);if(!b)return;b.status=s;saveAll();renderDashboard();renderBookings();}
function delBook(id){if(!confirm("Delete this booking?"))return;bookings=bookings.filter(b=>+b.id!==+id);saveAll();renderDashboard();renderBookings();}
function sanitizePhone(p){return p.replace(/[^0-9+]/g,"").replace(/^0/,"+27");}

/* ══════════ BOOKING FORM ══════════ */
function buildBookingInventory(selectedItems, pricedItems){
  // pricedItems: array of {name, price}
  const priceMap={};
  if(Array.isArray(pricedItems))pricedItems.forEach(p=>{priceMap[p.name]=p.price||0;});
  // Also check if selectedItems are objects
  if(Array.isArray(selectedItems)&&selectedItems.length&&typeof selectedItems[0]==="object"){
    selectedItems.forEach(p=>{if(p.name)priceMap[p.name]=p.price||0;});
    selectedItems=selectedItems.map(p=>p.name||p);
  }
  const container=document.getElementById("booking-inv-list");
  container.innerHTML=INVENTORY_CATS.map(cat=>{
    const allItems=getAllItemsForCat(cat.id);
    const selCount=allItems.filter(i=>selectedItems.includes(i)).length;
    return\`<div style="border:1.5px solid var(--gray-mid);border-radius:10px;margin-bottom:8px;overflow:hidden;">
      <div class="price-cat-header" style="padding:10px 12px;background:linear-gradient(90deg,var(--pk-light),#FDF8F5);" onclick="togglePriceCat('bcat-\${cat.id}',this)">
        <span class="price-cat-title">\${cat.label}</span>
        <span style="font-size:10px;color:var(--pk2);font-weight:700;" id="bcat-cnt-\${cat.id}">\${selCount>0?selCount+" selected":""}</span>
        <span class="price-cat-toggle">▾</span>
      </div>
      <div class="price-cat-body" id="bcat-\${cat.id}" style="padding:0 12px 4px;">
        \${allItems.map(item=>{
          const isSel=selectedItems.includes(item);
          const pr=priceMap[item]||"";
          return\`<div class="priced-item-row">
            <input type="checkbox" class="booking-item-check" data-cat="\${cat.id}" value="\${escHtml(item)}"
              \${isSel?"checked":""}
              onchange="onItemCheck(this,'\${cat.id}')">
            <span class="priced-item-label">\${escHtml(item)}</span>
            <div>
              <div class="price-r-label">R Price</div>
              <input type="number" class="priced-item-price" placeholder="0.00" min="0" step="0.01"
                data-item="\${escHtml(item)}"
                value="\${pr||""}"
                oninput="recalcBookingTotal()">
            </div>
          </div>\`;
        }).join("")}
        <input class="inv-custom-input" placeholder="+ Add custom item..." style="margin:6px 0;"
          onkeydown="if(event.key==='Enter')addCustomBookingItem('\${cat.id}',this)">
      </div>
    </div>\`;
  }).join("");
  recalcBookingTotal();
}
function togglePriceCat(id,header){
  const body=document.getElementById(id);
  body.classList.toggle("open");
  const arrow=header.querySelector(".price-cat-toggle");
  if(arrow)arrow.textContent=body.classList.contains("open")?"▴":"▾";
}
function onItemCheck(cb,catId){
  recalcBookingTotal();
  // Update count badge
  const allChecks=document.querySelectorAll(\`.booking-item-check[data-cat="\${catId}"]:checked\`);
  const el=document.getElementById("bcat-cnt-"+catId);
  if(el)el.textContent=allChecks.length>0?allChecks.length+" selected":"";
}
function recalcBookingTotal(){
  const rows=[...document.querySelectorAll(".priced-item-row")];
  let total=0,count=0;
  rows.forEach(row=>{
    const cb=row.querySelector(".booking-item-check");
    const pr=row.querySelector(".priced-item-price");
    if(cb&&cb.checked&&pr){
      const v=parseFloat(pr.value)||0;
      total+=v;
      count++;
    }
  });
  const discount=parseFloat(document.getElementById("f-discount")?.value)||0;
  const net=Math.max(0,total-discount);
  const bar=document.getElementById("booking-total-bar");
  if(bar){
    bar.style.display=count>0||discount>0?"block":"none";
    const ctEl=document.getElementById("bt-count");
    const stEl=document.getElementById("bt-subtotal");
    if(ctEl)ctEl.textContent=count+" item"+(count!==1?"s":"");
    if(stEl)stEl.textContent=fmtR(net);
  }
  // Auto-fill deposit field to 50% if empty
  const depReq=document.getElementById("f-deposit-req");
  if(depReq&&!depReq.dataset.touched&&net>0){
    depReq.value=Math.round(net*0.5);
  }
}
function toggleInvSelectCat(id,header){
  const body=document.getElementById(id);
  body.classList.toggle("open");
  const arrow=header.querySelector("span:last-child");
  if(arrow)arrow.textContent=body.classList.contains("open")?"▴":"▾";
}
// updateBookingSelCount handled by onItemCheck
function addCustomBookingItem(catId,input){
  const val=input.value.trim();if(!val)return;
  if(!customItems[catId])customItems[catId]=[];
  if(!customItems[catId].includes(val)){
    customItems[catId].push(val);
    saveAll();
    const selectedItems=getSelectedBookingItems();
    buildBookingInventory([...selectedItems,val]);
    // Re-open that category
    const body=document.getElementById("bcat-"+catId);
    if(body&&!body.classList.contains("open")){body.classList.add("open");}
  }
}
function getSelectedBookingItems(){
  const rows=[...document.querySelectorAll(".priced-item-row")];
  const result=[];
  rows.forEach(row=>{
    const cb=row.querySelector(".booking-item-check");
    const pr=row.querySelector(".priced-item-price");
    if(cb&&cb.checked){
      result.push({name:cb.value,price:parseFloat(pr?.value)||0});
    }
  });
  // Also get any non-priced items still using old class
  document.querySelectorAll(".invoice-item-check:checked").forEach(c=>{
    if(!result.find(r=>r.name===c.value))result.push({name:c.value,price:0});
  });
  return result;
}
function getSelectedBookingItemNames(){
  return getSelectedBookingItems().map(i=>i.name||i);
}
function escHtml(s){return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#39;");}

/* ══════════ EDIT ITEM ══════════ */
function openEditItem(catId,catLabel,currentName,btn){
  editItemCtx={catId,catLabel,currentName,btn};
  document.getElementById("edit-item-cat").value=catLabel;
  document.getElementById("edit-item-name").value=currentName;
  document.getElementById("modal-edit-item").classList.add("open");
}
function closeEditItem(){document.getElementById("modal-edit-item").classList.remove("open");}
function saveEditedItem(){
  const newName=document.getElementById("edit-item-name").value.trim();
  if(!newName)return;
  const{catId,currentName}=editItemCtx;
  // Update in customItems if it's a custom item
  if(customItems[catId]){
    const idx=customItems[catId].indexOf(currentName);
    if(idx>-1){customItems[catId][idx]=newName;saveAll();}
  }
  // Rebuild
  const selectedItems=getSelectedBookingItems().map(i=>i===currentName?newName:i);
  buildBookingInventory(selectedItems);
  closeEditItem();
}

/* ══════════ BOOKING OPEN/SAVE ══════════ */
function openBook(id=null,presetDate=null){
  editId=id;
  const b=id?bookings.find(x=>+x.id===+id):null;
  document.getElementById("modal-book-title").textContent=id?"Edit Booking":"New Booking";
  document.getElementById("f-name").value=b?b.name||"":"";
  document.getElementById("f-phone").value=b?b.phone||"":"";
  document.getElementById("f-addr").value=b?b.addr||"":"";
  document.getElementById("f-date").value=b?b.date||"":(presetDate||today());
  document.getElementById("f-edate").value=b?b.edate||"":(presetDate||"");
  document.getElementById("f-status").value=b?b.status||"pending":"pending";
  document.getElementById("f-setup").value=b?b.setup||"":"";
  document.getElementById("f-notes").value=b?b.notes||"":"";
  document.getElementById("f-value").value=b?b.value||"":"";
  document.getElementById("f-deposit").value=b?b.depositPaid||"":"";
  document.getElementById("f-delivery-time").value=b?b.deliveryTime||"":"";
  document.getElementById("f-collection-time").value=b?b.collectionTime||"":"";
  document.getElementById("f-extra-custom").value=b?b.extraCustom||"":"";
  document.getElementById("smart-paste").value="";
  const pi=b&&Array.isArray(b.pricedItems)?b.pricedItems:(b&&Array.isArray(b.items)?b.items.map(i=>({name:i,price:0})):[]);
  buildBookingInventory(pi.map(i=>i.name||i),pi);
  // Restore discount/deposit
  if(document.getElementById("f-discount"))document.getElementById("f-discount").value=b?b.discount||"":"";
  if(document.getElementById("f-deposit-req"))document.getElementById("f-deposit-req").value=b?b.depositPaid||"":"";
  document.getElementById("modal-book").classList.add("open");
}
function saveBook(){
  const name=document.getElementById("f-name").value.trim();
  if(!name){alert("Please enter client name.");return;}
  const pricedItems=getSelectedBookingItems(); // [{name,price}]
  const custom=document.getElementById("f-extra-custom").value.trim();
  if(custom)custom.split(",").map(s=>s.trim()).filter(Boolean).forEach(s=>{
    if(!pricedItems.find(i=>i.name===s))pricedItems.push({name:s,price:0});
  });
  // Auto-calc total from priced items
  const discount=parseFloat(document.getElementById("f-discount")?.value)||0;
  const itemTotal=pricedItems.reduce((s,i)=>s+(i.price||0),0);
  const autoTotal=Math.max(0,itemTotal-discount);
  const depositReq=parseFloat(document.getElementById("f-deposit-req")?.value)||0;
  const bk={
    id:editId||Date.now(),name,
    phone:document.getElementById("f-phone").value.trim(),
    addr:document.getElementById("f-addr").value.trim(),
    date:document.getElementById("f-date").value,
    edate:document.getElementById("f-edate").value,
    status:document.getElementById("f-status").value,
    pricedItems, // new: array of {name,price}
    items:pricedItems.map(i=>i.name), // backward compat
    extraCustom:document.getElementById("f-extra-custom").value.trim(),
    discount,
    value:autoTotal||+document.getElementById("f-value")?.value||0,
    depositPaid:depositReq,
    deliveryTime:document.getElementById("f-delivery-time").value||"",
    collectionTime:document.getElementById("f-collection-time").value||"",
    setup:document.getElementById("f-setup").value.trim(),
    notes:document.getElementById("f-notes").value.trim(),
  };
  if(editId)bookings=bookings.map(b=>+b.id===+editId?bk:b);else bookings.push(bk);
  saveAll();closeBook();renderDashboard();renderBookings();
}
function closeBook(){document.getElementById("modal-book").classList.remove("open");editId=null;}

/* ══════════ SMART FILL ══════════ */
function smartFill(){
  const txt=document.getElementById("smart-paste").value.trim();if(!txt){alert("Paste some text first!");return;}
  const nm=txt.match(/(?:name[:\\-\\s]+|for[:\\s]+|booking for[:\\s]+)([A-Z][a-z]+(?: [A-Z][a-z]+)?)/i)||txt.match(/^([A-Z][a-z]+(?: [A-Z][a-z]+)?)[,\\n]/m);
  if(nm)document.getElementById("f-name").value=nm[1];
  const ph=txt.match(/(?:0|\\+27)[\\s-]?\\d{2}[\\s-]?\\d{3}[\\s-]?\\d{4}/);
  if(ph)document.getElementById("f-phone").value=ph[0].replace(/[\\s-]/g,"");
  const months={jan:1,feb:2,mar:3,apr:4,may:5,jun:6,jul:7,aug:8,sep:9,oct:10,nov:11,dec:12};
  const dt=txt.match(/(\\d{1,2})(?:st|nd|rd|th)?\\s+(Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)/i);
  if(dt){const mo=months[dt[2].toLowerCase().slice(0,3)];if(mo)document.getElementById("f-date").value=new Date().getFullYear()+"-"+pad(mo)+"-"+pad(+dt[1]);}
  const addr=txt.match(/(\\d+\\s+[A-Za-z\\s]+(?:road|rd|street|st|avenue|ave|drive|dr|lane|close|crescent)[,\\s]+[A-Za-z\\s]+)/i)||txt.match(/address[:\\s]+([^\\n]+)/i)||txt.match(/venue[:\\s]+([^\\n]+)/i);
  if(addr)document.getElementById("f-addr").value=addr[1].trim();
}

/* ══════════ DELIVERY HUB ══════════ */
function renderDeliveries(){
  const from=document.getElementById("wk-from").value;
  const to=document.getElementById("wk-to").value;
  if(!from||!to){document.getElementById("delivery-list").innerHTML='<div class="empty"><div class="empty-icon">📅</div><div style="font-size:14px;font-weight:600;">Select a date range above</div></div>';return;}
  const dates=[];
  let cur=new Date(from+"T00:00:00"),end=new Date(to+"T00:00:00");
  while(cur<=end){dates.push(cur.toISOString().split("T")[0]);cur.setDate(cur.getDate()+1);}
  let html="";
  dates.forEach(ds=>{
    const dayBooks=bookings.filter(b=>{
      if(b.status==="cancelled")return false;if(!b.date)return false;
      return ds>=b.date&&ds<=(b.edate||b.date);
    }).sort((a,b)=>((a.deliveryTime||"99:99")).localeCompare((b.deliveryTime||"99:99")));
    if(!dayBooks.length)return;
    const dn=new Date(ds+"T00:00:00").toLocaleDateString("en-ZA",{weekday:"long",day:"numeric",month:"long"});
    html+=\`<div style="margin-bottom:12px;">
      <div class="wk-day-header">
        <span>🗓️ \${dn}</span>
        <span class="wk-day-count">\${dayBooks.length} event\${dayBooks.length!==1?"s":""}</span>
      </div>
      <div class="wk-day-body">\${dayBooks.map((b,i)=>delivCard(b,i+1,ds)).join("")}</div>
    </div>\`;
  });
  if(!html)html=\`<div class="empty"><div class="empty-icon">🌸</div><div style="font-size:14px;font-weight:600;color:var(--gray);">No events in this range</div></div>\`;
  document.getElementById("delivery-list").innerHTML=html;
}
function delivCard(b,num,ds){
  const isDeliv=b.date===ds,isCollect=b.edate&&b.edate===ds&&b.edate!==b.date;
  let tag="";
  if(isDeliv&&isCollect)tag=\`<span class="deliv-tag" style="background:var(--pk);color:#fff;">📦 Setup & Breakdown</span>\`;
  else if(isDeliv)tag=\`<span class="deliv-tag" style="background:#2e7d32;color:#fff;">🚚 Setup</span>\`;
  else if(isCollect)tag=\`<span class="deliv-tag" style="background:#1565c0;color:#fff;">🔄 Breakdown</span>\`;
  else tag=\`<span class="deliv-tag" style="background:var(--pk2);color:#fff;">📍 Active Event</span>\`;
  const items=Array.isArray(b.items)&&b.items.length?b.items.join(" · "):"";
  return\`<div class="book-card \${b.status}" style="cursor:default;">
    <div style="display:flex;align-items:flex-start;justify-content:space-between;margin-bottom:8px;">
      <div>
        <div style="display:flex;align-items:center;gap:6px;margin-bottom:4px;">
          <span style="background:#f0f0f0;border-radius:50%;width:22px;height:22px;display:flex;align-items:center;justify-content:center;font-size:11px;font-weight:900;">\${num}</span>
          <span class="book-name">\${b.name||"?"}</span>
        </div>
        <div>\${tag}</div>
      </div>
      <span class="badge badge-\${statusBadge(b.status)}">\${statusLabel(b.status)}</span>
    </div>
    \${items?\`<div class="book-meta">📦 \${items}</div>\`:""}
    <div class="book-meta">📍 \${b.addr||"—"}</div>
    <div class="book-meta">📞 \${b.phone||"—"}</div>
    \${b.setup?\`<div class="book-meta" style="color:#1565c0;">📋 \${b.setup}</div>\`:""}
    <div class="time-grid">
      <div><div class="time-lbl" style="color:#2e7d32;">🚚 Start Time</div>
        <input type="time" value="\${b.deliveryTime||""}" style="border-color:#a5d6a7;color:#2e7d32;background:#f0fdf4;padding:7px 9px;font-size:13px;font-weight:700;" onchange="updateField(\${b.id},'deliveryTime',this.value);renderDeliveries();" onclick="event.stopPropagation()">
      </div>
      <div><div class="time-lbl" style="color:#1565c0;">🔄 End Time</div>
        <input type="time" value="\${b.collectionTime||""}" style="border-color:#90caf9;color:#1565c0;background:#e3f2fd;padding:7px 9px;font-size:13px;font-weight:700;" onchange="updateField(\${b.id},'collectionTime',this.value);renderDeliveries();" onclick="event.stopPropagation()">
      </div>
    </div>
    <div class="book-actions" style="margin-top:8px;">
      \${b.phone?\`<button class="btn btn-dgreen btn-xs" onclick="window.location.href='tel:\${sanitizePhone(b.phone||"")}'">📞 Call</button>\`:""}
      \${b.phone?\`<button class="btn btn-wa btn-xs" onclick="window.open('https://wa.me/'+sanitizePhone('\${b.phone||""}'),'_blank')">💬 WA</button>\`:""}
      \${b.addr?\`<button class="btn btn-xs btn-nav-orange" onclick="window.open('https://www.google.com/maps/dir/?api=1&destination='+encodeURIComponent('\${b.addr||""}'),'_blank')">🗺️ Nav</button>\`:""}
      <button class="btn btn-xs \${b.status==="done"?"btn-dblue":"btn-green"}" onclick="quickStatus(\${b.id},b.status==='done'?'confirmed':'done')">\${b.status==="done"?"↩ Undo":"✔️ Done"}</button>
    </div>
  </div>\`;
}
function updateField(id,field,val){const b=bookings.find(x=>+x.id===+id);if(!b)return;b[field]=val;saveAll();}

/* ══════════ INVOICE SYSTEM ══════════ */
function buildInvoiceInventory(selectedItems, pricedItems){
  const priceMap={};
  if(Array.isArray(pricedItems))pricedItems.forEach(p=>{if(p&&p.name)priceMap[p.name]=p.price||0;});
  const container=document.getElementById("inv-services-list");
  container.innerHTML=INVENTORY_CATS.map(cat=>{
    const allItems=getAllItemsForCat(cat.id);
    const selCount=allItems.filter(i=>selectedItems.includes(i)).length;
    return\`<div style="border:1.5px solid var(--gray-mid);border-radius:10px;margin-bottom:8px;overflow:hidden;">
      <div class="price-cat-header" style="padding:10px 12px;background:linear-gradient(90deg,var(--pk-light),#FDF8F5);" onclick="togglePriceCat('icat-\${cat.id}',this)">
        <span class="price-cat-title">\${cat.label}</span>
        <span style="font-size:10px;color:var(--pk2);font-weight:700;" id="icat-cnt-\${cat.id}">\${selCount>0?selCount+" selected":""}</span>
        <span class="price-cat-toggle">▾</span>
      </div>
      <div class="price-cat-body" id="icat-\${cat.id}" style="padding:0 12px 4px;">
        \${allItems.map(item=>{
          const isSel=selectedItems.includes(item);
          const pr=priceMap[item]||"";
          return\`<div class="priced-item-row">
            <input type="checkbox" class="invoice-item-check" data-cat="\${cat.id}" value="\${escHtml(item)}"
              \${isSel?"checked":""}
              onchange="updateInvSelCount('\${cat.id}')">
            <span class="priced-item-label">\${escHtml(item)}</span>
            <div>
              <div class="price-r-label">R Price</div>
              <input type="number" class="inv-priced-item-price" placeholder="0.00" min="0" step="0.01"
                data-item="\${escHtml(item)}"
                value="\${pr||""}">
            </div>
          </div>\`;
        }).join("")}
        <input class="inv-custom-input" placeholder="+ Add custom item..." style="margin:6px 0;"
          onkeydown="if(event.key==='Enter')addCustomInvoiceItem('\${cat.id}',this)">
      </div>
    </div>\`;
  }).join("");
}
function updateInvSelCount(catId){
  const checks=document.querySelectorAll(\`.invoice-item-check[data-cat="\${catId}"]:checked\`);
  const el=document.getElementById("icat-cnt-"+catId);
  if(el)el.textContent=checks.length>0?checks.length+" selected":"";
}
function addCustomInvoiceItem(catId,input){
  const val=input.value.trim();if(!val)return;
  if(!customItems[catId])customItems[catId]=[];
  if(!customItems[catId].includes(val)){
    customItems[catId].push(val);
    saveAll();
    const selectedItems=getSelectedInvoiceItems();
    buildInvoiceInventory([...selectedItems,val]);
  }
}
function getSelectedInvoiceItems(){
  const rows=[...document.querySelectorAll("#inv-services-list .priced-item-row")];
  const result=[];
  rows.forEach(row=>{
    const cb=row.querySelector(".invoice-item-check");
    const pr=row.querySelector(".inv-priced-item-price");
    if(cb&&cb.checked){result.push({name:cb.value,price:parseFloat(pr?.value)||0});}
  });
  return result;
}

function openStandaloneInvoice(){
  invoiceBookingId=null;
  document.getElementById("invoice-inputs").style.display="block";
  document.getElementById("invoice-preview").style.display="none";
  document.getElementById("inv-client-name").value="";
  document.getElementById("inv-client-phone").value="";
  document.getElementById("inv-company").value="";
  document.getElementById("inv-reg").value="";
  document.getElementById("inv-vat-num").value="";
  document.getElementById("inv-num").value="INV-"+String(invCounter).padStart(3,"0");
  document.getElementById("inv-date").value=today();
  document.getElementById("inv-event-date").value="";
  document.getElementById("inv-event-time").value="";
  document.getElementById("inv-venue").value="";
  document.getElementById("inv-total").value="";
  document.getElementById("inv-deposit").value="";
  document.getElementById("inv-vat").value="none";
  document.getElementById("inv-notes").value="";
  document.querySelectorAll(".inv-note-check").forEach(c=>c.checked=false);
  buildInvoiceInventory([]);
  switchInvTab("new");
  document.getElementById("modal-invoice").classList.add("open");
}
function openInvoiceFromBooking(id){
  invoiceBookingId=id;
  const b=bookings.find(x=>+x.id===+id);
  document.getElementById("invoice-inputs").style.display="block";
  document.getElementById("invoice-preview").style.display="none";
  document.getElementById("inv-client-name").value=b?b.name||"":"";
  document.getElementById("inv-client-phone").value=b?b.phone||"":"";
  document.getElementById("inv-company").value="";
  document.getElementById("inv-reg").value="";
  document.getElementById("inv-vat-num").value="";
  document.getElementById("inv-num").value="INV-"+String(invCounter).padStart(3,"0");
  document.getElementById("inv-date").value=today();
  document.getElementById("inv-event-date").value=b?b.date||"":"";
  document.getElementById("inv-event-time").value=b?b.deliveryTime||"":"";
  document.getElementById("inv-venue").value=b?b.addr||"":"";
  document.getElementById("inv-total").value=b?b.value||"":"";
  document.getElementById("inv-deposit").value=b?b.depositPaid||"":"";
  document.getElementById("inv-vat").value="none";
  document.getElementById("inv-notes").value="";
  document.querySelectorAll(".inv-note-check").forEach(c=>c.checked=false);
  const bpi=b&&Array.isArray(b.pricedItems)?b.pricedItems:(b&&Array.isArray(b.items)?b.items.map(i=>({name:i,price:0})):[]);
  buildInvoiceInventory(bpi.map(i=>i.name||i),bpi);
  // Pre-fill total from booking
  if(b&&b.value)document.getElementById("inv-total").value=b.value;
  if(b&&b.depositPaid)document.getElementById("inv-deposit").value=b.depositPaid;
  switchInvTab("new");
  setDocType("invoice");
  document.getElementById("modal-invoice").classList.add("open");
}
function closeInvoice(){document.getElementById("modal-invoice").classList.remove("open");}
function setDocType(t){
  docType=t;
  document.getElementById("doc-invoice-btn").className="btn btn-sm "+(t==="invoice"?"btn-pk":"btn-ghost");
  document.getElementById("doc-quote-btn").className="btn btn-sm "+(t==="quote"?"btn-pk":"btn-ghost");
  document.getElementById("doc-invoice-btn").style.width="100%";
  document.getElementById("doc-quote-btn").style.width="100%";
}
function switchInvTab(t){
  document.getElementById("inv-pane-new").style.display=t==="new"?"block":"none";
  document.getElementById("inv-pane-history").style.display=t==="history"?"block":"none";
  document.getElementById("imtab-new").className="inv-modal-tab"+(t==="new"?" active":"");
  document.getElementById("imtab-history").className="inv-modal-tab"+(t==="history"?" active":"");
  if(t==="history")renderInvoiceHistory("inv-history-list");
}
function backToInputs(){document.getElementById("invoice-inputs").style.display="block";document.getElementById("invoice-preview").style.display="none";}

function generateInvoice(){
  const clientName=document.getElementById("inv-client-name").value.trim();
  if(!clientName){alert("Please enter client name.");return;}
  const isQ=docType==="quote";
  const invNum=document.getElementById("inv-num").value||("INV-"+String(invCounter).padStart(3,"0"));
  const invDate=document.getElementById("inv-date").value;
  const eventDate=document.getElementById("inv-event-date").value;
  const eventTime=document.getElementById("inv-event-time").value;
  const venue=document.getElementById("inv-venue").value;
  const clientPhone=document.getElementById("inv-client-phone").value;
  const company=document.getElementById("inv-company").value;
  const companyReg=document.getElementById("inv-reg").value;
  const vatNum=document.getElementById("inv-vat-num").value;
  const total=parseFloat(document.getElementById("inv-total").value)||0;
  const deposit=parseFloat(document.getElementById("inv-deposit").value)||0;
  const vatOpt=document.getElementById("inv-vat").value;
  const additionalNotes=document.getElementById("inv-notes").value.trim();
  const pricedSel=getSelectedInvoiceItems(); // [{name,price}]
  const customItms=document.getElementById("inv-custom-items").value.trim();
  if(customItms)customItms.split(",").map(s=>s.trim()).filter(Boolean).forEach(s=>{
    if(!pricedSel.find(i=>i.name===s))pricedSel.push({name:s,price:0});
  });
  const selectedItems=pricedSel; // use pricedSel going forward
  const tickedNotes=[...document.querySelectorAll(".inv-note-check:checked")].map(cb=>NOTE_TEXT[cb.value]).filter(Boolean);

  // If no manual total entered, calculate from line items
  const lineTotal=pricedSel.reduce((s,i)=>s+(i.price||0),0);
  const effectiveTotal=total>0?total:lineTotal;
  let subtotal=effectiveTotal,vatAmt=0,grand=effectiveTotal;
  if(vatOpt==="excluded"){vatAmt=effectiveTotal*0.15;grand=effectiveTotal+vatAmt;subtotal=effectiveTotal;}
  else if(vatOpt==="included"){vatAmt=effectiveTotal/1.15*0.15;subtotal=effectiveTotal/1.15;grand=effectiveTotal;}
  const grandFull=grand;
  const balance=grandFull-deposit;

  const bizName=getCfg("biz-name","Unfailing Love Events");
  const cfgEmail=getCfg("email","");
  const cfgPhone=getCfg("phone","");
  const cfgWeb=getCfg("web","");
  const cfgBank=getCfg("bank","Capitec Business");
  const cfgSwift=getCfg("swift","CABLZAJJ");
  const cfgAcName=getCfg("acname","Unfailing Love Events");
  const cfgAcNum=getCfg("acnum","1054971994");

  const html=\`
    <div class="inv-header">
      <div>
        <div class="inv-logo">🐚 \${bizName} 🐚</div>
        <div style="font-size:11px;color:var(--gray);margin-top:3px;font-style:italic;">Where every event is crafted with love</div>
        \${cfgPhone?\`<div style="font-size:11px;color:var(--gray);">\${cfgPhone}</div>\`:""}
        \${cfgEmail?\`<div style="font-size:11px;color:var(--gray);">\${cfgEmail}</div>\`:""}
      </div>
      <div style="text-align:right;">
        <div style="font-size:13px;font-weight:700;color:var(--pk2);">\${isQ?"QUOTATION":"TAX INVOICE"}</div>
        <div style="font-size:14px;font-weight:900;color:var(--dark);">\${invNum}</div>
        <div style="font-size:12px;color:var(--gray);">\${fmtDate(invDate)}</div>
      </div>
    </div>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:14px;">
      <div class="inv-section">
        <div class="inv-section-title">Bill To</div>
        <div style="font-weight:700;font-size:14px;">\${clientName}</div>
        \${clientPhone?\`<div style="font-size:12px;color:var(--gray);">\${clientPhone}</div>\`:""}
        \${company?\`<div style="font-size:12px;color:var(--gray);">\${company}</div>\`:""}
        \${companyReg?\`<div style="font-size:11px;color:var(--gray);">Reg: \${companyReg}</div>\`:""}
        \${vatNum?\`<div style="font-size:11px;color:var(--gray);">VAT: \${vatNum}</div>\`:""}
      </div>
      <div class="inv-section">
        <div class="inv-section-title">Event Details</div>
        \${eventDate?\`<div style="font-size:12px;"><strong>\${fmtDate(eventDate)}</strong>\${eventTime?" at "+eventTime:""}</div>\`:""}
        \${venue?\`<div style="font-size:12px;color:var(--gray);">\${venue}</div>\`:""}
      </div>
    </div>
    \${pricedSel.length?\`<div class="inv-section">
      <div class="inv-section-title">Services & Items</div>
      \${pricedSel.map(item=>\`<div class="inv-row">
        <span>\${item.name}</span>
        <span style="font-weight:700;">\${item.price>0?fmtR(item.price):'<span style="color:var(--gray);font-size:11px;">Included</span>'}</span>
      </div>\`).join("")}
      \${pricedSel.some(i=>i.price>0)?\`<div class="inv-row" style="font-weight:700;color:var(--dark);border-top:1.5px solid var(--gray-mid);margin-top:4px;padding-top:8px;">
        <span>Items Subtotal</span><span>\${fmtR(lineTotal)}</span>
      </div>\`:""}
    </div>\`:""}
    <div class="inv-section">
      <div class="inv-section-title">Pricing</div>
      \${vatOpt!=="none"?\`<div class="inv-row"><span>Subtotal</span><span>\${fmtR(subtotal.toFixed(2))}</span></div><div class="inv-row"><span>VAT (15%)</span><span>\${fmtR(vatAmt.toFixed(2))}</span></div>\`:""}
      <div class="inv-total-box"><span style="font-size:13px;font-weight:700;">\${isQ?"Quoted Total":"Total Amount"}</span><span style="font-size:20px;font-weight:900;">\${fmtR(grandFull.toFixed(2))}</span></div>
      \${deposit>0&&!isQ?\`<div class="inv-row" style="margin-top:8px;"><span>Deposit Paid</span><span style="color:var(--green);font-weight:700;">− \${fmtR(deposit)}</span></div><div class="inv-balance-box"><span style="font-size:13px;font-weight:700;">Balance Due</span><span style="font-size:20px;font-weight:900;">\${fmtR(balance.toFixed(2))}</span></div>\`:""}
    </div>
    \${tickedNotes.length?\`<div class="inv-section"><div class="inv-section-title">Important Notes</div><div style="font-size:12px;color:#444;line-height:2.0;">\${tickedNotes.map(n=>\`<div>\${n}</div>\`).join("")}</div></div>\`:""}
    \${additionalNotes?\`<div class="inv-section"><div class="inv-section-title">Additional Notes</div><div style="font-size:12px;color:#444;line-height:1.6;">\${additionalNotes}</div></div>\`:""}
    <div class="inv-footer">
      <div style="background:#f9fafb;border-radius:8px;padding:10px;margin-bottom:10px;text-align:left;">
        <div style="font-weight:700;color:#111827;font-size:12px;margin-bottom:4px;">🏦 Banking Details</div>
        <div>Bank: <strong>\${cfgBank}</strong></div>
        <div>BIC/Swift: <strong>\${cfgSwift}</strong></div>
        <div>Account Holder: <strong>\${cfgAcName}</strong></div>
        <div>Account Number: <strong>\${cfgAcNum}</strong></div>
        <div>Reference: <strong>\${clientName} — \${eventDate?fmtDate(eventDate):invNum}</strong></div>
      </div>
      Thank you for choosing \${bizName}!<br>
      \${cfgEmail?cfgEmail+" · ":""} \${cfgPhone?cfgPhone:""}\${cfgWeb?"<br>"+cfgWeb:""}
    </div>
    \${TC_TEXT}\`;

  document.getElementById("invoice-content").innerHTML=html;
  document.getElementById("invoice-inputs").style.display="none";
  document.getElementById("invoice-preview").style.display="block";
  invCounter++;
  const checkedNotes=[...document.querySelectorAll(".inv-note-check:checked")].map(cb=>cb.value);
  saveInvoiceToHistory({
    id:Date.now(),num:invNum,type:isQ?"quote":"invoice",date:invDate||today(),
    clientName,total:document.getElementById("inv-total").value||"",
    deposit:document.getElementById("inv-deposit").value||"",
    vatOpt,notes:additionalNotes,checkedNotes,selectedItems:pricedSel,html
  });
  saveAll();
}
function downloadInvoice(){
  const content=document.getElementById("invoice-content").innerHTML;
  const invNum=document.getElementById("inv-num").value||"document";
  const bizName=getCfg("biz-name","Unfailing Love Events");
  triggerDownload(wrapInvoiceHTML(content,bizName),invNum.replace(/\\s+/g,"-")+".html");
}
function wrapInvoiceHTML(content,title){
  return\`<!DOCTYPE html><html><head><meta charset="UTF-8"><title>\${title}</title>
  <style>@import url('https://fonts.googleapis.com/css2?family=Cormorant+Garamond:ital,wght@0,400;0,600;0,700;1,400;1,600&family=Jost:wght@300;400;500;600;700&display=swap');
  body{font-family:'Jost',sans-serif;padding:30px;max-width:700px;margin:0 auto;color:#1a1a2e;}
  .inv-header{display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:16px;padding-bottom:14px;border-bottom:3px solid #C8907E;}
  .inv-logo{font-family:'Cormorant Garamond',Georgia,serif;font-size:20px;font-weight:600;color:#C8907E;font-style:italic;}
  .inv-section{margin-bottom:14px;}
  .inv-section-title{font-size:10px;font-weight:700;color:#6b7280;text-transform:uppercase;letter-spacing:1px;margin-bottom:6px;}
  .inv-row{display:flex;justify-content:space-between;padding:7px 0;border-bottom:1px solid #f3f4f6;font-size:13px;}
  .inv-total-box{background:linear-gradient(135deg,#C8907E,#C8907E);color:#fff;border-radius:10px;padding:12px 16px;display:flex;justify-content:space-between;align-items:center;margin-top:8px;}
  .inv-balance-box{background:#dcfce7;color:#16a34a;border-radius:10px;padding:12px 16px;display:flex;justify-content:space-between;align-items:center;margin-top:6px;}
  .inv-footer{margin-top:16px;padding-top:12px;border-top:1px solid #e5e7eb;font-size:11px;color:#6b7280;text-align:center;line-height:1.6;}
  .tc-section{margin-top:16px;padding-top:14px;border-top:2px solid #F9C8DC;font-size:10.5px;color:#444;line-height:1.7;}
  .tc-title{font-family:'Cormorant Garamond',Georgia,serif;font-size:13px;font-weight:600;color:#C8907E;margin-bottom:8px;text-align:center;font-style:italic;}
  .tc-heading{font-weight:700;font-size:10.5px;color:#1a1a2e;margin:8px 0 3px;text-transform:uppercase;letter-spacing:0.5px;}
  @media print{body{padding:10px;}}</style>
  </head><body>\${content}</body></html>\`;
}
function triggerDownload(html,filename){
  const blob=new Blob([html],{type:"text/html;charset=utf-8;"});
  const url=URL.createObjectURL(blob);
  const a=document.createElement("a");a.href=url;a.download=filename;a.click();URL.revokeObjectURL(url);
}

/* ══════════ INVOICE HISTORY ══════════ */
function saveInvoiceToHistory(inv){
  const all=lsGet("ul_invh",[]);
  all.unshift(inv);
  lsSet("ul_invh",all.slice(0,100));
}
function renderInvoiceHistory(containerId){
  const all=lsGet("ul_invh",[]);
  const el=document.getElementById(containerId);
  if(!all.length){el.innerHTML='<div style="color:var(--gray);font-size:13px;text-align:center;padding:20px;">No saved documents yet</div>';return;}
  el.innerHTML=all.map(inv=>\`
    <div class="inv-hist-item">
      <div>
        <div class="inv-hist-num">\${inv.num||"—"}</div>
        <div class="inv-hist-meta">\${inv.clientName||"Unknown"} · \${fmtDate(inv.date)} · \${inv.total?"R"+inv.total:""}</div>
      </div>
      <div style="display:flex;gap:6px;align-items:center;">
        <span class="inv-hist-badge \${inv.type==="quote"?"inv-hist-quote":"inv-hist-invoice"}">\${inv.type==="quote"?"Quote":"Invoice"}</span>
        <button class="btn btn-pk-light btn-xs" onclick="viewSavedInvoice(\${inv.id},'\${containerId}')">View</button>
      </div>
    </div>\`).join("");
}
function renderInvoicesPage(){
  renderInvoiceHistory("inv-history-list-main");
}
function viewSavedInvoice(id,fromContainer){
  const all=lsGet("ul_invh",[]);
  const inv=all.find(i=>+i.id===+id);
  if(!inv)return;
  currentHistoryInvId=id;
  if(fromContainer==="inv-history-list-main"){
    // Show in a new modal-like card within the invoices page — for simplicity open the invoice modal
    openInvoiceModalHistory(inv);
  }else{
    // From within the invoice modal history tab
    document.getElementById("inv-history-list").style.display="none";
    document.getElementById("inv-history-viewer").style.display="block";
    document.getElementById("inv-hist-viewer-title").textContent=inv.num||"Document";
    document.getElementById("inv-hist-viewer-content").innerHTML=inv.html||"";
  }
}
function openInvoiceModalHistory(inv){
  document.getElementById("invoice-inputs").style.display="none";
  document.getElementById("invoice-preview").style.display="none";
  document.getElementById("inv-history-viewer").style.display="block";
  document.getElementById("inv-history-list").style.display="none";
  document.getElementById("inv-hist-viewer-title").textContent=inv.num||"Document";
  document.getElementById("inv-hist-viewer-content").innerHTML=inv.html||"";
  switchInvTab("history");
  document.getElementById("modal-invoice").classList.add("open");
}
function closeHistoryViewer(){
  document.getElementById("inv-history-viewer").style.display="none";
  document.getElementById("inv-history-list").style.display="block";
  renderInvoiceHistory("inv-history-list");
}
function downloadSavedInvoice(){
  const all=lsGet("ul_invh",[]);
  const inv=all.find(i=>+i.id===+currentHistoryInvId);
  if(!inv)return;
  const bizName=getCfg("biz-name","Unfailing Love Events");
  triggerDownload(wrapInvoiceHTML(inv.html||"",bizName),(inv.num||"document").replace(/\\s+/g,"-")+".html");
}
function shareInvoiceWA(){
  const all=lsGet("ul_invh",[]);
  const inv=all.find(i=>+i.id===+currentHistoryInvId);
  if(!inv)return;
  const txt=\`Hi! Please find your \${inv.type==="quote"?"quotation":"invoice"} \${inv.num||""} from Unfailing Love Events. Total: R\${inv.total||"—"}. Please save and screenshot the downloaded file to view.\`;
  window.open("https://wa.me/?text="+encodeURIComponent(txt),"_blank");
}
function deleteSavedInvoice(){
  if(!confirm("Delete this saved document?"))return;
  const all=lsGet("ul_invh",[]);
  lsSet("ul_invh",all.filter(i=>+i.id!==+currentHistoryInvId));
  closeHistoryViewer();
}
function editFromViewer(){
  const all=lsGet("ul_invh",[]);
  const inv=all.find(i=>+i.id===+currentHistoryInvId);
  if(!inv)return;
  document.getElementById("inv-history-viewer").style.display="none";
  document.getElementById("invoice-inputs").style.display="block";
  document.getElementById("invoice-preview").style.display="none";
  switchInvTab("new");
  document.getElementById("inv-client-name").value=inv.clientName||"";
  document.getElementById("inv-num").value=inv.num||"";
  document.getElementById("inv-date").value=inv.date||today();
  document.getElementById("inv-total").value=inv.total||"";
  document.getElementById("inv-deposit").value=inv.deposit||"";
  document.getElementById("inv-vat").value=inv.vatOpt||"none";
  document.getElementById("inv-notes").value=inv.notes||"";
  document.querySelectorAll(".inv-note-check").forEach(c=>{c.checked=(inv.checkedNotes||[]).includes(c.value);});
  setDocType(inv.type==="quote"?"quote":"invoice");
  buildInvoiceInventory(inv.selectedItems||[]);
}

/* ══════════ ENQUIRIES ══════════ */
function renderEnquiries(){
  const all=lsGet('ul_enquiries',[]);
  const el=document.getElementById('enquiries-list');
  if(!all.length){el.innerHTML='<div style="color:var(--gray);font-size:13px;text-align:center;padding:20px;">No enquiries yet — share the booking form link with clients</div>';return;}
  el.innerHTML=all.map(e=>\`
    <div class="book-card pending" style="margin-bottom:10px;">
      <div style="display:flex;justify-content:space-between;align-items:flex-start;">
        <div>
          <div class="book-name">\${e.name||'—'} <span style="font-size:10px;font-weight:600;color:var(--gray);margin-left:4px;">\${e.ref||''}</span></div>
          <div class="book-meta">\${e.eventType||'—'} · For: \${e.forPerson||'—'}</div>
        </div>
        <span class="badge badge-pending">New</span>
      </div>
      <div class="book-meta">📅 \${e.date?fmtDate(e.date):'—'}\${e.time?' at '+e.time:''}</div>
      <div class="book-meta">👥 \${e.guests||'?'} guests · 📍 \${e.addr||'—'}</div>
      <div class="book-meta">📞 \${e.phone||'—'} · ✉️ \${e.email||'—'}</div>
      \${e.items&&e.items.length?\`<div class="book-meta" style="margin-top:4px;">📦 \${e.items.slice(0,4).join(' · ')}\${e.items.length>4?' +'+(e.items.length-4)+' more':''}</div>\`:''}
      \${e.notes?\`<div class="book-meta" style="color:var(--tq3);">💬 \${e.notes}</div>\`:''}
      <div class="book-actions" style="margin-top:8px;">
        <button class="btn btn-pk btn-xs" onclick="convertEnquiry('\${e.ref}')">➕ Create Booking</button>
        \${e.phone?\`<button class="btn btn-wa btn-xs" onclick="window.open('https://wa.me/'+sanitizePhone('\${e.phone}'),'_blank')">💬 WA</button>\`:''}
        <button class="btn btn-red btn-xs" onclick="deleteEnquiry('\${e.ref}')">🗑️</button>
      </div>
    </div>\`).join('');
}
function deleteEnquiry(ref){
  if(!confirm('Remove this enquiry?'))return;
  const all=lsGet('ul_enquiries',[]);
  lsSet('ul_enquiries',all.filter(e=>e.ref!==ref));
  renderEnquiries();
}
function clearEnquiries(){
  if(!confirm('Clear all enquiries?'))return;
  lsSet('ul_enquiries',[]);
  renderEnquiries();
}
function convertEnquiry(ref){
  const all=lsGet('ul_enquiries',[]);
  const e=all.find(x=>x.ref===ref);
  if(!e)return;
  // Pre-fill booking form with enquiry data
  openBook(null,e.date);
  setTimeout(()=>{
    document.getElementById('f-name').value=e.name||'';
    document.getElementById('f-phone').value=e.phone||'';
    document.getElementById('f-addr').value=e.addr||'';
    document.getElementById('f-date').value=e.date||'';
    document.getElementById('f-delivery-time').value=e.time||'';
    document.getElementById('f-notes').value=(e.eventType?'Event: '+e.eventType+'\\n':'')+(e.forPerson?'For: '+e.forPerson+'\\n':'')+(e.guests?'Guests: '+e.guests+'\\n':'')+(e.theme?'Theme: '+e.theme+'\\n':'')+(e.budget?'Budget: '+e.budget+'\\n':'')+(e.notes||'');
    // Pre-tick inventory items
    if(e.items&&e.items.length){
      buildBookingInventory(e.items);
    }
  },300);
}

/* ══════════ SETUP ══════════ */
function loadConfig(){
  const fields=["biz-name","phone","email","web","bank","swift","acname","acnum"];
  fields.forEach(k=>{const el=document.getElementById("cfg-"+k);if(el)el.value=getCfg(k,el.value);});
}
function saveConfig(){
  ["biz-name","phone","email","web","bank","swift","acname","acnum"].forEach(k=>{
    const el=document.getElementById("cfg-"+k);if(el)setCfg(k,el.value);
  });
  alert("✅ Details saved!");
}

/* ══════════ CLOSE MODALS ON BG CLICK ══════════ */
document.querySelectorAll(".modal-bg").forEach(mb=>{mb.addEventListener("click",e=>{if(e.target===mb)mb.classList.remove("open");});});

/* ══════════ AUTO-LOGIN IF SESSION VALID ══════════ */
(function(){
  if(sessionStorage.getItem("ul_auth")==="1"){loginApp();}
})();
</script>
</body>
</html>
`;

const LOGIN_PAGE = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">
<title>Unfailing Love Events</title>
<link href="https://fonts.googleapis.com/css2?family=Cormorant+Garamond:ital,wght@0,400;0,600;0,700;1,400;1,600&family=Jost:wght@300;400;500;600;700&display=swap" rel="stylesheet">
<style>
*{box-sizing:border-box;margin:0;padding:0;}
body{font-family:'Jost',sans-serif;background:linear-gradient(160deg,#120A08 0%,#251210 45%,#120E0C 100%);min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;padding:20px;}
.brand-wrap{text-align:center;margin-bottom:40px;}
.brand{font-family:'Cormorant Garamond',Georgia,serif;font-size:32px;font-weight:600;color:#fff;font-style:italic;letter-spacing:1px;}
.brand-sub{font-size:10px;color:rgba(255,255,255,0.35);letter-spacing:3px;text-transform:uppercase;margin-top:6px;}
.pin-area{width:100%;max-width:260px;}
.pin-label{font-size:10px;font-weight:600;color:rgba(255,255,255,0.4);text-align:center;margin-bottom:14px;text-transform:uppercase;letter-spacing:2px;}
.pin-dots{display:flex;justify-content:center;gap:14px;margin-bottom:24px;}
.pin-dot{width:14px;height:14px;border-radius:50%;background:rgba(255,255,255,0.12);border:2px solid rgba(255,255,255,0.2);transition:all 0.15s;}
.pin-dot.filled{background:#C8907E;border-color:#C8907E;}
.pin-pad{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;}
.pin-btn{background:rgba(255,255,255,0.07);border:1px solid rgba(255,255,255,0.1);border-radius:50%;width:64px;height:64px;font-family:'Jost',sans-serif;font-size:22px;font-weight:600;color:#fff;cursor:pointer;margin:0 auto;display:flex;align-items:center;justify-content:center;transition:all 0.1s;}
.pin-btn:active{background:rgba(200,144,126,0.3);transform:scale(0.93);}
.pin-error{color:#ffb3a0;font-size:12px;text-align:center;margin-top:12px;min-height:18px;font-weight:600;}
.footer{position:fixed;bottom:20px;font-size:10px;color:rgba(255,255,255,0.15);font-family:'Cormorant Garamond',serif;font-style:italic;}
</style>
</head>
<body>
<div class="brand-wrap">
  <div class="brand">Unfailing Love</div>
  <div class="brand-sub">Event Management · Private Access</div>
</div>
<div class="pin-area">
  <div class="pin-label">Enter Access Code</div>
  <div class="pin-dots">
    <div class="pin-dot" id="d0"></div>
    <div class="pin-dot" id="d1"></div>
    <div class="pin-dot" id="d2"></div>
    <div class="pin-dot" id="d3"></div>
  </div>
  <div class="pin-pad">
    <button class="pin-btn" onclick="p('1')">1</button>
    <button class="pin-btn" onclick="p('2')">2</button>
    <button class="pin-btn" onclick="p('3')">3</button>
    <button class="pin-btn" onclick="p('4')">4</button>
    <button class="pin-btn" onclick="p('5')">5</button>
    <button class="pin-btn" onclick="p('6')">6</button>
    <button class="pin-btn" onclick="p('7')">7</button>
    <button class="pin-btn" onclick="p('8')">8</button>
    <button class="pin-btn" onclick="p('9')">9</button>
    <button class="pin-btn" onclick="clr()" style="font-size:12px;color:rgba(255,255,255,0.4)">CLR</button>
    <button class="pin-btn" onclick="p('0')">0</button>
    <button class="pin-btn" onclick="del()" style="font-size:18px">⌫</button>
  </div>
  <div class="pin-error" id="err"></div>
</div>
<div class="footer">Unfailing Love Events · Private System</div>
<script>
let pin='';
function upd(){for(let i=0;i<4;i++)document.getElementById('d'+i).classList.toggle('filled',i<pin.length);}
function p(d){if(pin.length>=4)return;pin+=d;upd();if(pin.length===4)check();}
function del(){pin=pin.slice(0,-1);upd();}
function clr(){pin='';upd();}
async function check(){
  try{
    const r=await fetch('/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code:pin})});
    const data=await r.json();
    if(data.success){window.location.reload();}
    else{document.getElementById('err').textContent='Incorrect code. Try again.';setTimeout(()=>{pin='';upd();document.getElementById('err').textContent='';},1200);}
  }catch(e){document.getElementById('err').textContent='Connection error. Try again.';}
}
</script>
</body>
</html>`;

// ── HEALTH endpoint ──
app.get('/health', async (req, res) => {
  try {
    await db.execute('SELECT 1');
    res.status(200).json({ ok: true });
  } catch (err) {
    console.error('Health check database error:', err.message);
    res.status(503).json({ ok: false });
  }
});

// ── LOGIN endpoint ──
app.post('/login', (req, res) => {
  if (rateLimited(req)) return res.status(429).json({ success: false, error: 'Too many attempts. Try again later.' });
  const { code } = req.body || {};
  if (String(code ?? '').trim() === String(APP_PIN).trim()) {
    clearFailedLogins(req);
    res.cookie('ul_session', makeSessionToken(), {
      httpOnly: true,
      secure: true,
      sameSite: 'strict',
      maxAge: 8 * 60 * 60 * 1000,
      path: '/',
    });
    return res.json({ success: true });
  }
  recordFailedLogin(req);
  return res.status(401).json({ success: false });
});

// ── LOGOUT endpoint ──
app.get('/logout', (req, res) => {
  res.clearCookie('ul_session', { httpOnly: true, secure: true, sameSite: 'strict', path: '/' });
  res.redirect('/');
});

// ── TURSO STATE API ──
app.get('/state', async (req, res) => {
  if (!isAuthenticated(req)) return res.status(401).json({ error: 'Unauthorized' });
  try {
    const result = await db.execute({ sql: 'SELECT data FROM ul_app_state WHERE id = ?', args: ['main'] });
    if (!result.rows.length) return res.json(DEFAULT_STATE);
    const raw = result.rows[0].data;
    res.json(typeof raw === 'string' ? JSON.parse(raw) : raw);
  } catch (err) {
    console.error('State read error:', err.message);
    res.status(500).json({ error: 'Database read failed' });
  }
});

app.put('/state', async (req, res) => {
  if (!isAuthenticated(req)) return res.status(401).json({ error: 'Unauthorized' });
  try {
    const state = req.body;
    if (!state || typeof state !== 'object' || Array.isArray(state)) return res.status(400).json({ error: 'Invalid state' });
    const json = JSON.stringify(state);
    if (Buffer.byteLength(json, 'utf8') > 5 * 1024 * 1024) return res.status(413).json({ error: 'State too large' });
    await db.execute({
      sql: `INSERT INTO ul_app_state (id, data, updated_at) VALUES (?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at`,
      args: ['main', json, new Date().toISOString()]
    });
    res.json({ success: true });
  } catch (err) {
    console.error('State save error:', err.message);
    res.status(500).json({ error: 'Database save failed' });
  }
});

// ── MAIN route — serve app or login wall ──
app.get('*', (req, res) => {
  if (isAuthenticated(req)) return res.send(APP_HTML);
  return res.send(LOGIN_PAGE);
});

const PORT = process.env.PORT || 3000;
ensureStateTable()
  .then(() => app.listen(PORT, '0.0.0.0', () => console.log(`Unfailing Love Events running on port ${PORT}`)))
  .catch((err) => { console.error('Database initialization failed:', err); process.exit(1); });
