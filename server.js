require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
const DATA_DIR = path.join(ROOT, "storage");
const FILE_DIR = path.join(DATA_DIR, "products");
fs.mkdirSync(FILE_DIR, { recursive: true });

if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  console.error("SESSION_SECRET must be set to a random value of at least 32 characters. See .env.example");
  process.exit(1);
}
if (!process.env.ADMIN_PASSWORD || process.env.ADMIN_PASSWORD.length < 12) {
  console.error("Set ADMIN_PASSWORD to a strong password of at least 12 characters.");
  process.exit(1);
}

const db = new Database(path.join(DATA_DIR, "script-shop.sqlite"));
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT NOT NULL COLLATE NOCASE UNIQUE,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin')),
 coins INTEGER NOT NULL DEFAULT 0 CHECK(coins >= 0),
 disabled INTEGER NOT NULL DEFAULT 0,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS products (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 title TEXT NOT NULL,
 category TEXT NOT NULL CHECK(category IN ('script','map','vehicle','model')),
 description TEXT NOT NULL DEFAULT '',
 price_coins INTEGER NOT NULL CHECK(price_coins >= 0),
 emoji TEXT NOT NULL DEFAULT '🎮',
 file_name TEXT,
 file_disk_name TEXT,
 active INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS ledger (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id),
 admin_id INTEGER REFERENCES users(id),
 amount INTEGER NOT NULL,
 balance_after INTEGER NOT NULL,
 reason TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS orders (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id),
 product_id INTEGER NOT NULL REFERENCES products(id),
 price_coins INTEGER NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_ledger_user ON ledger(user_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_orders_user ON orders(user_id, id DESC);
CREATE TABLE IF NOT EXISTS gift_codes (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 code TEXT NOT NULL COLLATE NOCASE UNIQUE,
 coins INTEGER NOT NULL CHECK(coins > 0),
 max_uses INTEGER NOT NULL DEFAULT 1 CHECK(max_uses > 0),
 uses INTEGER NOT NULL DEFAULT 0,
 expires_at TEXT,
 active INTEGER NOT NULL DEFAULT 1,
 created_by INTEGER REFERENCES users(id),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS gift_redemptions (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 code_id INTEGER NOT NULL REFERENCES gift_codes(id),
 user_id INTEGER NOT NULL REFERENCES users(id),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(code_id,user_id)
);
CREATE TABLE IF NOT EXISTS tickets (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id),
 subject TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','answered','closed')),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS ticket_messages (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 ticket_id INTEGER NOT NULL REFERENCES tickets(id),
 sender_id INTEGER NOT NULL REFERENCES users(id),
 message TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS vip_memberships (
 user_id INTEGER PRIMARY KEY REFERENCES users(id),
 expires_at TEXT NOT NULL,
 updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);

const adminName = (process.env.ADMIN_USERNAME || "owner").trim();
const existingAdmin = db.prepare("SELECT id FROM users WHERE username=?").get(adminName);
if (!existingAdmin) {
  const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD, 12);
  db.prepare("INSERT INTO users(username,password_hash,role,coins) VALUES(?,?, 'admin', 0)").run(adminName, hash);
  console.log(`Admin account created: ${adminName}`);
} else {
  db.prepare("UPDATE users SET role='admin' WHERE username=?").run(adminName);
}

const seedCount = db.prepare("SELECT COUNT(*) AS n FROM products").get().n;
if (!seedCount) {
  const seed = db.prepare("INSERT INTO products(title,category,description,price_coins,emoji) VALUES(?,?,?,?,?)");
  seed.run("پنل مدیریت سرور", "script", "نمونه محصول؛ فایل واقعی را از پنل مدیریت بارگذاری کنید.", 250, "🖥️");
  seed.run("سیستم گاراژ", "script", "نمونه سیستم گاراژ قابل توسعه برای MTA:SA.", 180, "⚙️");
  seed.run("مپ شهر مدرن", "map", "نمونه مپ شهری برای سرور شما.", 320, "🌆");
  seed.run("بسته خودرو اسپرت", "vehicle", "نمونه بسته خودرو؛ فایل محصول باید توسط مدیر اضافه شود.", 220, "🏎️");
  seed.run("آبجکت‌های شهری", "model", "نمونه مجموعه آبجکت‌های محیطی.", 90, "🧩");
}

app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: false, limit: "1mb" }));
app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: DATA_DIR, concurrentDB: true }),
  name: "scriptshop.sid",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "strict",
    secure: process.env.NODE_ENV === "production",
    maxAge: 1000 * 60 * 60 * 8
  }
}));

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: "draft-7", legacyHeaders: false });
const upload = multer({
  storage: multer.diskStorage({
    destination: (_req, _file, cb) => cb(null, FILE_DIR),
    filename: (_req, file, cb) => cb(null, crypto.randomBytes(18).toString("hex") + path.extname(file.originalname).slice(0, 12))
  }),
  limits: { fileSize: 100 * 1024 * 1024, files: 1 }
});

function safeUser(row) {
  return row ? { id: row.id, username: row.username, role: row.role, coins: row.coins, createdAt: row.created_at } : null;
}
function currentUser(req) {
  return req.session.userId ? db.prepare("SELECT * FROM users WHERE id=?").get(req.session.userId) : null;
}
function requireAuth(req,res,next) {
  const u = currentUser(req);
  if (!u || u.disabled) return res.status(401).json({ error: "ابتدا وارد حساب کاربری شوید." });
  req.user = u; next();
}
function requireAdmin(req,res,next) {
  if (req.user.role !== "admin") return res.status(403).json({ error: "دسترسی مدیر لازم است." });
  next();
}
function requireCsrf(req,res,next) {
  const token = req.get("x-csrf-token");
  if (!req.session.csrfToken || !token || token !== req.session.csrfToken) {
    return res.status(403).json({ error: "درخواست معتبر نیست؛ صفحه را تازه‌سازی کنید." });
  }
  next();
}
function cleanProduct(p) {
  return { id:p.id, title:p.title, category:p.category, description:p.description, priceCoins:p.price_coins, emoji:p.emoji, hasFile:!!p.file_disk_name };
}
function logLedger(userId, adminId, amount, balance, reason) {
  db.prepare("INSERT INTO ledger(user_id,admin_id,amount,balance_after,reason) VALUES(?,?,?,?,?)")
    .run(userId, adminId || null, amount, balance, reason);
}

app.get("/api/csrf", (req,res) => {
  if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(32).toString("hex");
  res.json({ token: req.session.csrfToken });
});
app.get("/api/me", (req,res) => res.json({ user: safeUser(currentUser(req)) }));
app.post("/api/register", authLimiter, requireCsrf, (req,res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");
  if (!/^[a-zA-Z0-9_]{3,20}$/.test(username)) return res.status(400).json({error:"نام کاربری باید ۳ تا ۲۰ حرف انگلیسی، عدد یا _ باشد."});
  if (password.length < 10 || password.length > 72) return res.status(400).json({error:"رمز عبور باید حداقل ۱۰ کاراکتر باشد."});
  try {
    const hash = bcrypt.hashSync(password, 12);
    const result = db.prepare("INSERT INTO users(username,password_hash) VALUES(?,?)").run(username,hash);
    req.session.userId = Number(result.lastInsertRowid);
    res.json({user:safeUser(currentUser(req))});
  } catch (e) { res.status(409).json({error:"این نام کاربری قبلاً ثبت شده است."}); }
});
app.post("/api/login", authLimiter, requireCsrf, (req,res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");
  const u = db.prepare("SELECT * FROM users WHERE username=?").get(username);
  if (!u || u.disabled || !bcrypt.compareSync(password,u.password_hash)) return res.status(401).json({error:"نام کاربری یا رمز عبور اشتباه است."});
  req.session.regenerate(err => {
    if (err) return res.status(500).json({error:"ورود انجام نشد."});
    req.session.userId = u.id;
    req.session.csrfToken = crypto.randomBytes(32).toString("hex");
    res.json({user:safeUser(u), csrfToken:req.session.csrfToken});
  });
});
app.post("/api/logout", requireAuth, requireCsrf, (req,res) => req.session.destroy(() => res.json({ok:true})));

app.get("/api/products", (_req,res) => {
  const rows = db.prepare("SELECT * FROM products WHERE active=1 ORDER BY id DESC").all();
  res.json({products:rows.map(cleanProduct)});
});
app.get("/api/wallet", requireAuth, (req,res) => {
  const transactions = db.prepare("SELECT id,amount,balance_after,reason,created_at FROM ledger WHERE user_id=? ORDER BY id DESC LIMIT 50").all(req.user.id);
  const orders = db.prepare(`SELECT o.id,o.price_coins,o.created_at,p.title,p.emoji
    FROM orders o JOIN products p ON p.id=o.product_id WHERE o.user_id=? ORDER BY o.id DESC LIMIT 50`).all(req.user.id);
  res.json({coins:req.user.coins,transactions,orders});
});
app.post("/api/purchase/:id", requireAuth, requireCsrf, (req,res) => {
  const productId = Number(req.params.id);
  const purchase = db.transaction(() => {
    const product = db.prepare("SELECT * FROM products WHERE id=? AND active=1").get(productId);
    if (!product) throw new Error("این محصول در دسترس نیست.");
    const user = db.prepare("SELECT * FROM users WHERE id=?").get(req.user.id);
    if (user.coins < product.price_coins) throw new Error("موجودی کوین شما کافی نیست.");
    db.prepare("UPDATE users SET coins=coins-? WHERE id=?").run(product.price_coins,user.id);
    const order = db.prepare("INSERT INTO orders(user_id,product_id,price_coins) VALUES(?,?,?)").run(user.id,product.id,product.price_coins);
    const balance = user.coins-product.price_coins;
    logLedger(user.id,null,-product.price_coins,balance,`خرید محصول: ${product.title}`);
    return {orderId:Number(order.lastInsertRowid),coins:balance,product:cleanProduct(product)};
  });
  try { res.json(purchase()); } catch(e) { res.status(400).json({error:e.message || "خرید انجام نشد."}); }
});
app.get("/api/download/:orderId", requireAuth, (req,res) => {
  const order = db.prepare(`SELECT o.id,p.file_disk_name,p.file_name,p.title FROM orders o JOIN products p ON p.id=o.product_id
    WHERE o.id=? AND o.user_id=?`).get(Number(req.params.orderId),req.user.id);
  if (!order) return res.status(404).send("سفارش پیدا نشد.");
  if (!order.file_disk_name) return res.status(404).send("فایل این محصول هنوز توسط مدیر بارگذاری نشده است.");
  const file = path.join(FILE_DIR, path.basename(order.file_disk_name));
  if (!fs.existsSync(file)) return res.status(404).send("فایل محصول پیدا نشد.");
  res.download(file, order.file_name || path.basename(file));
});

// Admin: user lookup and coin adjustments are always server-side and audited.
app.get("/api/admin/users", requireAuth, requireAdmin, (req,res) => {
  const q = String(req.query.q || "").trim();
  const users = db.prepare(`SELECT id,username,role,coins,disabled,created_at FROM users
    WHERE username LIKE ? ORDER BY id DESC LIMIT 100`).all(`%${q}%`);
  res.json({users});
});
app.post("/api/admin/coins", requireAuth, requireAdmin, requireCsrf, (req,res) => {
  const username = String(req.body.username || "").trim();
  const amount = Number(req.body.amount);
  const reason = String(req.body.reason || "تغییر موجودی توسط مدیر").trim().slice(0,160);
  if (!Number.isSafeInteger(amount) || amount === 0 || Math.abs(amount) > 100000000) return res.status(400).json({error:"مقدار کوین نامعتبر است."});
  const result = db.transaction(() => {
    const target = db.prepare("SELECT * FROM users WHERE username=?").get(username);
    if (!target) throw new Error("کاربر پیدا نشد.");
    if (target.role === "admin" && target.id === req.user.id) throw new Error("برای جلوگیری از اشتباه، موجودی حساب مدیر از این بخش تغییر نمی‌کند.");
    const next = target.coins + amount;
    if (next < 0) throw new Error("موجودی کاربر نمی‌تواند منفی شود.");
    db.prepare("UPDATE users SET coins=? WHERE id=?").run(next,target.id);
    logLedger(target.id,req.user.id,amount,next,reason || "تغییر موجودی توسط مدیر");
    return {username:target.username,coins:next};
  });
  try { res.json(result()); } catch(e) { res.status(400).json({error:e.message}); }
});
app.post("/api/admin/products", requireAuth, requireAdmin, requireCsrf, upload.single("file"), (req,res) => {
  const title = String(req.body.title || "").trim().slice(0,100);
  const category = String(req.body.category || "");
  const description = String(req.body.description || "").trim().slice(0,1000);
  const price = Number(req.body.priceCoins);
  const emoji = String(req.body.emoji || "🎮").slice(0,8);
  if (!title || !["script","map","vehicle","model"].includes(category) || !Number.isSafeInteger(price) || price < 0) {
    if (req.file) fs.unlinkSync(req.file.path);
    return res.status(400).json({error:"اطلاعات محصول معتبر نیست."});
  }
  const result = db.prepare(`INSERT INTO products(title,category,description,price_coins,emoji,file_name,file_disk_name)
    VALUES(?,?,?,?,?,?,?)`).run(title,category,description,price,emoji,req.file ? req.file.originalname : null,req.file ? req.file.filename : null);
  res.json({productId:Number(result.lastInsertRowid)});
});
app.delete("/api/admin/products/:id", requireAuth, requireAdmin, requireCsrf, (req,res) => {
  const p = db.prepare("SELECT * FROM products WHERE id=?").get(Number(req.params.id));
  if (!p) return res.status(404).json({error:"محصول پیدا نشد."});
  db.prepare("UPDATE products SET active=0 WHERE id=?").run(p.id);
  res.json({ok:true});
});
app.get("/api/admin/orders", requireAuth, requireAdmin, (_req,res) => {
  const orders = db.prepare(`SELECT o.id,o.price_coins,o.created_at,u.username,p.title
    FROM orders o JOIN users u ON u.id=o.user_id JOIN products p ON p.id=o.product_id
    ORDER BY o.id DESC LIMIT 200`).all();
  res.json({orders});
});
app.get("/api/admin/ledger", requireAuth, requireAdmin, (_req,res) => {
  const rows = db.prepare(`SELECT l.*,u.username,COALESCE(a.username,'سیستم') admin_name
    FROM ledger l JOIN users u ON u.id=l.user_id LEFT JOIN users a ON a.id=l.admin_id
    ORDER BY l.id DESC LIMIT 200`).all();
  res.json({transactions:rows});
});


// Gift codes: single-use-per-user, limited total redemptions, and expiry enforced transactionally.
app.post("/api/redeem", requireAuth, requireCsrf, (req,res) => {
  const code = String(req.body.code || "").trim().toUpperCase();
  if (!/^[A-Z0-9_-]{4,32}$/.test(code)) return res.status(400).json({error:"کد هدیه معتبر نیست."});
  try {
    const result = db.transaction(() => {
      const gift = db.prepare("SELECT * FROM gift_codes WHERE code=? AND active=1").get(code);
      if (!gift) throw new Error("کد هدیه پیدا نشد یا غیرفعال است.");
      if (gift.expires_at && new Date(gift.expires_at).getTime() < Date.now()) throw new Error("مهلت استفاده از این کد تمام شده است.");
      if (gift.uses >= gift.max_uses) throw new Error("ظرفیت استفاده از این کد تمام شده است.");
      if (db.prepare("SELECT id FROM gift_redemptions WHERE code_id=? AND user_id=?").get(gift.id,req.user.id)) throw new Error("قبلاً از این کد استفاده کرده‌ای.");
      const user = db.prepare("SELECT * FROM users WHERE id=?").get(req.user.id);
      const balance = user.coins + gift.coins;
      db.prepare("UPDATE users SET coins=? WHERE id=?").run(balance,user.id);
      db.prepare("UPDATE gift_codes SET uses=uses+1 WHERE id=?").run(gift.id);
      db.prepare("INSERT INTO gift_redemptions(code_id,user_id) VALUES(?,?)").run(gift.id,user.id);
      logLedger(user.id,null,gift.coins,balance,`استفاده از کد هدیه ${code}`);
      return {coins:balance,added:gift.coins};
    });
    res.json(result());
  } catch(e) { res.status(400).json({error:e.message || "ثبت کد انجام نشد."}); }
});

// Admin creates gift codes and can list/deactivate them.
app.get("/api/admin/gifts", requireAuth, requireAdmin, (_req,res) => {
  res.json({codes:db.prepare("SELECT id,code,coins,max_uses,uses,expires_at,active,created_at FROM gift_codes ORDER BY id DESC LIMIT 200").all()});
});
app.post("/api/admin/gifts", requireAuth, requireAdmin, requireCsrf, (req,res) => {
  const code = String(req.body.code || "").trim().toUpperCase();
  const coins = Number(req.body.coins), maxUses = Number(req.body.maxUses || 1);
  const expiresAt = req.body.expiresAt ? String(req.body.expiresAt) : null;
  if (!/^[A-Z0-9_-]{4,32}$/.test(code) || !Number.isSafeInteger(coins) || coins<1 || coins>100000000 || !Number.isSafeInteger(maxUses) || maxUses<1 || maxUses>100000) {
    return res.status(400).json({error:"کد، مقدار کوین یا تعداد استفاده معتبر نیست."});
  }
  try {
    const r=db.prepare("INSERT INTO gift_codes(code,coins,max_uses,expires_at,created_by) VALUES(?,?,?,?,?)").run(code,coins,maxUses,expiresAt,req.user.id);
    res.json({id:Number(r.lastInsertRowid),code});
  } catch(e) { res.status(409).json({error:"این کد قبلاً ساخته شده است."}); }
});
app.post("/api/admin/gifts/:id/toggle", requireAuth, requireAdmin, requireCsrf, (req,res) => {
  const r=db.prepare("UPDATE gift_codes SET active=1-active WHERE id=?").run(Number(req.params.id));
  if (!r.changes) return res.status(404).json({error:"کد پیدا نشد."});
  res.json({ok:true});
});

// VIP is granted by admins only; expired VIP is automatically treated as inactive.
app.get("/api/vip", requireAuth, (req,res) => {
  const vip=db.prepare("SELECT expires_at FROM vip_memberships WHERE user_id=?").get(req.user.id);
  res.json({active:!!vip && new Date(vip.expires_at).getTime()>Date.now(),expiresAt:vip?.expires_at || null});
});
app.get("/api/admin/vip", requireAuth, requireAdmin, (_req,res) => {
  res.json({members:db.prepare(`SELECT v.user_id,u.username,v.expires_at FROM vip_memberships v JOIN users u ON u.id=v.user_id ORDER BY v.expires_at DESC LIMIT 200`).all()});
});
app.post("/api/admin/vip", requireAuth, requireAdmin, requireCsrf, (req,res) => {
  const username=String(req.body.username||"").trim(), days=Number(req.body.days);
  if (!Number.isSafeInteger(days) || days<1 || days>3650) return res.status(400).json({error:"مدت VIP باید بین ۱ تا ۳۶۵۰ روز باشد."});
  const target=db.prepare("SELECT id FROM users WHERE username=?").get(username);
  if(!target) return res.status(404).json({error:"کاربر پیدا نشد."});
  const old=db.prepare("SELECT expires_at FROM vip_memberships WHERE user_id=?").get(target.id);
  const base=old && new Date(old.expires_at).getTime()>Date.now()?new Date(old.expires_at):new Date();
  base.setDate(base.getDate()+days);
  const expiry=base.toISOString();
  db.prepare(`INSERT INTO vip_memberships(user_id,expires_at) VALUES(?,?)
    ON CONFLICT(user_id) DO UPDATE SET expires_at=excluded.expires_at,updated_at=CURRENT_TIMESTAMP`).run(target.id,expiry);
  res.json({username,expiresAt:expiry});
});

// Support tickets and threaded replies.
app.get("/api/tickets", requireAuth, (req,res) => {
  const tickets=db.prepare("SELECT * FROM tickets WHERE user_id=? ORDER BY updated_at DESC LIMIT 100").all(req.user.id);
  res.json({tickets});
});
app.post("/api/tickets", requireAuth, requireCsrf, (req,res) => {
  const subject=String(req.body.subject||"").trim().slice(0,100);
  const message=String(req.body.message||"").trim().slice(0,3000);
  if(subject.length<3 || message.length<3) return res.status(400).json({error:"عنوان و متن پیام باید حداقل ۳ کاراکتر باشند."});
  const r=db.prepare("INSERT INTO tickets(user_id,subject) VALUES(?,?)").run(req.user.id,subject);
  const id=Number(r.lastInsertRowid);
  db.prepare("INSERT INTO ticket_messages(ticket_id,sender_id,message) VALUES(?,?,?)").run(id,req.user.id,message);
  res.json({id});
});
app.get("/api/tickets/:id", requireAuth, (req,res) => {
  const ticket=db.prepare("SELECT * FROM tickets WHERE id=? AND user_id=?").get(Number(req.params.id),req.user.id);
  if(!ticket) return res.status(404).json({error:"تیکت پیدا نشد."});
  const messages=db.prepare(`SELECT m.id,m.message,m.created_at,u.username,u.role FROM ticket_messages m JOIN users u ON u.id=m.sender_id WHERE m.ticket_id=? ORDER BY m.id`).all(ticket.id);
  res.json({ticket,messages});
});
app.post("/api/tickets/:id/reply", requireAuth, requireCsrf, (req,res) => {
  const ticket=db.prepare("SELECT * FROM tickets WHERE id=? AND user_id=?").get(Number(req.params.id),req.user.id);
  if(!ticket || ticket.status==="closed") return res.status(404).json({error:"این تیکت پیدا نشد یا بسته شده است."});
  const message=String(req.body.message||"").trim().slice(0,3000);
  if(message.length<2) return res.status(400).json({error:"متن پیام کوتاه است."});
  db.prepare("INSERT INTO ticket_messages(ticket_id,sender_id,message) VALUES(?,?,?)").run(ticket.id,req.user.id,message);
  db.prepare("UPDATE tickets SET status='open',updated_at=CURRENT_TIMESTAMP WHERE id=?").run(ticket.id);
  res.json({ok:true});
});
app.get("/api/admin/tickets", requireAuth, requireAdmin, (_req,res) => {
  res.json({tickets:db.prepare(`SELECT t.*,u.username FROM tickets t JOIN users u ON u.id=t.user_id ORDER BY CASE t.status WHEN 'open' THEN 0 WHEN 'answered' THEN 1 ELSE 2 END,t.updated_at DESC LIMIT 200`).all()});
});
app.get("/api/admin/tickets/:id", requireAuth, requireAdmin, (req,res) => {
  const ticket=db.prepare("SELECT t.*,u.username FROM tickets t JOIN users u ON u.id=t.user_id WHERE t.id=?").get(Number(req.params.id));
  if(!ticket) return res.status(404).json({error:"تیکت پیدا نشد."});
  const messages=db.prepare(`SELECT m.*,u.username,u.role FROM ticket_messages m JOIN users u ON u.id=m.sender_id WHERE m.ticket_id=? ORDER BY m.id`).all(ticket.id);
  res.json({ticket,messages});
});
app.post("/api/admin/tickets/:id/reply", requireAuth, requireAdmin, requireCsrf, (req,res) => {
  const ticket=db.prepare("SELECT * FROM tickets WHERE id=?").get(Number(req.params.id));
  if(!ticket) return res.status(404).json({error:"تیکت پیدا نشد."});
  const message=String(req.body.message||"").trim().slice(0,3000);
  if(message.length<2) return res.status(400).json({error:"متن پاسخ کوتاه است."});
  db.prepare("INSERT INTO ticket_messages(ticket_id,sender_id,message) VALUES(?,?,?)").run(ticket.id,req.user.id,message);
  db.prepare("UPDATE tickets SET status='answered',updated_at=CURRENT_TIMESTAMP WHERE id=?").run(ticket.id);
  res.json({ok:true});
});
app.post("/api/admin/tickets/:id/close", requireAuth, requireAdmin, requireCsrf, (req,res) => {
  const r=db.prepare("UPDATE tickets SET status='closed',updated_at=CURRENT_TIMESTAMP WHERE id=?").run(Number(req.params.id));
  if(!r.changes) return res.status(404).json({error:"تیکت پیدا نشد."});
  res.json({ok:true});
});

app.use(express.static(path.join(ROOT,"public")));
app.use((err,_req,res,_next) => {
  console.error(err);
  res.status(500).json({error:"خطای داخلی سرور."});
});
app.listen(PORT, () => console.log(`Script Shop running on http://localhost:${PORT}`));
