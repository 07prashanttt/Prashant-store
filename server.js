require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const multer = require("multer");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const { S3Client, PutObjectCommand, DeleteObjectCommand } = require("@aws-sdk/client-s3");

const app = express();
const ROOT = __dirname;
const DATA = path.join(ROOT, "data");
const UPLOADS = path.join(ROOT, "uploads");
fs.mkdirSync(DATA, { recursive: true });
fs.mkdirSync(UPLOADS, { recursive: true });
fs.mkdirSync(path.join(UPLOADS, "tmp"), { recursive: true });

if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  console.error("Set SESSION_SECRET in .env (at least 32 characters).");
  process.exit(1);
}
const db = new Database(path.join(DATA, "store.sqlite"));
db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS admins (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 email TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS apps (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL,
 slug TEXT NOT NULL UNIQUE,
 version TEXT NOT NULL,
 developer TEXT DEFAULT '',
 category TEXT NOT NULL,
 description TEXT NOT NULL,
 whats_new TEXT DEFAULT '',
 android_version TEXT DEFAULT '',
 file_key TEXT NOT NULL,
 file_name TEXT NOT NULL,
 file_size INTEGER NOT NULL,
 sha256 TEXT NOT NULL,
 icon_url TEXT DEFAULT '',
 screenshots TEXT DEFAULT '[]',
 downloads INTEGER NOT NULL DEFAULT 0,
 featured INTEGER NOT NULL DEFAULT 0,
 published INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS categories (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS reviews (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 app_id INTEGER NOT NULL,
 display_name TEXT NOT NULL,
 rating INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5),
 comment TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(app_id) REFERENCES apps(id) ON DELETE CASCADE
);
`);
const defaults = ["AI Applications","Games","Education","Entertainment","Social Media","Photo Editing","Video Editing","Music","Productivity","Tools","Business","Finance","Lifestyle","Communication","Security","Other"];
for (const c of defaults) db.prepare("INSERT OR IGNORE INTO categories(name) VALUES(?)").run(c);

const hasR2 = ["R2_ACCOUNT_ID","R2_ACCESS_KEY_ID","R2_SECRET_ACCESS_KEY","R2_BUCKET"].every(k => process.env[k]);
const s3 = hasR2 ? new S3Client({
  region: "auto",
  endpoint: `https://${process.env.R2_ACCOUNT_ID}.r2.cloudflarestorage.com`,
  credentials: { accessKeyId: process.env.R2_ACCESS_KEY_ID, secretAccessKey: process.env.R2_SECRET_ACCESS_KEY }
}) : null;

async function storeFile(file, key) {
  if (s3) {
    await s3.send(new PutObjectCommand({
      Bucket: process.env.R2_BUCKET, Key: key, Body: fs.createReadStream(file.path),
      ContentType: file.mimetype, ContentLength: file.size
    }));
    fs.unlinkSync(file.path);
    return key;
  }
  const dest = path.join(UPLOADS, key);
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.renameSync(file.path, dest);
  return key;
}
async function removeFile(key) {
  if (!key) return;
  if (s3) await s3.send(new DeleteObjectCommand({ Bucket: process.env.R2_BUCKET, Key: key }));
  else {
    const p = path.join(UPLOADS, key);
    if (fs.existsSync(p)) fs.unlinkSync(p);
  }
}
function publicFileUrl(key) {
  if (!key) return "";
  if (s3 && process.env.R2_PUBLIC_BASE_URL) return `${process.env.R2_PUBLIC_BASE_URL.replace(/\/$/,"")}/${key}`;
  return `/media/${encodeURIComponent(key).replace(/%2F/g,"/")}`;
}
function safeApp(row) {
  return {
    id: row.id, name: row.name, slug: row.slug, version: row.version,
    developer: row.developer, category: row.category, description: row.description,
    whatsNew: row.whats_new, androidVersion: row.android_version,
    fileSize: row.file_size, sha256: row.sha256, iconUrl: row.icon_url,
    screenshots: JSON.parse(row.screenshots || "[]"), downloads: row.downloads,
    featured: !!row.featured, createdAt: row.created_at, updatedAt: row.updated_at
  };
}
function adminOnly(req,res,next) {
  if (!req.session.adminId) return res.status(401).json({ error: "Admin login required." });
  next();
}
function slugify(s) {
  return s.toLowerCase().normalize("NFKD").replace(/[^a-z0-9]+/g,"-").replace(/^-|-$/g,"") || "application";
}
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "2mb" }));
app.use(express.urlencoded({ extended: true }));
app.use(session({
  store: new SQLiteStore({ db: "sessions.sqlite", dir: DATA }),
  secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", secure: process.env.NODE_ENV === "production", maxAge: 8*60*60*1000 }
}));
app.use("/api/auth", rateLimit({ windowMs: 15*60*1000, limit: 30 }));
app.use(express.static(path.join(ROOT,"public")));

const upload = multer({
  dest: path.join(UPLOADS,"tmp"),
  limits: { fileSize: 1024 * 1024 * 1024, files: 12 },
  fileFilter: (req,file,cb) => {
    const allowed = new Set(["application/vnd.android.package-archive","application/octet-stream","image/png","image/jpeg","image/webp"]);
    const ext = path.extname(file.originalname).toLowerCase();
    if ([".apk",".png",".jpg",".jpeg",".webp"].includes(ext) && (allowed.has(file.mimetype) || ext === ".apk")) cb(null,true);
    else cb(new Error("Only APK, PNG, JPG and WEBP files are allowed."));
  }
});

app.get("/api/setup/status", (req,res) => {
  res.json({ setupRequired: db.prepare("SELECT COUNT(*) AS n FROM admins").get().n === 0 });
});
app.post("/api/setup", async (req,res) => {
  if (db.prepare("SELECT COUNT(*) AS n FROM admins").get().n) return res.status(403).json({error:"Admin is already configured."});
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({error:"Enter a valid email address."});
  if (password.length < 12) return res.status(400).json({error:"Use a passcode/password with at least 12 characters."});
  const hash = await bcrypt.hash(password, 12);
  const info = db.prepare("INSERT INTO admins(email,password_hash) VALUES(?,?)").run(email,hash);
  req.session.adminId = Number(info.lastInsertRowid);
  res.json({ok:true});
});
app.post("/api/auth/login", async (req,res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const admin = db.prepare("SELECT * FROM admins WHERE email=?").get(email);
  if (!admin || !(await bcrypt.compare(String(req.body.password || ""),admin.password_hash))) return res.status(401).json({error:"Email or password is incorrect."});
  req.session.adminId = admin.id;
  res.json({ok:true});
});
app.post("/api/auth/logout", (req,res) => req.session.destroy(() => res.json({ok:true})));
app.get("/api/auth/me", (req,res) => {
  const admin = req.session.adminId ? db.prepare("SELECT email FROM admins WHERE id=?").get(req.session.adminId) : null;
  res.json({ loggedIn: !!admin, email: admin?.email || null });
});
app.post("/api/auth/change-password", adminOnly, async (req,res) => {
  const oldPassword = String(req.body.oldPassword || "");
  const newPassword = String(req.body.newPassword || "");
  const admin = db.prepare("SELECT * FROM admins WHERE id=?").get(req.session.adminId);
  if (!await bcrypt.compare(oldPassword,admin.password_hash)) return res.status(400).json({error:"Current password is incorrect."});
  if (newPassword.length < 12) return res.status(400).json({error:"New password must be at least 12 characters."});
  db.prepare("UPDATE admins SET password_hash=? WHERE id=?").run(await bcrypt.hash(newPassword,12),admin.id);
  res.json({ok:true});
});

app.get("/api/categories", (req,res) => res.json(db.prepare("SELECT name FROM categories ORDER BY name").all().map(x=>x.name)));
app.post("/api/categories", adminOnly, (req,res) => {
  const name = String(req.body.name || "").trim().slice(0,60);
  if (!name) return res.status(400).json({error:"Category name is required."});
  try { db.prepare("INSERT INTO categories(name) VALUES(?)").run(name); res.json({ok:true}); }
  catch { res.status(409).json({error:"That category already exists."}); }
});
app.delete("/api/categories/:name", adminOnly, (req,res) => {
  const name = decodeURIComponent(req.params.name);
  db.prepare("DELETE FROM categories WHERE name=?").run(name);
  res.json({ok:true});
});
app.get("/api/apps", (req,res) => {
  const q = String(req.query.q || "").trim();
  const category = String(req.query.category || "").trim();
  const sort = ["newest","downloads","name"].includes(req.query.sort) ? req.query.sort : "newest";
  let sql = "SELECT * FROM apps WHERE published=1";
  const params = [];
  if (q) { sql += " AND (name LIKE ? OR developer LIKE ? OR category LIKE ? OR description LIKE ?)"; params.push(...Array(4).fill(`%${q}%`)); }
  if (category) { sql += " AND category=?"; params.push(category); }
  sql += sort==="downloads" ? " ORDER BY downloads DESC" : sort==="name" ? " ORDER BY name COLLATE NOCASE" : " ORDER BY created_at DESC";
  res.json(db.prepare(sql).all(...params).map(safeApp));
});
app.get("/api/apps/:id", (req,res) => {
  const row = db.prepare("SELECT * FROM apps WHERE id=? AND published=1").get(Number(req.params.id));
  if (!row) return res.status(404).json({error:"Application not found."});
  res.json(safeApp(row));
});
app.get("/api/admin/apps", adminOnly, (req,res) => res.json(db.prepare("SELECT * FROM apps ORDER BY created_at DESC").all().map(safeApp)));
app.get("/api/admin/stats", adminOnly, (req,res) => {
  const totals = db.prepare("SELECT COUNT(*) AS apps, COALESCE(SUM(downloads),0) AS downloads, COALESCE(SUM(file_size),0) AS bytes FROM apps").get();
  res.json(totals);
});
app.post("/api/admin/apps", adminOnly, upload.fields([{name:"apk",maxCount:1},{name:"icon",maxCount:1},{name:"screenshots",maxCount:8}]), async (req,res) => {
  const temp = Object.values(req.files || {}).flat();
  try {
    const {name,version,developer="",category,description,whatsNew="",androidVersion="",featured="0"} = req.body;
    if (!name || !version || !category || !description || !req.files?.apk?.[0]) throw new Error("Name, version, category, description and APK file are required.");
    const apk = req.files.apk[0];
    if (path.extname(apk.originalname).toLowerCase() !== ".apk") throw new Error("The main application file must be an APK.");
    const hash = crypto.createHash("sha256").update(fs.readFileSync(apk.path)).digest("hex");
    const id = crypto.randomUUID();
    const apkKey = `apps/${id}/${path.basename(apk.originalname).replace(/[^a-zA-Z0-9._-]/g,"_")}`;
    await storeFile(apk,apkKey);
    let iconUrl = "";
    if (req.files.icon?.[0]) {
      const f=req.files.icon[0], key=`apps/${id}/icon${path.extname(f.originalname).toLowerCase()}`;
      await storeFile(f,key); iconUrl=publicFileUrl(key);
    }
    const shots=[];
    for (let i=0;i<(req.files.screenshots||[]).length;i++) {
      const f=req.files.screenshots[i], key=`apps/${id}/shot-${i+1}${path.extname(f.originalname).toLowerCase()}`;
      await storeFile(f,key); shots.push(publicFileUrl(key));
    }
    const slug = `${slugify(name)}-${id.slice(0,8)}`;
    const info=db.prepare(`INSERT INTO apps(name,slug,version,developer,category,description,whats_new,android_version,file_key,file_name,file_size,sha256,icon_url,screenshots,featured)
      VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(name,slug,version,developer,category,description,whatsNew,androidVersion,apkKey,apk.originalname,apk.size,hash,iconUrl,JSON.stringify(shots),featured==="1"?1:0);
    res.json({ok:true,id:Number(info.lastInsertRowid)});
  } catch(e) {
    for (const f of temp) if (fs.existsSync(f.path)) fs.unlinkSync(f.path);
    res.status(400).json({error:e.message || "Upload failed."});
  }
});
app.put("/api/admin/apps/:id", adminOnly, (req,res) => {
  const {name,version,developer="",category,description,whatsNew="",androidVersion="",featured=false,published=true}=req.body;
  db.prepare(`UPDATE apps SET name=?,version=?,developer=?,category=?,description=?,whats_new=?,android_version=?,featured=?,published=?,updated_at=CURRENT_TIMESTAMP WHERE id=?`)
    .run(name,version,developer,category,description,whatsNew,androidVersion,featured?1:0,published?1:0,Number(req.params.id));
  res.json({ok:true});
});
app.delete("/api/admin/apps/:id", adminOnly, async (req,res) => {
  const row=db.prepare("SELECT * FROM apps WHERE id=?").get(Number(req.params.id));
  if (!row) return res.status(404).json({error:"Not found."});
  await removeFile(row.file_key);
  db.prepare("DELETE FROM apps WHERE id=?").run(row.id);
  res.json({ok:true});
});
app.get("/api/apps/:id/download", async (req,res) => {
  const row=db.prepare("SELECT * FROM apps WHERE id=? AND published=1").get(Number(req.params.id));
  if (!row) return res.status(404).send("Application not found.");
  db.prepare("UPDATE apps SET downloads=downloads+1 WHERE id=?").run(row.id);
  if (s3 && process.env.R2_PUBLIC_BASE_URL) return res.redirect(`${publicFileUrl(row.file_key)}`);
  if (s3) return res.status(501).send("Configure R2_PUBLIC_BASE_URL to enable public file downloads.");
  const file=path.join(UPLOADS,row.file_key);
  if (!fs.existsSync(file)) return res.status(404).send("File is unavailable.");
  res.download(file,row.file_name);
});
app.post("/api/apps/:id/reviews", rateLimit({windowMs:60*60*1000,limit:5}), (req,res) => {
  const display=String(req.body.name||"Guest").trim().slice(0,40);
  const rating=Number(req.body.rating), comment=String(req.body.comment||"").trim().slice(0,1000);
  if (!Number.isInteger(rating)||rating<1||rating>5||!comment) return res.status(400).json({error:"Enter a rating and review."});
  db.prepare("INSERT INTO reviews(app_id,display_name,rating,comment) VALUES(?,?,?,?)").run(Number(req.params.id),display,rating,comment);
  res.json({ok:true});
});
app.get("/api/apps/:id/reviews", (req,res) => res.json(db.prepare("SELECT display_name AS name,rating,comment,created_at AS createdAt FROM reviews WHERE app_id=? ORDER BY created_at DESC").all(Number(req.params.id))));
app.get("/media/:key(*)", (req,res) => {
  if (s3) return res.status(404).end();
  const key=String(req.params.key).replace(/\.\./g,"");
  const file=path.join(UPLOADS,key);
  if (!file.startsWith(UPLOADS) || !fs.existsSync(file)) return res.status(404).end();
  res.sendFile(file);
});
app.get("*", (req,res) => res.sendFile(path.join(ROOT,"public","index.html")));
app.use((err,req,res,next) => {
  console.error(err);
  res.status(400).json({error:err.message || "Request failed."});
});
const port=Number(process.env.PORT||3000);
app.listen(port,()=>console.log(`PRASHANT STORE running at http://localhost:${port}`));
