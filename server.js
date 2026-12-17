require("dotenv").config();
const express = require("express");
const fs = require("fs");
const path = require("path");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cors = require("cors");

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || "dev-secret-change-me";
const DB_PATH = path.join(__dirname, "data", "db.json");
const RESEND_API_KEY = process.env.RESEND_API_KEY || "";
const MAIL_FROM = process.env.MAIL_FROM || "onboarding@resend.dev";
const APP_NAME = "منصة التكوين المتخصص";

app.use(cors());
app.use(express.json({ limit: "25mb" }));
app.use(express.static(path.join(__dirname, "public")));

/* ============ قاعدة البيانات ============ */
function ensureDB() {
  if (!fs.existsSync(path.join(__dirname, "data"))) {
    fs.mkdirSync(path.join(__dirname, "data"), { recursive: true });
  }
  if (!fs.existsSync(DB_PATH)) {
    const adminEmail = process.env.ADMIN_EMAIL || "admin@education.dz";
    const adminPass = process.env.ADMIN_PASSWORD || "Admin@2025";
    const db = {
      users: [
        {
          id: "u_admin",
          email: adminEmail,
          firstName: "المدير",
          lastName: "العام",
          password: bcrypt.hashSync(adminPass, 10),
          role: "admin",
          verified: true,
          createdAt: new Date().toISOString(),
        },
      ],
      units: [],
      issues: [],
      otps: [],
    };
    fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2));
  }
  // ترقية قاعدة بيانات قديمة
  const db = JSON.parse(fs.readFileSync(DB_PATH, "utf8"));
  let changed = false;
  db.users.forEach(u => { if (u.verified === undefined) { u.verified = true; changed = true; } });
  if (!db.otps) { db.otps = []; changed = true; }
  if (changed) fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2));
}
ensureDB();

function readDB() { return JSON.parse(fs.readFileSync(DB_PATH, "utf8")); }
function writeDB(db) { fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2)); }

/* ============ إرسال البريد ============ */
async function sendEmail(to, subject, html) {
  if (!RESEND_API_KEY) {
    console.log(`📧 [وضع التطوير] بريد إلى ${to} — الموضوع: ${subject}`);
    console.log(`   المحتوى: ${html.replace(/<[^>]+>/g, " ").slice(0, 200)}`);
    return { dev: true };
  }
  try {
    const res = await fetch("https://api.resend.com/emails", {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${RESEND_API_KEY}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ from: `${APP_NAME} <${MAIL_FROM}>`, to: [to], subject, html }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || "فشل إرسال البريد");
    return { ok: true, id: data.id };
  } catch (e) {
    console.error("Email error:", e.message);
    throw new Error("تعذّر إرسال البريد: " + e.message);
  }
}

function genOTP() {
  return String(Math.floor(100000 + Math.random() * 900000));
}

function saveOTP(db, email, code, purpose, extra = {}) {
  db.otps = (db.otps || []).filter(o => !(o.email === email && o.purpose === purpose));
  db.otps.push({
    email: email.toLowerCase(),
    code,
    purpose,
    ...extra,
    expires: Date.now() + 10 * 60 * 1000, // 10 دقائق
  });
}

function verifyOTP(db, email, code, purpose) {
  const otp = (db.otps || []).find(o =>
    o.email === email.toLowerCase() && o.purpose === purpose && o.code === code
  );
  if (!otp) return { ok: false, error: "الرمز غير صحيح" };
  if (Date.now() > otp.expires) return { ok: false, error: "انتهت صلاحية الرمز" };
  return { ok: true, otp };
}

function consumeOTP(db, email, purpose) {
  db.otps = (db.otps || []).filter(o => !(o.email === email.toLowerCase() && o.purpose === purpose));
}

/* ============ المصادقة ============ */
function auth(req, res, next) {
  const h = req.headers.authorization || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : null;
  if (!token) return res.status(401).json({ error: "غير مصرح" });
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    const db = readDB();
    const user = db.users.find((u) => u.id === payload.id);
    if (!user) return res.status(401).json({ error: "مستخدم غير موجود" });
    if (!user.verified) return res.status(403).json({ error: "الحساب غير مفعّل" });
    req.user = user;
    next();
  } catch {
    return res.status(401).json({ error: "جلسة منتهية" });
  }
}
function adminOnly(req, res, next) {
  if (req.user.role !== "admin") return res.status(403).json({ error: "صلاحية المدير فقط" });
  next();
}

/* ============ التسجيل + إرسال OTP ============ */
app.post("/api/auth/register", async (req, res) => {
  try {
    const { email, firstName, lastName, password } = req.body;
    if (!email || !firstName || !lastName || !password)
      return res.status(400).json({ error: "جميع الحقول مطلوبة" });
    if (password.length < 6)
      return res.status(400).json({ error: "كلمة المرور 6 أحرف على الأقل" });
    const emailRe = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRe.test(email)) return res.status(400).json({ error: "بريد غير صالح" });

    const db = readDB();
    const existing = db.users.find((u) => u.email.toLowerCase() === email.toLowerCase());
    if (existing && existing.verified)
      return res.status(409).json({ error: "البريد مسجل مسبقاً" });

    // إن كان مسجلاً وغير مفعّل → نعيد إرسال الرمز ونحدّث بياناته
    let user = existing;
    if (existing) {
      existing.firstName = firstName.trim();
      existing.lastName = lastName.trim();
      existing.password = bcrypt.hashSync(password, 10);
    } else {
      user = {
        id: "u_" + Date.now().toString(36) + Math.random().toString(36).slice(2, 6),
        email: email.trim(),
        firstName: firstName.trim(),
        lastName: lastName.trim(),
        password: bcrypt.hashSync(password, 10),
        role: "user",
        verified: false,
        createdAt: new Date().toISOString(),
      };
      db.users.push(user);
    }

    const code = genOTP();
    saveOTP(db, email, code, "register");
    writeDB(db);

    const html = `
      <div dir="rtl" style="font-family:Tahoma,Arial,sans-serif;max-width:560px;margin:auto;padding:24px;background:#f4f7f5;border-radius:14px">
        <div style="background:#0b5d3b;color:#fff;padding:18px;border-radius:12px;text-align:center">
          <h2 style="margin:0;font-size:20px">منصة التكوين المتخصص</h2>
          <p style="margin:6px 0 0;font-size:12px;opacity:.85">وزارة التربية الوطنية — المعهد الوطني للتكوين</p>
        </div>
        <p style="margin-top:22px;font-size:15px">مرحباً <b>${firstName} ${lastName}</b>،</p>
        <p style="font-size:14px;line-height:1.9">لتأكيد تسجيلك في المنصة، أدخل الرمز التالي:</p>
        <div style="text-align:center;margin:22px 0">
          <div style="display:inline-block;background:#fff;border:2px solid #c9a227;border-radius:12px;padding:16px 32px;font-size:32px;font-weight:800;letter-spacing:8px;color:#0b5d3b">${code}</div>
        </div>
        <p style="font-size:13px;color:#666;line-height:1.8">الرمز صالح لمدة <b>10 دقائق</b>. إن لم تكن أنت من سجّل، تجاهل هذه الرسالة.</p>
        <hr style="border:0;border-top:1px solid #d7e2dc;margin:22px 0">
        <p style="font-size:11px;color:#888;text-align:center">الجمهورية الجزائرية الديمقراطية الشعبية — وزارة التربية الوطنية © 2025</p>
      </div>`;
    try {
      const mailRes = await sendEmail(email, "رمز تفعيل حسابك — منصة التكوين المتخصص", html);
      const payload = { message: "تم إرسال رمز التفعيل إلى بريدك" };
      if (mailRes.dev) payload.devCode = code; // في وضع التطوير فقط
      res.json(payload);
    } catch (e) {
      res.status(500).json({ error: e.message });
    }
  } catch (e) {
    res.status(500).json({ error: "خطأ في الخادم" });
  }
});

/* ============ تأكيد OTP ============ */
app.post("/api/auth/verify-otp", (req, res) => {
  const { email, code, purpose } = req.body;
  const db = readDB();
  const v = verifyOTP(db, email, code, purpose || "register");
  if (!v.ok) return res.status(400).json({ error: v.error });

  if (purpose === "register" || !purpose) {
    const user = db.users.find(u => u.email.toLowerCase() === email.toLowerCase());
    if (!user) return res.status(404).json({ error: "مستخدم غير موجود" });
    user.verified = true;
    consumeOTP(db, email, "register");
    writeDB(db);
    const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: "30d" });
    return res.json({
      token,
      user: { id: user.id, email: user.email, firstName: user.firstName, lastName: user.lastName, role: user.role },
    });
  }
  res.json({ ok: true });
});

/* ============ إعادة إرسال OTP ============ */
app.post("/api/auth/resend-otp", async (req, res) => {
  try {
    const { email, purpose } = req.body;
    const db = readDB();
    const user = db.users.find(u => u.email.toLowerCase() === (email || "").toLowerCase());
    if (!user) return res.status(404).json({ error: "البريد غير مسجل" });
    if (purpose === "register" && user.verified)
      return res.status(400).json({ error: "الحساب مفعّل مسبقاً" });
    if (purpose === "reset" && !user.verified)
      return res.status(400).json({ error: "الحساب غير مفعّل" });

    const code = genOTP();
    saveOTP(db, email, code, purpose || "register");
    writeDB(db);

    const subject = purpose === "reset"
      ? "إعادة تعيين كلمة المرور — منصة التكوين المتخصص"
      : "رمز تفعيل حسابك — منصة التكوين المتخصص";
    const html = `<div dir="rtl" style="font-family:Tahoma;padding:20px">
      <h2 style="color:#0b5d3b">${subject}</h2>
      <p>الرمز الخاص بك:</p>
      <div style="font-size:30px;font-weight:800;letter-spacing:6px;color:#0b5d3b">${code}</div>
      <p style="color:#666;font-size:12px">صالح لمدة 10 دقائق.</p></div>`;
    const mailRes = await sendEmail(email, subject, html);
    const payload = { message: "تم إرسال الرمز" };
    if (mailRes.dev) payload.devCode = code;
    res.json(payload);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

/* ============ الدخول ============ */
app.post("/api/auth/login", (req, res) => {
  const { email, password } = req.body;
  const db = readDB();
  const user = db.users.find((u) => u.email.toLowerCase() === (email || "").toLowerCase());
  if (!user || !bcrypt.compareSync(password || "", user.password))
    return res.status(401).json({ error: "بيانات الدخول خاطئة" });
  if (!user.verified)
    return res.status(403).json({ error: "الحساب غير مفعّل — أكمل التفعيل بالرمز المرسل إلى بريدك", needsVerify: true });
  const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: "30d" });
  res.json({
    token,
    user: { id: user.id, email: user.email, firstName: user.firstName, lastName: user.lastName, role: user.role },
  });
});

app.get("/api/auth/me", auth, (req, res) => {
  const u = req.user;
  res.json({ id: u.id, email: u.email, firstName: u.firstName, lastName: u.lastName, role: u.role });
});

/* ============ تغيير الاسم واللقب ============ */
app.put("/api/auth/profile", auth, (req, res) => {
  const { firstName, lastName } = req.body;
  if (!firstName || !lastName) return res.status(400).json({ error: "الاسم واللقب مطلوبان" });
  const db = readDB();
  const user = db.users.find((u) => u.id === req.user.id);
  user.firstName = firstName.trim();
  user.lastName = lastName.trim();
  writeDB(db);
  res.json({ id: user.id, email: user.email, firstName: user.firstName, lastName: user.lastName, role: user.role });
});

/* ============ تغيير كلمة المرور ============ */
app.put("/api/auth/change-password", auth, (req, res) => {
  const { currentPassword, newPassword } = req.body;
  if (!currentPassword || !newPassword) return res.status(400).json({ error: "الحقول مطلوبة" });
  if (newPassword.length < 6) return res.status(400).json({ error: "كلمة المرور 6 أحرف على الأقل" });
  const db = readDB();
  const user = db.users.find((u) => u.id === req.user.id);
  if (!bcrypt.compareSync(currentPassword, user.password))
    return res.status(401).json({ error: "كلمة المرور الحالية خاطئة" });
  user.password = bcrypt.hashSync(newPassword, 10);
  writeDB(db);
  res.json({ ok: true, message: "تم تغيير كلمة المرور" });
});

/* ============ طلب تغيير البريد (إرسال رمز إلى البريد الجديد) ============ */
app.post("/api/auth/change-email", auth, async (req, res) => {
  try {
    const { newEmail, password } = req.body;
    if (!newEmail || !password) return res.status(400).json({ error: "الحقول مطلوبة" });
    const emailRe = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRe.test(newEmail)) return res.status(400).json({ error: "بريد غير صالح" });
    const db = readDB();
    const user = db.users.find((u) => u.id === req.user.id);
    if (!bcrypt.compareSync(password, user.password))
      return res.status(401).json({ error: "كلمة المرور خاطئة" });
    if (db.users.find(u => u.email.toLowerCase() === newEmail.toLowerCase() && u.id !== user.id))
      return res.status(409).json({ error: "البريد مستخدم من قبل" });
    const code = genOTP();
    saveOTP(db, newEmail, code, "change-email", { userId: user.id });
    writeDB(db);
    const html = `<div dir="rtl" style="font-family:Tahoma;padding:20px">
      <h2 style="color:#0b5d3b">تأكيد تغيير البريد</h2>
      <p>لتأكيد تغيير بريدك إلى هذا العنوان، أدخل الرمز:</p>
      <div style="font-size:30px;font-weight:800;letter-spacing:6px;color:#0b5d3b">${code}</div>
      <p style="color:#666;font-size:12px">صالح لمدة 10 دقائق.</p></div>`;
    const mailRes = await sendEmail(newEmail, "تأكيد تغيير البريد — منصة التكوين المتخصص", html);
    const payload = { message: "تم إرسال رمز التأكيد إلى البريد الجديد" };
    if (mailRes.dev) payload.devCode = code;
    res.json(payload);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post("/api/auth/confirm-email-change", auth, (req, res) => {
  const { newEmail, code } = req.body;
  const db = readDB();
  const v = verifyOTP(db, newEmail, code, "change-email");
  if (!v.ok) return res.status(400).json({ error: v.error });
  const user = db.users.find(u => u.id === req.user.id);
  user.email = newEmail.trim();
  consumeOTP(db, newEmail, "change-email");
  writeDB(db);
  res.json({ id: user.id, email: user.email, firstName: user.firstName, lastName: user.lastName, role: user.role });
});

/* ============ استعادة كلمة المرور (نسيت كلمة المرور) ============ */
app.post("/api/auth/forgot-password", async (req, res) => {
  try {
    const { email } = req.body;
    const db = readDB();
    const user = db.users.find(u => u.email.toLowerCase() === (email || "").toLowerCase());
    if (!user) return res.status(404).json({ error: "البريد غير مسجل" });
    const code = genOTP();
    saveOTP(db, email, code, "reset");
    writeDB(db);
    const html = `<div dir="rtl" style="font-family:Tahoma;padding:20px">
      <h2 style="color:#0b5d3b">إعادة تعيين كلمة المرور</h2>
      <p>أدخل الرمز التالي لإعادة تعيين كلمة المرور:</p>
      <div style="font-size:30px;font-weight:800;letter-spacing:6px;color:#0b5d3b">${code}</div>
      <p style="color:#666;font-size:12px">صالح لمدة 10 دقائق.</p></div>`;
    const mailRes = await sendEmail(email, "إعادة تعيين كلمة المرور — منصة التكوين المتخصص", html);
    const payload = { message: "تم إرسال رمز إعادة التعيين إلى بريدك" };
    if (mailRes.dev) payload.devCode = code;
    res.json(payload);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post("/api/auth/reset-password", (req, res) => {
  const { email, code, newPassword } = req.body;
  if (!newPassword || newPassword.length < 6)
    return res.status(400).json({ error: "كلمة المرور 6 أحرف على الأقل" });
  const db = readDB();
  const v = verifyOTP(db, email, code, "reset");
  if (!v.ok) return res.status(400).json({ error: v.error });
  const user = db.users.find(u => u.email.toLowerCase() === email.toLowerCase());
  if (!user) return res.status(404).json({ error: "مستخدم غير موجود" });
  user.password = bcrypt.hashSync(newPassword, 10);
  consumeOTP(db, email, "reset");
  writeDB(db);
  res.json({ ok: true, message: "تمت إعادة تعيين كلمة المرور" });
});

/* ============ الوحدات ============ */
app.get("/api/units", auth, (req, res) => {
  const db = readDB();
  res.json(db.units);
});
app.post("/api/units", auth, adminOnly, (req, res) => {
  const db = readDB();
  const unit = { id: "unit_" + Date.now().toString(36), ...req.body };
  db.units.push(unit);
  writeDB(db);
  res.json(unit);
});
app.put("/api/units/:id", auth, adminOnly, (req, res) => {
  const db = readDB();
  const idx = db.units.findIndex((u) => u.id === req.params.id);
  if (idx < 0) return res.status(404).json({ error: "غير موجود" });
  db.units[idx] = { ...db.units[idx], ...req.body, id: req.params.id };
  writeDB(db);
  res.json(db.units[idx]);
});
app.delete("/api/units/:id", auth, adminOnly, (req, res) => {
  const db = readDB();
  db.units = db.units.filter((u) => u.id !== req.params.id);
  writeDB(db);
  res.json({ ok: true });
});

/* ============ المستخدمون ============ */
app.get("/api/users", auth, adminOnly, (req, res) => {
  const db = readDB();
  res.json(db.users.map((u) => ({
    id: u.id, email: u.email, firstName: u.firstName, lastName: u.lastName,
    role: u.role, verified: u.verified, createdAt: u.createdAt
  })));
});
app.put("/api/users/:id", auth, adminOnly, (req, res) => {
  const db = readDB();
  const user = db.users.find((u) => u.id === req.params.id);
  if (!user) return res.status(404).json({ error: "غير موجود" });
  if (req.body.firstName) user.firstName = req.body.firstName.trim();
  if (req.body.lastName) user.lastName = req.body.lastName.trim();
  if (req.body.role && ["admin", "user"].includes(req.body.role)) user.role = req.body.role;
  writeDB(db);
  res.json({ id: user.id, email: user.email, firstName: user.firstName, lastName: user.lastName, role: user.role });
});
app.delete("/api/users/:id", auth, adminOnly, (req, res) => {
  const db = readDB();
  if (req.params.id === "u_admin") return res.status(400).json({ error: "لا يمكن حذف المدير الرئيسي" });
  db.users = db.users.filter((u) => u.id !== req.params.id);
  writeDB(db);
  res.json({ ok: true });
});

/* ============ الانشغالات ============ */
app.get("/api/issues", auth, (req, res) => {
  const db = readDB();
  if (req.user.role === "admin") return res.json(db.issues || []);
  res.json((db.issues || []).filter((i) => i.userId === req.user.id));
});
app.post("/api/issues", auth, (req, res) => {
  const { subject, message } = req.body;
  if (!subject || !message) return res.status(400).json({ error: "الموضوع والرسالة مطلوبان" });
  const db = readDB();
  if (!db.issues) db.issues = [];
  const issue = {
    id: "issue_" + Date.now().toString(36),
    userId: req.user.id,
    userName: `${req.user.firstName} ${req.user.lastName}`,
    userEmail: req.user.email,
    subject: subject.trim(),
    message: message.trim(),
    reply: "",
    status: "pending",
    createdAt: new Date().toISOString(),
    repliedAt: null,
  };
  db.issues.push(issue);
  writeDB(db);
  res.json(issue);
});
app.put("/api/issues/:id", auth, adminOnly, (req, res) => {
  const db = readDB();
  const issue = (db.issues || []).find((i) => i.id === req.params.id);
  if (!issue) return res.status(404).json({ error: "غير موجود" });
  if (req.body.reply !== undefined) {
    issue.reply = req.body.reply.trim();
    issue.status = "answered";
    issue.repliedAt = new Date().toISOString();
  }
  writeDB(db);
  res.json(issue);
});

app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.listen(PORT, () => {
  console.log(`✅ منصة التكوين المتخصص تعمل على http://localhost:${PORT}`);
  console.log(`👤 المدير: ${process.env.ADMIN_EMAIL || "admin@education.dz"} / ${process.env.ADMIN_PASSWORD || "Admin@2025"}`);
  console.log(RESEND_API_KEY ? "📧 البريد: Resend مُفعّل" : "📧 البريد: وضع التطوير (الرمز يظهر على الشاشة)");
});