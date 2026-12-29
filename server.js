require("dotenv").config();
const express = require("express");
const path = require("path");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const cors = require("cors");
const { createClient } = require("@supabase/supabase-js");

process.on("unhandledRejection", e => console.error("unhandledRejection:", e && e.message));
const crypto = require("crypto");
const app = express();
app.set("trust proxy", 1);
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET === "dev-secret-change-me") {
  console.error("❌ JWT_SECRET manquant. Ajoutez une valeur aléatoire longue dans .env / Render.");
  process.exit(1);
}
if (JWT_SECRET.length < 32) console.warn("⚠️ JWT_SECRET trop court (32 caractères minimum conseillés)");
const esc = s => String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const RESEND_API_KEY = process.env.RESEND_API_KEY || "";
const MAIL_FROM = process.env.MAIL_FROM || "onboarding@resend.dev";
// الافتراضي: يوافق المدير على كل حساب جديد. ضع EMAIL_VERIFICATION=on لتفعيل رموز البريد (يتطلب نطاقاً موثّقاً في Resend)
const EMAIL_VERIFY = process.env.EMAIL_VERIFICATION === "on";
const APP_NAME = " منصة التّكوين التّحضيري والمتخصص";

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_KEY
);

app.use(cors(process.env.APP_ORIGIN ? { origin: process.env.APP_ORIGIN.split(",") } : {}));
app.use((req, res, next) => {
  res.set({ "X-Content-Type-Options": "nosniff", "X-Frame-Options": "SAMEORIGIN", "Referrer-Policy": "same-origin" });
  next();
});
app.use("/api/auth", express.json({ limit: "50kb" }));
app.use("/api/issues", express.json({ limit: "100kb" }));
app.use("/api/board", express.json({ limit: "300kb" }));
app.use("/api/downloads", express.json({ limit: "20kb" }));
app.use(express.json({ limit: "25mb" }));
app.use("/api/auth", (req, res, next) => {
  for (const k in (req.body || {})) if (typeof req.body[k] !== "string") return res.status(400).json({ error: "طلب غير صالح" });
  next();
});
const { rateLimit } = require("express-rate-limit");
app.use(
  ["/api/auth/login", "/api/auth/verify-otp", "/api/auth/resend-otp", "/api/auth/forgot-password", "/api/auth/reset-password", "/api/auth/register", "/api/auth/confirm-email-change"],
  rateLimit({ windowMs: 15 * 60 * 1000, max: 30, skipSuccessfulRequests: true, standardHeaders: true, legacyHeaders: false,
    message: { error: "محاولات كثيرة، أعد المحاولة بعد 15 دقيقة" } })
);
["data.js", "logo.png", "manifest.json", "sw.js", "icon-192.png", "icon-512.png"].forEach(f =>
  app.get("/" + f, (req, res, next) =>
    res.sendFile(path.join(__dirname, f), f === "sw.js" ? { headers: { "Cache-Control": "no-cache" } } : {},
      err => { if (err && !res.headersSent) next(); })));

/* ============ إرسال البريد ============ */
async function sendEmail(to, subject, html) {
  if (!RESEND_API_KEY) {
    console.log(`📧 [وضع التطوير] بريد إلى ${to} — ${subject}`);
    return { dev: true };
  }
  const res = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: { "Authorization": `Bearer ${RESEND_API_KEY}`, "Content-Type": "application/json" },
    body: JSON.stringify({ from: `${APP_NAME} <${MAIL_FROM}>`, to: [to], subject, html }),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.message || "فشل إرسال البريد");
  return { ok: true, id: data.id };
}

function genOTP() { return String(crypto.randomInt(100000, 1000000)); }

async function saveOTP(email, code, purpose, extra = {}) {
  await supabase.from("otps").upsert({
    email: email.toLowerCase(), code, purpose,
    expires: Date.now() + 10 * 60 * 1000, extra
  }, { onConflict: "email,purpose" });
}

async function verifyOTP(email, code, purpose) {
  const { data } = await supabase.from("otps").select("*")
    .eq("email", email.toLowerCase()).eq("purpose", purpose).eq("code", code).single();
  if (!data) return { ok: false, error: "الرمز غير صحيح" };
  if (Date.now() > data.expires) return { ok: false, error: "انتهت صلاحية الرمز" };
  return { ok: true };
}

async function consumeOTP(email, purpose) {
  await supabase.from("otps").delete().eq("email", email.toLowerCase()).eq("purpose", purpose);
}

/* ============ المصادقة ============ */
async function auth(req, res, next) {
  const h = req.headers.authorization || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : null;
  if (!token) return res.status(401).json({ error: "غير مصرح" });
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    const { data: user } = await supabase.from("users").select("*").eq("id", payload.id).single();
    if (!user) return res.status(401).json({ error: "مستخدم غير موجود" });
    if (!user.verified) return res.status(403).json({ error: "الحساب غير مفعّل" });
    req.user = user;
    next();
  } catch { return res.status(401).json({ error: "جلسة منتهية" }); }
}
function adminOnly(req, res, next) {
  if (req.user.role !== "admin") return res.status(403).json({ error: "صلاحية المدير فقط" });
  next();
}

/* ============ التسجيل ============ */
app.post("/api/auth/register", async (req, res) => {
  try {
    const { email, firstName, lastName, password } = req.body;
    if (!email || !firstName || !lastName || !password)
      return res.status(400).json({ error: "جميع الحقول مطلوبة" });
    if (password.length < 6) return res.status(400).json({ error: "كلمة المرور 6 أحرف على الأقل" });

    const { data: existing } = await supabase.from("users").select("*")
      .eq("email", email.toLowerCase()).single();

    if (existing && existing.verified)
      return res.status(409).json({ error: "البريد مسجل مسبقاً" });

    if (existing) {
      await supabase.from("users").update({
        first_name: firstName.trim(), last_name: lastName.trim(),
        password: bcrypt.hashSync(password, 10)
      }).eq("id", existing.id);
    } else {
      await supabase.from("users").insert({
        id: "u_" + Date.now().toString(36) + Math.random().toString(36).slice(2, 6),
        email: email.trim().toLowerCase(), first_name: firstName.trim(),
        last_name: lastName.trim(), password: bcrypt.hashSync(password, 10),
        role: "user", verified: false
      });
    }

    if (!EMAIL_VERIFY) return res.json({ pending: true, message: "تم إنشاء حسابك، وسيُفعَّل بعد موافقة المشرف." });

    const code = genOTP();
    await saveOTP(email, code, "register");

    const html = `<div dir="rtl" style="font-family:Tahoma;padding:24px">
      <h2 style="color:#0b5d3b">منصة التكوين المتخصص</h2>
      <p>مرحباً ${esc(firstName)} ${esc(lastName)}، رمز تفعيل حسابك:</p>
      <div style="font-size:32px;font-weight:800;letter-spacing:8px;color:#0b5d3b">${code}</div>
      <p style="color:#666">صالح لمدة 10 دقائق.</p></div>`;
    try {
      const mailRes = await sendEmail(email, "رمز تفعيل حسابك — منصة التكوين المتخصص", html);
      const payload = { message: "تم إرسال رمز التفعيل إلى بريدك" };
      if (mailRes.dev && process.env.NODE_ENV !== "production") payload.devCode = code;
      res.json(payload);
    } catch (e) { res.status(500).json({ error: e.message }); }
  } catch (e) { res.status(500).json({ error: "خطأ في الخادم" }); }
});

app.post("/api/auth/verify-otp", async (req, res) => {
  const { email, code, purpose } = req.body;
  const v = await verifyOTP(email, code, purpose || "register");
  if (!v.ok) return res.status(400).json({ error: v.error });

  if (purpose === "register" || !purpose) {
    const { data: user } = await supabase.from("users").select("*")
      .eq("email", email.toLowerCase()).single();
    if (!user) return res.status(404).json({ error: "مستخدم غير موجود" });
    await supabase.from("users").update({ verified: true }).eq("id", user.id);
    await consumeOTP(email, "register");
    const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: "30d" });
    return res.json({ token, user: { id: user.id, email: user.email, firstName: user.first_name, lastName: user.last_name, role: user.role } });
  }
  res.json({ ok: true });
});

app.post("/api/auth/resend-otp", async (req, res) => {
  try {
    const { email, purpose } = req.body;
    const { data: user } = await supabase.from("users").select("*")
      .eq("email", email.toLowerCase()).single();
    if (!user) return res.status(404).json({ error: "البريد غير مسجل" });
    if (purpose === "register" && user.verified) return res.status(400).json({ error: "الحساب مفعّل مسبقاً" });
    if (purpose === "reset" && !user.verified) return res.status(400).json({ error: "الحساب غير مفعّل" });

    const code = genOTP();
    await saveOTP(email, code, purpose || "register");
    const subject = purpose === "reset" ? "إعادة تعيين كلمة المرور" : "رمز تفعيل حسابك";
    const html = `<div dir="rtl" style="font-family:Tahoma;padding:20px"><h2 style="color:#0b5d3b">${subject}</h2>
      <div style="font-size:30px;font-weight:800;letter-spacing:6px;color:#0b5d3b">${code}</div></div>`;
    const mailRes = await sendEmail(email, subject, html);
    const payload = { message: "تم إرسال الرمز" };
    if (mailRes.dev && process.env.NODE_ENV !== "production") payload.devCode = code;
    res.json(payload);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post("/api/auth/login", async (req, res) => {
  const { email, password } = req.body;
  const { data: user } = await supabase.from("users").select("*")
    .eq("email", (email || "").toLowerCase()).single();
  if (!user || !bcrypt.compareSync(password || "", user.password))
    return res.status(401).json({ error: "بيانات الدخول خاطئة" });
  if (!user.verified)
    return EMAIL_VERIFY
      ? res.status(403).json({ error: "الحساب غير مفعّل — أكمل التفعيل", needsVerify: true })
      : res.status(403).json({ error: "حسابك بانتظار موافقة المشرف", pending: true });
  const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: "30d" });
  res.json({ token, user: { id: user.id, email: user.email, firstName: user.first_name, lastName: user.last_name, role: user.role } });
});

app.get("/api/auth/me", auth, (req, res) => {
  const u = req.user;
  res.json({ id: u.id, email: u.email, firstName: u.first_name, lastName: u.last_name, role: u.role });
});

app.put("/api/auth/profile", auth, async (req, res) => {
  const { firstName, lastName } = req.body;
  if (!firstName || !lastName) return res.status(400).json({ error: "الاسم واللقب مطلوبان" });
  await supabase.from("users").update({ first_name: firstName.trim(), last_name: lastName.trim() }).eq("id", req.user.id);
  res.json({ id: req.user.id, email: req.user.email, firstName: firstName.trim(), lastName: lastName.trim(), role: req.user.role });
});

app.put("/api/auth/change-password", auth, async (req, res) => {
  const { currentPassword, newPassword } = req.body;
  if (!currentPassword || !newPassword) return res.status(400).json({ error: "الحقول مطلوبة" });
  if (newPassword.length < 6) return res.status(400).json({ error: "كلمة المرور 6 أحرف على الأقل" });
  if (!bcrypt.compareSync(currentPassword, req.user.password))
    return res.status(401).json({ error: "كلمة المرور الحالية خاطئة" });
  await supabase.from("users").update({ password: bcrypt.hashSync(newPassword, 10) }).eq("id", req.user.id);
  res.json({ ok: true, message: "تم تغيير كلمة المرور" });
});

app.post("/api/auth/change-email", auth, async (req, res) => {
  try {
    const { newEmail, password } = req.body;
    if (!newEmail || !password) return res.status(400).json({ error: "الحقول مطلوبة" });
    if (!bcrypt.compareSync(password, req.user.password))
      return res.status(401).json({ error: "كلمة المرور خاطئة" });
    const { data: exists } = await supabase.from("users").select("id").eq("email", newEmail.toLowerCase()).single();
    if (exists && exists.id !== req.user.id) return res.status(409).json({ error: "البريد مستخدم من قبل" });
    const code = genOTP();
    await saveOTP(newEmail, code, "change-email", { userId: req.user.id });
    const html = `<div dir="rtl" style="font-family:Tahoma;padding:20px"><h2 style="color:#0b5d3b">تأكيد تغيير البريد</h2>
      <div style="font-size:30px;font-weight:800;letter-spacing:6px;color:#0b5d3b">${code}</div></div>`;
    const mailRes = await sendEmail(newEmail, "تأكيد تغيير البريد", html);
    const payload = { message: "تم إرسال رمز التأكيد إلى البريد الجديد" };
    if (mailRes.dev && process.env.NODE_ENV !== "production") payload.devCode = code;
    res.json(payload);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post("/api/auth/confirm-email-change", auth, async (req, res) => {
  const { newEmail, code } = req.body;
  const v = await verifyOTP(newEmail, code, "change-email");
  if (!v.ok) return res.status(400).json({ error: v.error });
  await supabase.from("users").update({ email: newEmail.trim() }).eq("id", req.user.id);
  await consumeOTP(newEmail, "change-email");
  res.json({ id: req.user.id, email: newEmail.trim(), firstName: req.user.first_name, lastName: req.user.last_name, role: req.user.role });
});

app.post("/api/auth/forgot-password", async (req, res) => {
  if (!EMAIL_VERIFY && String(req.body.email || "").trim().toLowerCase() !== String(process.env.ADMIN_EMAIL || "").trim().toLowerCase())
    return res.status(400).json({ error: "تواصل مع المشرف لإعادة تعيين كلمة مرورك" });
  try {
    const { email } = req.body;
    const { data: user } = await supabase.from("users").select("*").eq("email", email.toLowerCase()).single();
    if (!user) return res.status(404).json({ error: "البريد غير مسجل" });
    const code = genOTP();
    await saveOTP(email, code, "reset");
    const html = `<div dir="rtl" style="font-family:Tahoma;padding:20px"><h2 style="color:#0b5d3b">إعادة تعيين كلمة المرور</h2>
      <div style="font-size:30px;font-weight:800;letter-spacing:6px;color:#0b5d3b">${code}</div></div>`;
    const mailRes = await sendEmail(email, "إعادة تعيين كلمة المرور", html);
    const payload = { message: "تم إرسال رمز إعادة التعيين" };
    if (mailRes.dev && process.env.NODE_ENV !== "production") payload.devCode = code;
    res.json(payload);
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post("/api/auth/reset-password", async (req, res) => {
  const { email, code, newPassword } = req.body;
  if (!newPassword || newPassword.length < 6) return res.status(400).json({ error: "كلمة المرور 6 أحرف على الأقل" });
  const v = await verifyOTP(email, code, "reset");
  if (!v.ok) return res.status(400).json({ error: v.error });
  const { data: user } = await supabase.from("users").select("*").eq("email", email.toLowerCase()).single();
  if (!user) return res.status(404).json({ error: "مستخدم غير موجود" });
  await supabase.from("users").update({ password: bcrypt.hashSync(newPassword, 10) }).eq("id", user.id);
  await consumeOTP(email, "reset");
  res.json({ ok: true, message: "تمت إعادة تعيين كلمة المرور" });
});

/* ============ الوحدات ============ */
app.get("/api/units", auth, async (req, res) => {
  const { data } = await supabase.from("units").select("*");
  res.json((data || []).map(u => ({ ...u.data, id: u.id })));
});

// ذاكرة قصيرة لمنع تكرار الطلب نفسه عند النقر المزدوج أو بطء الشبكة
const RECENT = new Map();
const recent = (k, ms) => { const r = RECENT.get(k); return r && Date.now() - r.t < ms ? r.v : null; };
const remember = (k, v) => { RECENT.set(k, { t: Date.now(), v }); if (RECENT.size > 300) for (const [x, r] of RECENT) if (Date.now() - r.t > 120000) RECENT.delete(x); };

app.post("/api/units", auth, adminOnly, async (req, res) => {
  const dupKey = `unit|${req.user.id}|${String(req.body.title || "").trim()}`;
  const dup = recent(dupKey, 30000);
  if (dup) return res.json(dup);
  const id = req.body.id || "unit_" + Date.now().toString(36);
  const unit = { ...req.body, id };
  await supabase.from("units").upsert({ id, data: unit });
  remember(dupKey, unit);
  res.json(unit);
});

app.put("/api/units/:id", auth, adminOnly, async (req, res) => {
  const { data: existing } = await supabase.from("units").select("*").eq("id", req.params.id).single();
  if (!existing) return res.status(404).json({ error: "غير موجود" });
  const updated = { ...existing.data, ...req.body, id: req.params.id };
  await supabase.from("units").update({ data: updated }).eq("id", req.params.id);
  res.json(updated);
});

app.delete("/api/units/:id", auth, adminOnly, async (req, res) => {
  await supabase.from("units").delete().eq("id", req.params.id);
  res.json({ ok: true });
});

/* ============ المستخدمون ============ */
app.get("/api/users", auth, adminOnly, async (req, res) => {
  const { data } = await supabase.from("users").select("*");
  res.json((data || []).map(u => ({
    id: u.id, email: u.email, firstName: u.first_name, lastName: u.last_name,
    role: u.role, verified: u.verified, createdAt: u.created_at
  })));
});

app.put("/api/users/:id", auth, adminOnly, async (req, res) => {
  const updates = {};
  if (req.body.firstName) updates.first_name = req.body.firstName.trim();
  if (req.body.lastName) updates.last_name = req.body.lastName.trim();
  if (req.body.role && ["admin", "user"].includes(req.body.role)) updates.role = req.body.role;
  if (typeof req.body.verified === "boolean" && req.params.id !== "u_admin") updates.verified = req.body.verified;
  if (typeof req.body.newPassword === "string") {
    if (req.body.newPassword.length < 6) return res.status(400).json({ error: "كلمة المرور 6 أحرف على الأقل" });
    updates.password = bcrypt.hashSync(req.body.newPassword, 10);
  }
  await supabase.from("users").update(updates).eq("id", req.params.id);
  const { data: user } = await supabase.from("users").select("*").eq("id", req.params.id).single();
  res.json({ id: user.id, email: user.email, firstName: user.first_name, lastName: user.last_name, role: user.role, verified: user.verified });
});

app.delete("/api/users/:id", auth, adminOnly, async (req, res) => {
  if (req.params.id === "u_admin") return res.status(400).json({ error: "لا يمكن حذف المدير الرئيسي" });
  await supabase.from("users").delete().eq("id", req.params.id);
  res.json({ ok: true });
});

/* ============ الانشغالات ============ */
app.get("/api/issues", auth, async (req, res) => {
  let query = supabase.from("issues").select("*").order("created_at", { ascending: false });
  if (req.user.role !== "admin") query = query.eq("user_id", req.user.id);
  const { data } = await query;
  res.json((data || []).map(i => ({
    id: i.id, userId: i.user_id, userName: i.user_name, userEmail: i.user_email,
    subject: i.subject, message: i.message, reply: i.reply, status: i.status,
    createdAt: i.created_at, repliedAt: i.replied_at
  })));
});

app.post("/api/issues", auth, async (req, res) => {
  const { subject, message } = req.body;
  if (typeof subject !== "string" || typeof message !== "string" || !subject.trim() || !message.trim())
    return res.status(400).json({ error: "الموضوع والرسالة مطلوبان" });
  const dupKey = `issue|${req.user.id}|${subject.trim()}|${message.trim()}`;
  const dup = recent(dupKey, 60000);
  if (dup) return res.json(dup);
  const id = "issue_" + Date.now().toString(36);
  await supabase.from("issues").insert({
    id, user_id: req.user.id, user_name: `${req.user.first_name} ${req.user.last_name}`,
    user_email: req.user.email, subject: subject.trim(), message: message.trim()
  });
  const out = { id, subject: subject.trim(), message: message.trim(), status: "pending" };
  remember(dupKey, out);
  res.json(out);
});

app.put("/api/issues/:id", auth, adminOnly, async (req, res) => {
  await supabase.from("issues").update({
    reply: req.body.reply.trim(), status: "answered", replied_at: new Date().toISOString()
  }).eq("id", req.params.id);
  res.json({ ok: true });
});

/* ============ تقديم الواجهة ============ */
/* ============ لوحة الإعلانات (تنبيهات، جدول التوقيت، رزنامة الامتحانات) ============ */
app.get("/api/board", auth, async (req, res) => {
  const { data } = await supabase.from("board").select("data").eq("id", "main").single();
  res.json({ notices: [], schedule: [], exams: [], ...((data && data.data) || {}) });
});
app.put("/api/board", auth, adminOnly, async (req, res) => {
  const clean = v => Array.isArray(v) ? v.filter(o => o && typeof o === "object").slice(0, 300).map(o => {
    const r = {};
    for (const k of Object.keys(o).slice(0, 12)) {
      if (typeof o[k] === "string") r[k.slice(0, 20)] = o[k].slice(0, 2000);
      else if (typeof o[k] === "boolean") r[k.slice(0, 20)] = o[k];
    }
    return r;
  }) : [];
  const d = { notices: clean(req.body.notices), schedule: clean(req.body.schedule), exams: clean(req.body.exams) };
  const { error } = await supabase.from("board").upsert({ id: "main", data: d });
  if (error) return res.status(500).json({ error: "تعذّر الحفظ — تأكد من إنشاء جدول board في Supabase" });
  res.json(d);
});

/* ============ تسجيل تحميلات المرفقات والملخصات ============ */
app.use(["/api/downloads", "/api/files/url"], rateLimit({ windowMs: 60 * 1000, max: 120, standardHeaders: true, legacyHeaders: false, message: { error: "طلبات كثيرة" } }));
app.post("/api/downloads", auth, async (req, res) => {
  try {
    const b = req.body || {}, s = (v, n) => String(v == null ? "" : v).slice(0, n);
    if (!b.attId) return res.status(400).json({ error: "طلب غير صالح" });
    if (req.user.role !== "admin") {   // لا تُسجَّل تجارب المدير
      await supabase.from("downloads").insert({
        att_id: s(b.attId, 300), att_name: s(b.attName, 200), unit_id: s(b.unitId, 80), axis_id: s(b.axisId, 80),
        kind: b.kind === "summary" ? "summary" : "attachment",
        user_id: req.user.id, user_name: `${req.user.first_name || ""} ${req.user.last_name || ""}`.trim(), user_email: req.user.email
      });
    }
    res.json({ ok: true });
  } catch { res.json({ ok: false }); }
});
app.get("/api/downloads", auth, adminOnly, async (req, res) => {
  const { data, error } = await supabase.from("downloads").select("*").order("created_at", { ascending: false }).limit(3000);
  if (error) return res.status(500).json({ error: "تأكد من إنشاء جدول downloads في Supabase" });
  res.json(data.map(d => ({ attId: d.att_id, attName: d.att_name, unitId: d.unit_id, axisId: d.axis_id, kind: d.kind,
    userId: d.user_id, userName: d.user_name, userEmail: d.user_email, at: d.created_at })));
});

/* ============ ملفات كبيرة في Supabase Storage (حتى 50 ميغابايت) ============ */
const FILE_BUCKET = "attachments", FILE_MAX = 50 * 1024 * 1024, FILE_RE = /^\d{10,}_[a-f0-9]{12}\.[a-z0-9]{1,8}$/;
app.put("/api/files", auth, adminOnly, express.raw({ type: () => true, limit: "52mb" }), async (req, res) => {
  try {
    if (!Buffer.isBuffer(req.body) || !req.body.length) return res.status(400).json({ error: "ملف فارغ" });
    if (req.body.length > FILE_MAX) return res.status(413).json({ error: "الحد الأقصى 50 ميغابايت" });
    let name = "file"; try { name = decodeURIComponent(String(req.headers["x-file-name"] || "file")); } catch {}
    const ext = ((name.split(".").pop() || "bin").toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 8)) || "bin";
    const path = `${Date.now()}_${crypto.randomBytes(6).toString("hex")}.${ext}`;
    const { error } = await supabase.storage.from(FILE_BUCKET).upload(path, req.body, {
      contentType: String(req.headers["x-file-type"] || "application/octet-stream").slice(0, 100), upsert: false });
    if (error) return res.status(500).json({ error: "تعذّر رفع الملف: " + error.message });
    res.json({ path, size: req.body.length });
  } catch { res.status(500).json({ error: "تعذّر رفع الملف" }); }
});
app.delete("/api/files", auth, adminOnly, async (req, res) => {
  const p = String(req.query.path || "");
  if (!FILE_RE.test(p)) return res.status(400).json({ error: "مسار غير صالح" });
  await supabase.storage.from(FILE_BUCKET).remove([p]);
  res.json({ ok: true });
});
// رابط مؤقت (دقيقتان) للتحميل أو المعاينة، ويُسجَّل التحميل هنا في الخادم
app.post("/api/files/url", auth, async (req, res) => {
  try {
    const b = req.body || {}, p = String(b.path || "");
    if (!FILE_RE.test(p)) return res.status(400).json({ error: "مسار غير صالح" });
    const name = String(b.name || "file").slice(0, 200), dl = b.mode !== "preview";
    const { data, error } = await supabase.storage.from(FILE_BUCKET).createSignedUrl(p, 120, dl ? { download: name } : undefined);
    if (error || !data) return res.status(404).json({ error: "الملف غير موجود" });
    if (dl && req.user.role !== "admin") {   // يُسجَّل التحميل فقط بعد التأكد من وجود الملف
      await supabase.from("downloads").insert({ att_id: p, att_name: name, unit_id: String(b.unitId || "").slice(0, 80), axis_id: String(b.axisId || "").slice(0, 80),
        kind: "attachment", user_id: req.user.id, user_name: `${req.user.first_name || ""} ${req.user.last_name || ""}`.trim(), user_email: req.user.email });
    }
    res.json({ url: data.signedUrl });
  } catch { res.status(500).json({ error: "تعذّر إنشاء رابط التحميل" }); }
});

app.get("*", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

app.listen(PORT, "0.0.0.0", () => {
  console.log(`✅ منصة التكوين المتخصص تعمل على http://localhost:${PORT}`);
  console.log(`👤 المدير: ${process.env.ADMIN_EMAIL || "admin@education.dz"}`);
  console.log(RESEND_API_KEY ? "📧 البريد: Resend مُفعّل" : "📧 البريد: وضع التطوير");
});

