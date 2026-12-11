const express = require("express");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;
// DATA_DIR 可以通过环境变量指定,配合 Railway 的 Volume(持久化卷)使用,
// 这样每次重新部署时数据不会丢失。本地开发不设置也没关系,默认存在项目目录下。
const DATA_DIR = process.env.DATA_DIR || __dirname;
const USERS_FILE = path.join(DATA_DIR, "users.json");

app.set("trust proxy", 1);
app.use(express.json({ limit: "60mb" }));
app.use(express.static(path.join(__dirname, "public")));

/* ============================================================
   账号系统:密码加密、用户读写、登录会话、权限中间件
   ============================================================ */

function generateSalt() {
  return crypto.randomBytes(16).toString("hex");
}

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString("hex");
}

function generateToken() {
  return crypto.randomBytes(32).toString("hex");
}

function readUsers() {
  try {
    const raw = fs.readFileSync(USERS_FILE, "utf-8");
    return JSON.parse(raw);
  } catch (e) {
    return [];
  }
}

function writeUsers(users) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2), "utf-8");
}

function findUser(username) {
  return readUsers().find((u) => u.username === username);
}

// 登录会话存在内存里(服务器重启后需要重新登录,属于合理的简化做法)
const sessions = {}; // token -> username

function userDataDir(username) {
  return path.join(DATA_DIR, "users", username);
}

function userFilePath(username, filename) {
  return path.join(userDataDir(username), filename);
}

// 需要登录才能访问的接口,统一用这个中间件检查
function authMiddleware(req, res, next) {
  const authHeader = req.headers["authorization"] || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";
  const username = token ? sessions[token] : null;
  if (!token || !username) {
    return res.status(401).json({ error: "未登录或登录已过期,请重新登录" });
  }
  const user = findUser(username);
  if (!user) {
    delete sessions[token];
    return res.status(401).json({ error: "账号不存在,请重新登录" });
  }
  req.user = { username: user.username, role: user.role };
  next();
}

// 决定这次请求实际要读/写"谁"的资料。
// allowViewAs=true 时(只有查看/GET 用),如果是管理员而且带了 ?viewAs=下线用户名,
// 而且这个下线确实是他自己开的账号,就改成读那个下线的资料(仍然只能读,不能写)。
function resolveDataUsername(req, allowViewAs) {
  if (allowViewAs && req.user.role === "admin" && req.query.viewAs) {
    const target = String(req.query.viewAs);
    const targetUser = findUser(target);
    if (targetUser && targetUser.upline === req.user.username) {
      return target;
    }
  }
  return req.user.username;
}

/* ============================================================
   账号相关 API(设置管理员、登录、登出、管理下线账号)
   ============================================================ */

// 检查是否已经有账号(决定前端要显示"设置管理员"还是"登录")
app.get("/api/auth/status", (req, res) => {
  const users = readUsers();
  res.json({ hasUsers: users.length > 0 });
});

// 第一次使用时,设置管理员(上线)账号。只有在完全没有账号时才能用这个接口。
app.post("/api/auth/setup", (req, res) => {
  const users = readUsers();
  if (users.length > 0) {
    return res.status(400).json({ error: "已经设置过管理员账号了" });
  }
  const { username, password } = req.body || {};
  if (!username || !username.trim() || !password || password.length < 4) {
    return res.status(400).json({ error: "请填写用户名,密码至少 4 位" });
  }
  const salt = generateSalt();
  const newUser = {
    username: username.trim(),
    salt,
    passwordHash: hashPassword(password, salt),
    role: "admin",
    upline: null,
    createdAt: new Date().toISOString(),
  };
  writeUsers([newUser]);
  const token = generateToken();
  sessions[token] = newUser.username;
  res.status(201).json({ token, username: newUser.username, role: newUser.role });
});

// 登录
app.post("/api/auth/login", (req, res) => {
  const { username, password } = req.body || {};
  const user = findUser((username || "").trim());
  if (!user || hashPassword(password || "", user.salt) !== user.passwordHash) {
    return res.status(401).json({ error: "用户名或密码不正确" });
  }
  const token = generateToken();
  sessions[token] = user.username;
  res.json({ token, username: user.username, role: user.role });
});

// 忘记密码:用服务器环境变量 RESET_CODE 重置。只能重置最上层(没有上线)的账号,不能动下线的。
const resetAttempts = {}; // ip -> { count, first }
app.post("/api/auth/reset-with-code", (req, res) => {
  const RESET_CODE = process.env.RESET_CODE || "";
  if (!RESET_CODE) {
    return res.status(400).json({ error: "服务器还没有设置重置码(RESET_CODE)" });
  }
  const ip = req.ip || "unknown";
  const now = Date.now();
  const rec = resetAttempts[ip];
  if (rec && now - rec.first < 15 * 60 * 1000 && rec.count >= 5) {
    return res.status(429).json({ error: "尝试次数太多,请 15 分钟后再试" });
  }
  if (!rec || now - rec.first >= 15 * 60 * 1000) resetAttempts[ip] = { count: 0, first: now };
  resetAttempts[ip].count += 1;

  const { username, code, newPassword } = req.body || {};
  if (!newPassword || newPassword.length < 4) {
    return res.status(400).json({ error: "新密码至少 4 位" });
  }
  const a = Buffer.from(String(code || ""));
  const b = Buffer.from(RESET_CODE);
  const codeOk = a.length === b.length && crypto.timingSafeEqual(a, b);
  const users = readUsers();
  const idx = users.findIndex((u) => u.username === String(username || "").trim());
  if (!codeOk || idx === -1 || users[idx].upline) {
    return res.status(401).json({ error: "用户名或重置码不正确" });
  }
  const salt = generateSalt();
  users[idx] = { ...users[idx], salt, passwordHash: hashPassword(newPassword, salt) };
  writeUsers(users);
  delete resetAttempts[ip];
  res.json({ success: true });
});

// 确认目前登录状态(前端刷新页面时用来检查 token 还有没有效)
app.get("/api/auth/me", authMiddleware, (req, res) => {
  res.json({ username: req.user.username, role: req.user.role });
});

// 修改自己的密码(需要先验证目前密码)
app.post("/api/auth/change-password", authMiddleware, (req, res) => {
  const { currentPassword, newPassword } = req.body || {};
  if (!newPassword || newPassword.length < 4) {
    return res.status(400).json({ error: "新密码至少 4 位" });
  }
  const users = readUsers();
  const idx = users.findIndex((u) => u.username === req.user.username);
  if (idx === -1) {
    return res.status(404).json({ error: "账号不存在" });
  }
  const user = users[idx];
  if (hashPassword(currentPassword || "", user.salt) !== user.passwordHash) {
    return res.status(401).json({ error: "目前密码不正确" });
  }
  const salt = generateSalt();
  users[idx] = { ...user, salt, passwordHash: hashPassword(newPassword, salt) };
  writeUsers(users);
  res.json({ success: true });
});

// 修改自己的用户名(需要先验证目前密码;同步改资料目录名称,以及自己下线的 upline 记录)
app.post("/api/auth/change-username", authMiddleware, (req, res) => {
  const { newUsername, currentPassword } = req.body || {};
  const cleanNew = (newUsername || "").trim();
  if (!cleanNew) {
    return res.status(400).json({ error: "请填写新用户名" });
  }
  const users = readUsers();
  const idx = users.findIndex((u) => u.username === req.user.username);
  if (idx === -1) {
    return res.status(404).json({ error: "账号不存在" });
  }
  const user = users[idx];
  if (hashPassword(currentPassword || "", user.salt) !== user.passwordHash) {
    return res.status(401).json({ error: "目前密码不正确" });
  }
  const oldUsername = user.username;
  if (cleanNew === oldUsername) {
    return res.status(400).json({ error: "新用户名跟目前相同" });
  }
  if (users.some((u) => u.username === cleanNew)) {
    return res.status(400).json({ error: "这个用户名已经有人用了" });
  }
  const oldDir = userDataDir(oldUsername);
  const newDir = userDataDir(cleanNew);
  if (fs.existsSync(oldDir)) {
    fs.renameSync(oldDir, newDir);
  }
  users[idx] = { ...user, username: cleanNew };
  users.forEach((u) => {
    if (u.upline === oldUsername) u.upline = cleanNew;
  });
  writeUsers(users);
  const authHeader = req.headers["authorization"] || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";
  if (token) sessions[token] = cleanNew;
  res.json({ success: true, username: cleanNew });
});

// 登出
app.post("/api/auth/logout", authMiddleware, (req, res) => {
  const authHeader = req.headers["authorization"] || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : "";
  delete sessions[token];
  res.status(204).end();
});

// 查看自己开的下线账号列表(只有管理员/上线能用)
app.get("/api/auth/downlines", authMiddleware, (req, res) => {
  if (req.user.role !== "admin") {
    return res.status(403).json({ error: "没有权限" });
  }
  const users = readUsers();
  const downlines = users
    .filter((u) => u.upline === req.user.username)
    .map((u) => ({ username: u.username, createdAt: u.createdAt }));
  res.json(downlines);
});

// 新增一个下线账号(只有管理员/上线能用)
app.post("/api/auth/downlines", authMiddleware, (req, res) => {
  if (req.user.role !== "admin") {
    return res.status(403).json({ error: "没有权限" });
  }
  const { username, password } = req.body || {};
  const cleanUsername = (username || "").trim();
  if (!cleanUsername || !password || password.length < 4) {
    return res.status(400).json({ error: "请填写用户名,密码至少 4 位" });
  }
  const users = readUsers();
  if (users.some((u) => u.username === cleanUsername)) {
    return res.status(400).json({ error: "这个用户名已经有人用了" });
  }
  const salt = generateSalt();
  const newUser = {
    username: cleanUsername,
    salt,
    passwordHash: hashPassword(password, salt),
    role: "downline",
    upline: req.user.username,
    createdAt: new Date().toISOString(),
  };
  users.push(newUser);
  writeUsers(users);
  res.status(201).json({ username: newUser.username, createdAt: newUser.createdAt });
});

// 帮下线重置密码(只有上线能用,而且只能重置自己开的下线;看不到旧密码)
app.post("/api/auth/downlines/:username/reset-password", authMiddleware, (req, res) => {
  if (req.user.role !== "admin") {
    return res.status(403).json({ error: "没有权限" });
  }
  const { newPassword } = req.body || {};
  if (!newPassword || newPassword.length < 4) {
    return res.status(400).json({ error: "新密码至少 4 位" });
  }
  const users = readUsers();
  const idx = users.findIndex((u) => u.username === req.params.username);
  if (idx === -1 || users[idx].upline !== req.user.username) {
    return res.status(404).json({ error: "未找到该下线账号" });
  }
  const salt = generateSalt();
  users[idx] = { ...users[idx], salt, passwordHash: hashPassword(newPassword, salt) };
  writeUsers(users);
  // 让他旧的登录状态失效
  Object.keys(sessions).forEach((tk) => { if (sessions[tk] === users[idx].username) delete sessions[tk]; });
  res.json({ success: true });
});

// 删除一个下线账号(只有管理员/上线能用,而且只能删自己开的)
app.delete("/api/auth/downlines/:username", authMiddleware, (req, res) => {
  if (req.user.role !== "admin") {
    return res.status(403).json({ error: "没有权限" });
  }
  const users = readUsers();
  const target = users.find((u) => u.username === req.params.username);
  if (!target || target.upline !== req.user.username) {
    return res.status(404).json({ error: "未找到该下线账号" });
  }
  const filtered = users.filter((u) => u.username !== req.params.username);
  writeUsers(filtered);
  res.status(204).end();
});

/* ============================================================
   各种资料的读写函数(全部改成"每个账号自己一份")
   ============================================================ */

function sanitizePurchases(purchases) {
  if (!Array.isArray(purchases)) return [];
  return purchases
    .map((p) => ({
      date: p && p.date ? String(p.date).trim() : "",
      product: p && p.product ? String(p.product).trim() : "",
      amount: p && p.amount ? String(p.amount).trim() : "",
      note: p && p.note ? String(p.note).trim() : "",
      discount: p && p.discount ? String(p.discount).trim() : "",
      items: sanitizePurchaseItems(p && p.items),
    }))
    .filter((p) => p.date || p.product || p.amount || p.note);
}

function sanitizePurchaseItems(items) {
  if (!Array.isArray(items)) return [];
  return items
    .slice(0, 100)
    .map((it) => {
      let qty = parseFloat(it && it.qty);
      if (isNaN(qty) || qty < 0) qty = 1;
      if (qty > 100000) qty = 100000;
      return {
        name: it && it.name ? String(it.name).trim().slice(0, 300) : "",
        qty,
        price: it && it.price !== undefined && it.price !== null ? String(it.price).trim().slice(0, 30) : "",
      };
    })
    .filter((it) => it.name || it.price);
}

function sanitizeFollowUps(followUps) {
  if (!Array.isArray(followUps)) return [];
  return followUps
    .map((f) => ({
      date: f && f.date ? String(f.date).trim() : "",
      note: f && f.note ? String(f.note).trim() : "",
    }))
    .filter((f) => f.date || f.note);
}

const VALID_CATEGORIES = ["new", "regular", "vip", "vvip"];
function sanitizeCategory(category) {
  return VALID_CATEGORIES.includes(category) ? category : "new";
}

const VALID_PROSPECT_STATUS = ["pending", "considering", "not_interested", "joined", "customer", "other_member", "unreachable"];
function sanitizeProspectStatus(status) {
  return VALID_PROSPECT_STATUS.includes(status) ? status : "pending";
}

const VALID_GENDERS = ["male", "female"];
function sanitizeGender(gender) {
  return VALID_GENDERS.includes(gender) ? gender : "";
}

const VALID_SAW_DEMO = ["yes", "no"];
function sanitizeSawDemo(val) {
  return VALID_SAW_DEMO.includes(val) ? val : "";
}

const VALID_PARTNER_TYPE = ["new_start", "builder", "leader"];
function sanitizePartnerType(val) {
  return VALID_PARTNER_TYPE.includes(val) ? val : "new_start";
}

// 新ABO清单项目:简单的勾选(是/否)
function sanitizeChecklistBool(val) {
  return val === true || val === "true";
}

function isValidDateOrEmpty(d) {
  return !d || /^\d{4}-\d{2}-\d{2}$/.test(d);
}

// 生日只需要月/日,不需要年份;兼容旧数据(YYYY-MM-DD)自动去掉年份部分
function toMonthDay(dateStr) {
  if (!dateStr) return "";
  if (/^\d{4}-\d{2}-\d{2}$/.test(dateStr)) return dateStr.slice(5);
  if (/^\d{2}-\d{2}$/.test(dateStr)) return dateStr;
  return "";
}

function isValidMonthDayOrEmpty(md) {
  if (!md) return true;
  return /^(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/.test(md);
}

function migrateCustomer(c) {
  let next = c;
  if (!Array.isArray(next.purchases)) {
    // 兼容旧版本(单一 product / amount 字段),自动转换成购买记录数组
    const purchases = (next.product || next.amount)
      ? [{ date: "", product: next.product || "", amount: next.amount || "", note: "" }]
      : [];
    const { product, amount, ...rest } = next;
    next = { ...rest, purchases };
  }
  if (!next.category) {
    next = { ...next, category: "new" };
  }
  if (typeof next.gender !== "string") {
    next = { ...next, gender: "" };
  }
  if (typeof next.lastMeeting !== "string") {
    next = { ...next, lastMeeting: "" };
  }
  if (typeof next.sawDemo !== "string") {
    next = { ...next, sawDemo: "" };
  }
  if (typeof next.preference !== "string") {
    next = { ...next, preference: "" };
  }
  const migratedDate = toMonthDay(next.date);
  if (migratedDate !== next.date) {
    next = { ...next, date: migratedDate };
  }
  return next;
}

function readData(username) {
  try {
    const raw = fs.readFileSync(userFilePath(username, "data.json"), "utf-8");
    const parsed = JSON.parse(raw);
    return parsed.map(migrateCustomer);
  } catch (e) {
    return [];
  }
}

function writeData(username, customers) {
  fs.mkdirSync(userDataDir(username), { recursive: true });
  fs.writeFileSync(userFilePath(username, "data.json"), JSON.stringify(customers, null, 2), "utf-8");
}

function readProspects(username) {
  try {
    const raw = fs.readFileSync(userFilePath(username, "prospects.json"), "utf-8");
    const parsed = JSON.parse(raw);
    return parsed.map((p) => ({
      id: p.id,
      name: p.name || "",
      gender: sanitizeGender(p.gender),
      photos: sanitizeProspectPhotos(p.photos),
      background: p.background || "",
      date: toMonthDay(p.date),
      phone: p.phone || "",
      oppDate: isValidDateOrEmpty(p.oppDate) ? (p.oppDate || "") : "",
      notes: p.notes || "",
      status: sanitizeProspectStatus(p.status),
      followUps: sanitizeFollowUps(p.followUps),
      rejectionReason: (p.rejectionReason || "").toString().trim(),
      movedToCustomer: !!p.movedToCustomer,
      movedToPartner: !!p.movedToPartner,
      createdAt: p.createdAt || "",
      updatedAt: p.updatedAt || p.createdAt || "",
    }));
  } catch (e) {
    return [];
  }
}

function writeProspects(username, prospects) {
  fs.mkdirSync(userDataDir(username), { recursive: true });
  fs.writeFileSync(userFilePath(username, "prospects.json"), JSON.stringify(prospects, null, 2), "utf-8");
}

function readBirthdays(username) {
  try {
    const raw = fs.readFileSync(userFilePath(username, "birthdays.json"), "utf-8");
    const parsed = JSON.parse(raw);
    return parsed.map((b) => ({
      id: b.id,
      name: b.name || "",
      gender: sanitizeGender(b.gender),
      date: toMonthDay(b.date),
      phone: b.phone || "",
      notes: b.notes || "",
    }));
  } catch (e) {
    return [];
  }
}

function writeBirthdays(username, birthdays) {
  fs.mkdirSync(userDataDir(username), { recursive: true });
  fs.writeFileSync(userFilePath(username, "birthdays.json"), JSON.stringify(birthdays, null, 2), "utf-8");
}

// ---------- ABO(正式合伙人:名字/电话/ADA/生日/PIN/类型)----------

function readPartners(username) {
  try {
    const raw = fs.readFileSync(userFilePath(username, "partners.json"), "utf-8");
    const parsed = JSON.parse(raw);
    return parsed.map((p) => ({
      id: p.id,
      name: p.name || "",
      gender: sanitizeGender(p.gender),
      phone: p.phone || "",
      ada: p.ada || "",
      date: toMonthDay(p.date),
      pin: p.pin || "",
      partnerType: sanitizePartnerType(p.partnerType),
      notes: p.notes || "",
      createdAt: p.createdAt || "",
      updatedAt: p.updatedAt || p.createdAt || "",
    }));
  } catch (e) {
    return [];
  }
}

function writePartners(username, partners) {
  fs.mkdirSync(userDataDir(username), { recursive: true });
  fs.writeFileSync(userFilePath(username, "partners.json"), JSON.stringify(partners, null, 2), "utf-8");
}

function partnerValidationError(body) {
  const { name, date } = body;
  if (!name || !name.trim()) return "姓名不能为空";
  if (date && !isValidMonthDayOrEmpty(date)) return "生日日期格式不正确";
  return null;
}

function buildPartnerFields(body) {
  const { name, gender, phone, ada, date, pin, partnerType, notes } = body;
  return {
    name: name.trim(),
    gender: sanitizeGender(gender),
    phone: (phone || "").toString().trim(),
    ada: (ada || "").toString().trim(),
    date: toMonthDay(date),
    pin: (pin || "").toString().trim(),
    partnerType: sanitizePartnerType(partnerType),
    notes: (notes || "").toString().trim(),
  };
}

// ---------- 跟进对象(新ABO / 刚OPP完成的伙伴)----------

function readAbos(username) {
  try {
    const raw = fs.readFileSync(userFilePath(username, "abos.json"), "utf-8");
    const parsed = JSON.parse(raw);
    return parsed.map((a) => ({
      id: a.id,
      name: a.name || "",
      gender: sanitizeGender(a.gender),
      phone: a.phone || "",
      class2: sanitizeChecklistBool(a.class2),
      hasList: sanitizeChecklistBool(a.hasList),
      watchedDemo: sanitizeChecklistBool(a.watchedDemo),
      visitedHQ: sanitizeChecklistBool(a.visitedHQ),
      centerMeeting: sanitizeChecklistBool(a.centerMeeting),
      houseMeeting: sanitizeChecklistBool(a.houseMeeting),
      abcUpline: sanitizeChecklistBool(a.abcUpline),
      audioListened: a.audioListened || "",
      meetingsAttended: a.meetingsAttended || "",
      currentStatus: a.currentStatus || "",
      notes: a.notes || "",
      createdAt: a.createdAt || "",
      updatedAt: a.updatedAt || a.createdAt || "",
    }));
  } catch (e) {
    return [];
  }
}

function writeAbos(username, abos) {
  fs.mkdirSync(userDataDir(username), { recursive: true });
  fs.writeFileSync(userFilePath(username, "abos.json"), JSON.stringify(abos, null, 2), "utf-8");
}

function aboValidationError(body) {
  const { name } = body;
  if (!name || !name.trim()) return "姓名不能为空";
  return null;
}

function buildAboFields(body) {
  const {
    name, gender, phone,
    class2, hasList, watchedDemo, visitedHQ, centerMeeting, houseMeeting, abcUpline,
    audioListened, meetingsAttended, currentStatus, notes,
  } = body;
  return {
    name: name.trim(),
    gender: sanitizeGender(gender),
    phone: (phone || "").toString().trim(),
    class2: sanitizeChecklistBool(class2),
    hasList: sanitizeChecklistBool(hasList),
    watchedDemo: sanitizeChecklistBool(watchedDemo),
    visitedHQ: sanitizeChecklistBool(visitedHQ),
    centerMeeting: sanitizeChecklistBool(centerMeeting),
    houseMeeting: sanitizeChecklistBool(houseMeeting),
    abcUpline: sanitizeChecklistBool(abcUpline),
    audioListened: (audioListened || "").toString().trim(),
    meetingsAttended: (meetingsAttended || "").toString().trim(),
    currentStatus: (currentStatus || "").toString().trim(),
    notes: (notes || "").toString().trim(),
  };
}

function birthdayValidationError(body) {
  const { name, date } = body;
  if (!name || !name.trim()) return "姓名不能为空";
  if (!date || !isValidMonthDayOrEmpty(date) || date.length !== 5) return "生日日期格式不正确";
  return null;
}

function buildBirthdayFields(body) {
  const { name, gender, date, phone, notes } = body;
  return {
    name: name.trim(),
    gender: sanitizeGender(gender),
    date: toMonthDay(date),
    phone: (phone || "").toString().trim(),
    notes: (notes || "").toString().trim(),
  };
}

function prospectValidationError(body) {
  const { name, date, oppDate } = body;
  if (!name || !name.trim()) return "姓名不能为空";
  if (!isValidMonthDayOrEmpty(date)) return "生日日期格式不正确";
  if (!isValidDateOrEmpty(oppDate)) return "日期格式不正确";
  return null;
}

function sanitizeProspectPhotos(photos) {
  if (!Array.isArray(photos)) return [];
  return photos
    .filter((p) => typeof p === "string" && p.trim())
    .slice(0, 20);
}

function buildProspectFields(body, existing) {
  const { name, gender, photos, background, date, phone, oppDate, notes, status, followUps, rejectionReason } = body;
  return {
    name: name.trim(),
    gender: sanitizeGender(gender),
    photos: sanitizeProspectPhotos(photos),
    background: (background || "").toString().trim(),
    date: toMonthDay(date),
    phone: (phone || "").toString().trim(),
    oppDate: isValidDateOrEmpty(oppDate) ? (oppDate || "") : "",
    notes: (notes || "").toString().trim(),
    status: sanitizeProspectStatus(status),
    followUps: sanitizeFollowUps(followUps),
    rejectionReason: (rejectionReason || "").toString().trim(),
    movedToCustomer: body.movedToCustomer !== undefined ? !!body.movedToCustomer : !!(existing && existing.movedToCustomer),
    movedToPartner: body.movedToPartner !== undefined ? !!body.movedToPartner : !!(existing && existing.movedToPartner),
  };
}

function validationError(body) {
  const { name, date } = body;
  if (!name || !name.trim()) return "姓名不能为空";
  if (date && !isValidMonthDayOrEmpty(date)) return "生日日期格式不正确";
  return null;
}

function buildCustomerFields(body) {
  const { name, date, phone, emoji, gender, purchases, notes, category, lastMeeting, sawDemo, preference } = body;
  return {
    name: name.trim(),
    date: toMonthDay(date),
    phone: (phone || "").toString().trim(),
    gender: sanitizeGender(gender),
    emoji: (emoji && emoji.trim()) || "",
    purchases: sanitizePurchases(purchases),
    notes: (notes || "").toString().trim(),
    category: sanitizeCategory(category),
    lastMeeting: isValidDateOrEmpty(lastMeeting) ? (lastMeeting || "") : "",
    sawDemo: sanitizeSawDemo(sawDemo),
    preference: (preference || "").toString().trim(),
  };
}

// ---------- Dashboard 展示区(海报 + 标语 + 公告)----------

function clampNumber(val, min, max, fallback) {
  const n = parseFloat(val);
  if (isNaN(n)) return fallback;
  return Math.max(min, Math.min(max, n));
}

const PREFS_SORT_OPTIONS = {
  customerSortBy: ["birthday", "name", "recent", "updated", "espring_only", "atmosphere_only", "nutrition_only", "artistry_only", "month_purchase_only"],
  prospectSortBy: ["oppdate", "name", "recent", "updated"],
  birthdaySortBy: ["birthday", "name", "recent", "updated"],
  aboSortBy: ["recent", "name", "updated"],
  partnerSortBy: ["name", "recent", "updated"],
};

function sanitizeUserPrefs(data) {
  data = data && typeof data === "object" ? data : {};
  const num = (v) => {
    const n = parseInt(v, 10);
    return !isNaN(n) && n >= 0 ? n : 0;
  };
  const sortVal = (key, def) => (PREFS_SORT_OPTIONS[key].includes(data[key]) ? data[key] : def);
  return {
    color: typeof data.color === "string" && /^#[0-9A-Fa-f]{6}$/.test(data.color) ? data.color : "#C4635A",
    dark: !!data.dark,
    lang: data.lang === "en" ? "en" : "zh",
    oppMonthGoal: num(data.oppMonthGoal),
    oppGoal: num(data.oppGoal),
    customerCountGoal: num(data.customerCountGoal),
    customerCountGoalVip: num(data.customerCountGoalVip),
    customerCountGoalVvip: num(data.customerCountGoalVvip),
    customerCountFilter: ["", "vip", "vvip"].includes(data.customerCountFilter) ? data.customerCountFilter : "",
    customerMonthGoal: num(data.customerMonthGoal),
    customerTotalGoal: num(data.customerTotalGoal),
    abosGoal: num(data.abosGoal),
    birthdaysGoal: num(data.birthdaysGoal),
    partnersGoal: num(data.partnersGoal),
    customerSortBy: sortVal("customerSortBy", "birthday"),
    prospectSortBy: sortVal("prospectSortBy", "oppdate"),
    birthdaySortBy: sortVal("birthdaySortBy", "birthday"),
    aboSortBy: sortVal("aboSortBy", "recent"),
    partnerSortBy: sortVal("partnerSortBy", "name"),
    businessSourceDateFrom: isValidDateOrEmpty(data.businessSourceDateFrom) ? (data.businessSourceDateFrom || "") : "",
    businessSourceDateTo: isValidDateOrEmpty(data.businessSourceDateTo) ? (data.businessSourceDateTo || "") : "",
    customerStatsSelectedMonth: typeof data.customerStatsSelectedMonth === "string" && /^\d{4}-\d{2}$/.test(data.customerStatsSelectedMonth) ? data.customerStatsSelectedMonth : "",
    lastSeenUpdate: Math.min(num(data.lastSeenUpdate), 1000000),
    readUpdates: Array.isArray(data.readUpdates) ? [...new Set(data.readUpdates.map(n => parseInt(n, 10)).filter(n => n > 0 && n < 1000000))].slice(-300) : [],
  };
}

function readUserPrefs(username) {
  try {
    const raw = fs.readFileSync(userFilePath(username, "prefs.json"), "utf-8");
    return sanitizeUserPrefs(JSON.parse(raw));
  } catch (e) {
    return null;
  }
}

function writeUserPrefs(username, data) {
  fs.mkdirSync(userDataDir(username), { recursive: true });
  const safe = sanitizeUserPrefs(data);
  fs.writeFileSync(userFilePath(username, "prefs.json"), JSON.stringify(safe, null, 2), "utf-8");
  return safe;
}

/* ============================================================
   Audio:管理员(上线)上载音频,开关打开后他的下线才可以收听
   文件存在 DATA_DIR/users/<上线>/audio/,清单存在 audio.json
   ============================================================ */
const AUDIO_EXTS = ["mp3", "m4a", "aac", "wav", "ogg", "opus", "flac", "mp4", "webm"];
const AUDIO_MIME = { mp3: "audio/mpeg", m4a: "audio/mp4", aac: "audio/aac", wav: "audio/wav", ogg: "audio/ogg", opus: "audio/ogg", flac: "audio/flac", mp4: "audio/mp4", webm: "audio/webm" };
const AUDIO_MAX_BYTES = 2048 * 1024 * 1024;

function audioDir(username) { return path.join(userDataDir(username), "audio"); }
function readAudioLib(username) {
  try {
    const parsed = JSON.parse(fs.readFileSync(userFilePath(username, "audio.json"), "utf-8"));
    return {
      enabled: !!parsed.enabled,
      shareEnabled: !!parsed.shareEnabled,
      uncatName: typeof parsed.uncatName === "string" ? parsed.uncatName.slice(0, 30) : "",
      libToken: /^[a-f0-9]{24}$/.test(parsed.libToken || "") ? parsed.libToken : "",
      libExpires: Number(parsed.libExpires) || 0,
      items: Array.isArray(parsed.items) ? parsed.items.filter((i) => i && /^[a-f0-9]{16}$/.test(i.id || "")) : [],
      categories: Array.isArray(parsed.categories)
        ? parsed.categories.filter((c) => c && /^[a-f0-9]{8}$/.test(c.id || "") && c.name).map((c) => ({ id: c.id, name: String(c.name).slice(0, 40) }))
        : [],
    };
  } catch (e) {
    return { enabled: false, shareEnabled: false, uncatName: "", libToken: "", libExpires: 0, items: [], categories: [] };
  }
}
function writeAudioLib(username, lib) {
  fs.mkdirSync(userDataDir(username), { recursive: true });
  fs.writeFileSync(userFilePath(username, "audio.json"), JSON.stringify(lib, null, 2), "utf-8");
}
// 这个账号收听的是谁的音频库:管理员是自己,下线是他的上线
function audioOwnerOf(user) {
  const u = findUser(user.username);
  if (!u) return null;
  return u.role === "admin" ? u.username : (u.upline || null);
}
function publicAudioItem(owner, i) {
  return { id: i.id, title: i.title, ext: i.ext, size: i.size, created: i.created, owner, status: i.status === "processing" ? "processing" : "ready", compressed: !!i.compressed, category: i.category || "" };
}
function adminAudioItem(owner, i) { return Object.assign(publicAudioItem(owner, i), { shareToken: i.shareToken || "", shareExpires: i.shareExpires || 0, linkCount: (Array.isArray(i.links) ? i.links : []).filter((l) => !l.expires || l.expires > Date.now()).length }); }

// ---- 自动压缩(转成 64kbps 单声道 mp3)。优先用 ffmpeg-static 程序包,没有的话找系统有没有 ffmpeg ----
let FFMPEG_PATH = null;
try { FFMPEG_PATH = require("ffmpeg-static"); } catch (e) {}
if (!FFMPEG_PATH) {
  try { require("child_process").execFileSync("ffmpeg", ["-version"], { stdio: "ignore" }); FFMPEG_PATH = "ffmpeg"; } catch (e) {}
}
let audioJobQueue = Promise.resolve(); // 一次只压缩一个,避免把服务器拖慢
function enqueueAudioJob(fn) {
  audioJobQueue = audioJobQueue.then(fn).catch(() => {});
}
function compressAudioItem(owner, id) {
  return new Promise((resolve) => {
    const lib0 = readAudioLib(owner);
    const item0 = lib0.items.find((i) => i.id === id);
    if (!item0) return resolve();
    const dir = audioDir(owner);
    const src = path.join(dir, id + "." + item0.ext);
    const out = path.join(dir, id + ".c.mp3");
    const finish = (ok) => {
      const lib = readAudioLib(owner);
      const it = lib.items.find((i) => i.id === id);
      if (!it) { fs.unlink(out, () => {}); return resolve(); } // 压缩途中被删除了
      if (ok) {
        try { fs.unlinkSync(src); } catch (e) {}
        const finalPath = path.join(dir, id + ".mp3");
        fs.renameSync(out, finalPath);
        it.ext = "mp3";
        it.size = fs.statSync(finalPath).size;
        it.compressed = true;
      } else {
        fs.unlink(out, () => {}); // 压缩失败就保留原文件
        it.compressed = false;
      }
      it.status = "ready";
      writeAudioLib(owner, lib);
      resolve();
    };
    const child = require("child_process").spawn(
      FFMPEG_PATH,
      ["-y", "-i", src, "-vn", "-map", "0:a:0", "-ac", "1", "-b:a", "64k", "-codec:a", "libmp3lame", out],
      { stdio: "ignore" }
    );
    child.on("error", () => finish(false));
    child.on("close", (code) => finish(code === 0 && fs.existsSync(out)));
  });
}
// 服务器重启时,还停在"压缩中"的音频:自动重新排队压缩(最多再试 2 次,避免压缩把服务器弄崩后无限重启)
(function recoverAudioJobs() {
  try {
    readUsers().forEach((u) => {
      const lib = readAudioLib(u.username);
      const stuck = lib.items.filter((i) => i.status === "processing");
      if (!stuck.length) return;
      try { fs.readdirSync(audioDir(u.username)).filter((f) => f.endsWith(".c.mp3")).forEach((f) => fs.unlinkSync(path.join(audioDir(u.username), f))); } catch (e) {}
      stuck.forEach((i) => {
        i.compressTries = (i.compressTries || 0) + 1;
        if (FFMPEG_PATH && i.compressTries <= 2) {
          enqueueAudioJob(() => compressAudioItem(u.username, i.id));
        } else {
          i.status = "ready"; i.compressed = false;
        }
      });
      writeAudioLib(u.username, lib);
    });
  } catch (e) {}
})();

// 把所有还没压缩的音频排队压缩(一次一个)
app.post("/api/audio/compress-all", authMiddleware, (req, res) => {
  if (req.user.role !== "admin") return res.status(403).json({ error: "没有权限" });
  if (!FFMPEG_PATH) return res.status(400).json({ error: "服务器没有压缩程序(ffmpeg)" });
  const owner = req.user.username;
  const lib = readAudioLib(owner);
  const todo = lib.items.filter((i) => i.status !== "processing" && !i.compressed);
  todo.forEach((i) => { i.status = "processing"; i.compressTries = 0; });
  writeAudioLib(owner, lib);
  todo.forEach((i) => enqueueAudioJob(() => compressAudioItem(owner, i.id)));
  res.json({ count: todo.length });
});

app.get("/api/audio/info", authMiddleware, (req, res) => {
  const owner = audioOwnerOf(req.user);
  const canManage = req.user.role === "admin";
  if (!owner) return res.json({ canManage, enabled: false, shareEnabled: false, canShare: false, canView: false, items: [], categories: [] });
  const lib = readAudioLib(owner);
  const canView = canManage || lib.enabled;
  let disk = null;
  if (canManage) {
    try { const st = fs.statfsSync(DATA_DIR); disk = { total: st.blocks * st.bsize, free: st.bavail * st.bsize }; } catch (e) {}
  }
  res.json({
    disk,
    canManage,
    enabled: lib.enabled,
    shareEnabled: lib.shareEnabled,
    uncatName: canView ? lib.uncatName : "",
    libToken: canManage ? lib.libToken : "",
    libExpires: canManage ? lib.libExpires : 0,
    canShare: canManage || (lib.enabled && lib.shareEnabled),
    canView,
    categories: canView ? lib.categories : [],
    items: canView ? lib.items.filter((i) => canManage || i.status !== "processing").map((i) => (canManage ? adminAudioItem(owner, i) : publicAudioItem(owner, i))) : [],
  });
});

app.put("/api/audio/settings", authMiddleware, (req, res) => {
  if (req.user.role !== "admin") return res.status(403).json({ error: "没有权限" });
  const lib = readAudioLib(req.user.username);
  if (req.body && typeof req.body.enabled === "boolean") lib.enabled = req.body.enabled;
  if (req.body && typeof req.body.shareEnabled === "boolean") lib.shareEnabled = req.body.shareEnabled;
  if (req.body && typeof req.body.uncatName === "string") lib.uncatName = req.body.uncatName.trim().slice(0, 30);
  writeAudioLib(req.user.username, lib);
  res.json({ enabled: lib.enabled, shareEnabled: lib.shareEnabled, uncatName: lib.uncatName });
});

function normTitle(t) { return String(t || "").trim().toLowerCase(); }
// 上传前先检查:名字 + 大小一样就当作重复(旧的音频没有记录原文件名,用标题 + 大小比对)
app.post("/api/audio/check", authMiddleware, (req, res) => {
  if (req.user.role !== "admin") return res.status(403).json({ error: "没有权限" });
  const name = String(req.query.name || "");
  const size = parseInt(req.query.size || "0", 10);
  const base = normTitle(name.replace(/\.[^.]+$/, ""));
  const lib = readAudioLib(req.user.username);
  const dup = lib.items.find((i) =>
    (i.origName && normTitle(i.origName) === normTitle(name) && i.origSize === size) ||
    (!i.origName && normTitle(i.title) === base && i.size === size)
  );
  res.json({ duplicate: dup ? { id: dup.id, title: dup.title } : null });
});

// 分类(名称由上线自己设定)
app.post("/api/audio/categories", authMiddleware, (req, res) => {
  if (req.user.role !== "admin") return res.status(403).json({ error: "没有权限" });
  const name = String((req.body && req.body.name) || "").trim().slice(0, 40);
  if (!name) return res.status(400).json({ error: "请填写分类名称" });
  const lib = readAudioLib(req.user.username);
  if (lib.categories.some((c) => normTitle(c.name) === normTitle(name))) return res.status(400).json({ error: "已经有这个分类了" });
  if (lib.categories.length >= 30) return res.status(400).json({ error: "分类太多了(最多 30 个)" });
  const cat = { id: crypto.randomBytes(4).toString("hex"), name };
  lib.categories.push(cat);
  writeAudioLib(req.user.username, lib);
  res.status(201).json(cat);
});
app.patch("/api/audio/categories/:cid", authMiddleware, (req, res) => {
  if (req.user.role !== "admin") return res.status(403).json({ error: "没有权限" });
  const lib = readAudioLib(req.user.username);
  const cat = lib.categories.find((c) => c.id === req.params.cid);
  if (!cat) return res.status(404).json({ error: "找不到这个分类" });
  const name = String((req.body && req.body.name) || "").trim().slice(0, 40);
  if (!name) return res.status(400).json({ error: "请填写分类名称" });
  if (lib.categories.some((c) => c.id !== cat.id && normTitle(c.name) === normTitle(name))) return res.status(400).json({ error: "已经有这个分类了" });
  cat.name = name;
  writeAudioLib(req.user.username, lib);
  res.json(cat);
});
app.delete("/api/audio/categories/:cid", authMiddleware, (req, res) => {
  if (req.user.role !== "admin") return res.status(403).json({ error: "没有权限" });
  const lib = readAudioLib(req.user.username);
  if (!lib.categories.some((c) => c.id === req.params.cid)) return res.status(404).json({ error: "找不到这个分类" });
  lib.categories = lib.categories.filter((c) => c.id !== req.params.cid);
  lib.items.forEach((i) => { if (i.category === req.params.cid) i.category = ""; }); // 里面的音频变成未分类,不会被删
  writeAudioLib(req.user.username, lib);
  res.json({ success: true });
});

// 上传:直接把文件内容当 body 传(不用 multipart),边收边写进磁盘,不占内存
app.post("/api/audio/upload", authMiddleware, (req, res) => {
  if (req.user.role !== "admin") return res.status(403).json({ error: "没有权限" });
  const ext = String(req.query.ext || "").toLowerCase().replace(/[^a-z0-9]/g, "");
  if (!AUDIO_EXTS.includes(ext)) return res.status(400).json({ error: "不支持这个音频格式(支持 mp3、m4a、aac、wav、ogg、flac)" });
  const declared = parseInt(req.headers["content-length"] || "0", 10);
  if (declared > AUDIO_MAX_BYTES) return res.status(413).json({ error: "文件太大(上限 2GB)" });
  const title = String(req.query.title || "").trim().slice(0, 120) || "Audio";
  const id = crypto.randomBytes(8).toString("hex");
  const dir = audioDir(req.user.username);
  fs.mkdirSync(dir, { recursive: true });
  const finalPath = path.join(dir, id + "." + ext);
  const tmpPath = finalPath + ".part";
  const out = fs.createWriteStream(tmpPath);
  let received = 0;
  let aborted = false;
  const hasher = crypto.createHash("sha256");
  const fail = (code, msg) => {
    if (aborted) return;
    aborted = true;
    out.destroy();
    fs.unlink(tmpPath, () => {});
    if (!res.headersSent) res.status(code).json({ error: msg });
  };
  req.on("data", (chunk) => {
    hasher.update(chunk);
    received += chunk.length;
    if (received > AUDIO_MAX_BYTES) { req.unpipe(out); fail(413, "文件太大(上限 2GB)"); }
  });
  req.on("error", () => fail(400, "上传中断"));
  req.on("aborted", () => fail(400, "上传中断"));
  out.on("error", () => fail(500, "写入失败,可能是空间不足"));
  out.on("finish", () => {
    if (aborted) return;
    if (received === 0) { fs.unlink(tmpPath, () => {}); return res.status(400).json({ error: "没有收到文件" }); }
    const digest = hasher.digest("hex");
    const lib = readAudioLib(req.user.username);
    const dup = lib.items.find((i) => i.hash && i.hash === digest);
    if (dup) {
      // 内容一模一样(就算改了文件名)→ 拦截,不保存
      fs.unlink(tmpPath, () => {});
      return res.status(409).json({ error: "duplicate", duplicate: { id: dup.id, title: dup.title } });
    }
    fs.renameSync(tmpPath, finalPath);
    const wantCompress = String(req.query.compress || "") === "1" && !!FFMPEG_PATH;
    const catId = String(req.query.category || "");
    const item = {
      id, title, ext, size: received, created: new Date().toISOString(),
      status: wantCompress ? "processing" : "ready", compressed: false,
      hash: digest, origName: String(req.query.name || "").slice(0, 200), origSize: received,
      category: lib.categories.some((c) => c.id === catId) ? catId : "",
    };
    lib.items.unshift(item);
    writeAudioLib(req.user.username, lib);
    res.status(201).json(publicAudioItem(req.user.username, item));
    if (wantCompress) enqueueAudioJob(() => compressAudioItem(req.user.username, id));
  });
  req.pipe(out);
});

app.patch("/api/audio/:id", authMiddleware, (req, res) => {
  if (req.user.role !== "admin") return res.status(403).json({ error: "没有权限" });
  const lib = readAudioLib(req.user.username);
  const item = lib.items.find((i) => i.id === req.params.id);
  if (!item) return res.status(404).json({ error: "找不到这个音频" });
  const title = String((req.body && req.body.title) || "").trim().slice(0, 120);
  if (title) item.title = title;
  if (req.body && typeof req.body.category === "string") {
    item.category = lib.categories.some((c) => c.id === req.body.category) ? req.body.category : "";
  }
  writeAudioLib(req.user.username, lib);
  res.json(adminAudioItem(req.user.username, item));
});

// ---- 公开分享链接:拿到链接的人不用登录就能听 ----
app.post("/api/audio/:id/share", authMiddleware, (req, res) => {
  const owner = audioOwnerOf(req.user);
  if (!owner) return res.status(403).json({ error: "没有权限" });
  const isAdmin = req.user.role === "admin";
  const lib = readAudioLib(owner);
  if (!isAdmin && !(lib.enabled && lib.shareEnabled)) return res.status(403).json({ error: "没有权限" });
  const item = lib.items.find((i) => i.id === req.params.id && (isAdmin || i.status !== "processing"));
  if (!item) return res.status(404).json({ error: "找不到这个音频" });
  const days = Number(req.body && req.body.days);
  if (!isAdmin) { // 下线:每次生成自己的新链接,最长 30 天
    const d = days > 0 && days <= 30 ? Math.round(days) : 7;
    const link = { token: crypto.randomBytes(12).toString("hex"), expires: Date.now() + d * 86400000, by: req.user.username };
    item.links = (Array.isArray(item.links) ? item.links : []).filter((l) => !l.expires || l.expires > Date.now()).concat(link);
    writeAudioLib(owner, lib);
    return res.json({ shareToken: link.token, shareExpires: link.expires });
  }
  if (!item.shareToken) item.shareToken = crypto.randomBytes(12).toString("hex");
  if (days > 0 && days <= 365) item.shareExpires = Date.now() + Math.round(days) * 86400000;
  else if (days === 0) item.shareExpires = 0; // 永久
  else if (item.shareExpires === undefined) item.shareExpires = 0;
  writeAudioLib(owner, lib);
  res.json({ shareToken: item.shareToken, shareExpires: item.shareExpires || 0 });
});
app.delete("/api/audio/:id/share", authMiddleware, (req, res) => {
  if (req.user.role !== "admin") return res.status(403).json({ error: "没有权限" });
  const lib = readAudioLib(req.user.username);
  const item = lib.items.find((i) => i.id === req.params.id);
  if (!item) return res.status(404).json({ error: "找不到这个音频" });
  delete item.shareToken; delete item.shareExpires; delete item.links;
  writeAudioLib(req.user.username, lib);
  res.json({ success: true });
});
function findSharedAudio(token) {
  if (!/^[a-f0-9]{24}$/.test(String(token))) return null;
  for (const u of readUsers()) {
    if (u.role !== "admin") continue;
    const item = readAudioLib(u.username).items.find((i) => i.status !== "processing" && (i.shareToken === token || (Array.isArray(i.links) && i.links.some((l) => l.token === token))));
    if (item) {
      const exp = item.shareToken === token ? item.shareExpires : (item.links.find((l) => l.token === token) || {}).expires;
      if (exp && Date.now() > exp) return { expired: true };
      return { owner: u.username, item };
    }
  }
  return null;
}
function escHtml(x) { return String(x).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }
app.get("/s/:token/file", (req, res) => {
  const f = findSharedAudio(req.params.token);
  if (!f || f.expired) return res.status(404).end();
  res.setHeader("Content-Type", AUDIO_MIME[f.item.ext] || "audio/mpeg");
  res.setHeader("Cache-Control", "private, max-age=3600");
  res.sendFile(path.join(audioDir(f.owner), f.item.id + "." + f.item.ext), (err) => { if (err && !res.headersSent) res.status(404).end(); });
});
app.get("/s/:token", (req, res) => {
  const f = findSharedAudio(req.params.token);
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.setHeader("X-Robots-Tag", "noindex");
  if (!f || f.expired) return res.status(404).send('<!DOCTYPE html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><body style="font-family:sans-serif;background:#14121c;color:#eee;text-align:center;padding:80px 20px"><h2>🎧</h2>' + (f && f.expired ? '<p>这个分享链接已过期<br>This link has expired</p>' : '<p>这个分享链接已失效<br>This link is no longer available</p>'));
  const title = escHtml(f.item.title);
  res.send(`<!DOCTYPE html><html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>🎧 ${title}</title><meta property="og:title" content="🎧 ${title}"><meta property="og:type" content="website">
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#14121c;color:#f2f0f7;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;padding:20px}
.card{width:100%;max-width:420px;background:#1c1a26;border:1px solid #2a2736;border-radius:22px;padding:26px 22px}
.ic{font-size:44px;text-align:center}h1{font-size:18px;line-height:1.4;text-align:center;margin:10px 0 22px;word-break:break-word}
input[type=range]{width:100%;accent-color:#f07a2e}.tm{display:flex;justify-content:space-between;font-size:12px;color:#9a96aa;margin-top:4px}
.ctl{display:flex;align-items:center;justify-content:center;gap:22px;margin:20px 0 16px}
.sk{background:none;border:none;color:#f2f0f7;font-size:13px;font-weight:700;cursor:pointer;width:56px;height:56px;border-radius:50%}
.pp{width:72px;height:72px;border-radius:50%;border:none;background:#f07a2e;color:#fff;font-size:28px;cursor:pointer}
.sp{display:flex;gap:8px;justify-content:center;flex-wrap:wrap}.sp button{padding:7px 12px;border-radius:999px;border:1px solid #2f2c3d;background:#232030;color:#b5b1c4;font-size:13px;font-weight:600;cursor:pointer}
.sp button.on{background:#f07a2e;border-color:#f07a2e;color:#fff}
</style></head><body><div class="card"><div class="ic">🎧</div><h1>${title}</h1>
<audio id="a" preload="metadata" src="/s/${req.params.token}/file"></audio>
<input type="range" id="r" min="0" max="1000" value="0"><div class="tm"><span id="c">0:00</span><span id="d">0:00</span></div>
<div class="ctl"><button class="sk" id="b">⟲ 15</button><button class="pp" id="p">▶</button><button class="sk" id="f">15 ⟳</button></div>
<div class="sp" id="sp"></div></div>
<script>
var a=document.getElementById('a'),r=document.getElementById('r'),p=document.getElementById('p'),drag=false;
function fm(x){x=Math.floor(x||0);var h=Math.floor(x/3600),m=Math.floor(x%3600/60),s=x%60;return (h?h+':'+String(m).padStart(2,'0'):m)+':'+String(s).padStart(2,'0')}
a.addEventListener('loadedmetadata',function(){document.getElementById('d').textContent=fm(a.duration)});
a.addEventListener('timeupdate',function(){document.getElementById('c').textContent=fm(a.currentTime);if(!drag&&a.duration)r.value=a.currentTime/a.duration*1000});
a.addEventListener('play',function(){p.textContent='⏸'});a.addEventListener('pause',function(){p.textContent='▶'});
p.onclick=function(){a.paused?a.play():a.pause()};
document.getElementById('b').onclick=function(){a.currentTime=Math.max(0,a.currentTime-15)};
document.getElementById('f').onclick=function(){a.currentTime=Math.min(a.duration||1e9,a.currentTime+15)};
r.addEventListener('input',function(){drag=true;document.getElementById('c').textContent=fm(r.value/1000*a.duration)});
r.addEventListener('change',function(){if(a.duration)a.currentTime=r.value/1000*a.duration;drag=false});
[1,1.25,1.5,1.75,2].forEach(function(v){var b=document.createElement('button');b.textContent=v+'x';if(v===1)b.className='on';b.onclick=function(){a.playbackRate=v;[].forEach.call(document.querySelectorAll('#sp button'),function(x){x.className=''});b.className='on'};document.getElementById('sp').appendChild(b)});
</script></body></html>`);
});

app.delete("/api/audio/:id", authMiddleware, (req, res) => {
  if (req.user.role !== "admin") return res.status(403).json({ error: "没有权限" });
  const lib = readAudioLib(req.user.username);
  const item = lib.items.find((i) => i.id === req.params.id);
  if (!item) return res.status(404).json({ error: "找不到这个音频" });
  fs.unlink(path.join(audioDir(req.user.username), item.id + "." + item.ext), () => {});
  lib.items = lib.items.filter((i) => i.id !== item.id);
  writeAudioLib(req.user.username, lib);
  res.json({ success: true });
});

// 播放:<audio> 标签不能带 Authorization,所以这里也接受 ?token= 。sendFile 自带 Range(拖进度条/快进需要)
app.get("/api/audio/file/:owner/:id", (req, res) => {
  const header = req.headers["authorization"] || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : String(req.query.token || "");
  const username = token ? sessions[token] : null;
  const user = username ? findUser(username) : null;
  if (!user) return res.status(401).json({ error: "未登录或登录已过期" });
  const owner = String(req.params.owner);
  if (!/^[a-f0-9]{16}$/.test(req.params.id)) return res.status(400).end();
  const ownerUser = findUser(owner);
  if (!ownerUser || ownerUser.role !== "admin") return res.status(404).end();
  const isOwner = user.username === owner;
  const lib = readAudioLib(owner);
  const isDownline = user.upline === owner && lib.enabled;
  if (!isOwner && !isDownline) return res.status(403).json({ error: "没有权限收听" });
  const item = lib.items.find((i) => i.id === req.params.id);
  if (!item || item.status === "processing") return res.status(404).end();
  const filePath = path.join(audioDir(owner), item.id + "." + item.ext);
  res.setHeader("Content-Type", AUDIO_MIME[item.ext] || "audio/mpeg");
  res.setHeader("Cache-Control", "private, max-age=3600");
  res.sendFile(filePath, (err) => { if (err && !res.headersSent) res.status(404).end(); });
});

// 下载音频(只有拥有者/管理员)
app.get("/api/audio/download/:id", (req, res) => {
  const header = req.headers["authorization"] || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : String(req.query.token || "");
  const username = token ? sessions[token] : null;
  const user = username ? findUser(username) : null;
  if (!user) return res.status(401).json({ error: "未登录或登录已过期" });
  if (user.role !== "admin") return res.status(403).json({ error: "没有权限" });
  if (!/^[a-f0-9]{16}$/.test(req.params.id)) return res.status(400).end();
  const item = readAudioLib(user.username).items.find((i) => i.id === req.params.id);
  if (!item || item.status === "processing") return res.status(404).end();
  const filePath = path.join(audioDir(user.username), item.id + "." + item.ext);
  const base = (String(item.title || "audio").replace(/[\\/:*?"<>|\r\n]+/g, " ").trim().slice(0, 80)) || "audio";
  const fname = base + "." + item.ext;
  res.setHeader("Content-Type", AUDIO_MIME[item.ext] || "audio/mpeg");
  res.setHeader("Content-Disposition", `attachment; filename="audio.${item.ext}"; filename*=UTF-8''${encodeURIComponent(fname)}`);
  res.setHeader("Cache-Control", "private, no-store");
  res.sendFile(filePath, (err) => { if (err && !res.headersSent) res.status(404).end(); });
});



const LIB_PAGE_HTML = String.raw`<!DOCTYPE html><html lang="zh"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>🎧 Audio</title><meta property="og:title" content="🎧 Audio"><meta property="og:type" content="website">
<link href="https://fonts.googleapis.com/css2?family=Manrope:wght@400;500;600;700;800&family=Noto+Sans+SC:wght@400;500;600;700;800&display=swap" rel="stylesheet">
<style>
*{box-sizing:border-box}body{margin:0;background:#14121c;color:#f2f0f7;font-family:'Manrope','Noto Sans SC',sans-serif;padding:18px 14px 60px}
.w{max-width:560px;margin:0 auto}h1{font-size:20px;margin:6px 4px 14px;display:flex;align-items:center;gap:8px}
.cats{display:flex;gap:8px;overflow-x:auto;padding-bottom:8px;margin-bottom:8px}
.chip{flex:0 0 auto;padding:7px 14px;border-radius:999px;border:1px solid #2f2c3d;background:#232030;color:#b5b1c4;font-size:13px;font-weight:600;cursor:pointer;white-space:nowrap;font-family:inherit}
.chip.on{background:#f07a2e;border-color:#f07a2e;color:#fff}.chip i{font-style:normal;font-weight:500;font-size:12px;opacity:.6;margin-left:6px}
.it{background:#1c1a26;border:1px solid #2a2736;border-radius:14px;margin-bottom:8px}.it.cur{border-color:#f07a2e}
.row{display:flex;align-items:center;gap:10px;padding:12px;cursor:pointer}.row .m{flex:1;min-width:0}.row .t{font-weight:700;font-size:14px;line-height:1.4;word-break:break-word}.row .s{font-size:12px;color:#9a96aa;margin-top:2px}
.dl{width:36px;height:36px;border-radius:50%;background:rgba(80,140,255,.16);color:#6ea0ff;display:inline-flex;align-items:center;justify-content:center;flex:0 0 auto;text-decoration:none}
.dl svg,.hp svg{width:18px;height:18px;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.hp{width:22px;height:22px;color:#9a96aa;flex:0 0 auto;fill:none;stroke:currentColor;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}.it.cur .hp{color:#f07a2e}
.pl{padding:2px 14px 14px}input[type=range]{width:100%;accent-color:#f07a2e}.tm{display:flex;justify-content:space-between;font-size:12px;color:#9a96aa;margin-top:2px}
.ctl{display:flex;align-items:center;justify-content:center;gap:20px;margin:12px 0 10px}.sk{background:none;border:none;color:#f2f0f7;font-size:13px;font-weight:700;cursor:pointer;width:52px;height:52px;border-radius:50%;font-family:inherit}
.pp{width:64px;height:64px;border-radius:50%;border:none;background:#f07a2e;color:#fff;font-size:24px;cursor:pointer}
.sp{display:flex;gap:6px;justify-content:center;flex-wrap:wrap}.sp button{padding:6px 11px;border-radius:999px;border:1px solid #2f2c3d;background:#232030;color:#b5b1c4;font-size:12px;font-weight:600;cursor:pointer;font-family:inherit}.sp button.on{background:#f07a2e;border-color:#f07a2e;color:#fff}
.e{text-align:center;color:#9a96aa;padding:40px 0;font-size:14px}
</style></head><body><div class="w"><h1>🎧 Audio</h1><div class="cats" id="cats"></div><div id="list"></div></div>
<audio id="a" preload="none"></audio>
<script>
var T=location.pathname.split('/')[2],A=document.getElementById('a'),D=null,F='all',OPEN=null,CUR=null,SPD=1,SEEK=false;
var HP='<svg class="hp" viewBox="0 0 24 24"><path d="M3 14v-2a9 9 0 0 1 18 0v2"/><path d="M21 15a2 2 0 0 1-2 2h-1v-5h1a2 2 0 0 1 2 2zM3 15a2 2 0 0 0 2 2h1v-5H5a2 2 0 0 0-2 2z"/></svg>';
var DL='<svg viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>';
function esc(x){return String(x).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]})}
function fs(b){return b>=1073741824?(b/1073741824).toFixed(2)+' GB':b>=1048576?(b/1048576).toFixed(1)+' MB':Math.max(1,Math.round(b/1024))+' KB'}
function fm(x){x=Math.floor(x||0);var h=Math.floor(x/3600),m=Math.floor(x%3600/60),s=x%60;return (h?h+':'+String(m).padStart(2,'0'):m)+':'+String(s).padStart(2,'0')}
function un(){return (D.uncatName||'').trim()||'未分类'}
function cn(id){var c=D.categories.filter(function(c){return c.id===id})[0];return c?c.name:''}
function load(){fetch('/l/'+T+'/data').then(function(r){if(!r.ok)throw 0;return r.json()}).then(function(d){D=d;render()}).catch(function(){document.getElementById('list').innerHTML='<div class="e">这个分享链接已失效<br>This link is no longer available</div>'})}
function setF(f){F=f;render()}
function render(){
  var it=D.items,cs=D.categories,hasU=it.some(function(i){return !i.category});
  if(F!=='all'&&F!=='__none'&&!cs.some(function(c){return c.id===F}))F='all';
  var h='';
  if(cs.length){h+='<button class="chip'+(F==='all'?' on':'')+'" data-f="all">全部<i>'+it.length+'</i></button>';
    cs.forEach(function(c){h+='<button class="chip'+(F===c.id?' on':'')+'" data-f="'+c.id+'">'+esc(c.name)+'<i>'+it.filter(function(i){return i.category===c.id}).length+'</i></button>'});
    if(hasU)h+='<button class="chip'+(F==='__none'?' on':'')+'" data-f="__none">'+esc(un())+'<i>'+it.filter(function(i){return !i.category}).length+'</i></button>'}
  document.getElementById('cats').innerHTML=h;
  var sh=it.filter(function(i){return F==='all'?true:F==='__none'?!i.category:i.category===F});
  if(!sh.length){document.getElementById('list').innerHTML='<div class="e">还没有音频<br>No audio yet</div>';return}
  var pa=!A.paused&&!A.ended;
  document.getElementById('list').innerHTML=sh.map(function(i){
    var cat=i.category?cn(i.category):'';
    var o=OPEN===i.id;
    return '<div class="it'+(CUR===i.id?' cur':'')+'" data-id="'+i.id+'"><div class="row" data-open="'+i.id+'">'+HP+'<div class="m"><div class="t">'+esc(i.title)+'</div><div class="s">'+fs(i.size)+(cat?' · '+esc(cat):'')+'</div></div><a class="dl" href="/l/'+T+'/dl/'+i.id+'" download aria-label="Download" onclick="event.stopPropagation()">'+DL+'</a></div>'+
      (o?'<div class="pl"><input type="range" id="sk" min="0" max="1" step="1" value="0"'+(CUR===i.id?'':' disabled')+'><div class="tm"><span id="ct">0:00</span><span id="tt">--:--</span></div><div class="ctl"><button class="sk" id="bk">⟲ 15</button><button class="pp" id="pp">'+(CUR===i.id&&pa?'⏸':'▶')+'</button><button class="sk" id="fw">15 ⟳</button></div><div class="sp" id="sp">'+[1,1.25,1.5,1.75,2].map(function(v){return '<button data-v="'+v+'" class="'+(v===SPD?'on':'')+'">'+v+'x</button>'}).join('')+'</div></div>':'')+'</div>'}).join('');
  tick();
}
function tick(){var sk=document.getElementById('sk');if(!sk||OPEN!==CUR)return;var d=A.duration&&isFinite(A.duration)?A.duration:0;sk.max=Math.max(1,Math.floor(d));if(!SEEK)sk.value=Math.floor(A.currentTime||0);document.getElementById('ct').textContent=fm(SEEK?sk.value:A.currentTime);document.getElementById('tt').textContent=fm(d);var pp=document.getElementById('pp');if(pp)pp.textContent=(!A.paused&&!A.ended)?'⏸':'▶'}
function start(id){CUR=id;A.pause();A.src='/l/'+T+'/file/'+id;A.playbackRate=SPD;A.play().catch(function(){});render()}
document.addEventListener('click',function(e){
  var c=e.target.closest('.chip');if(c){setF(c.getAttribute('data-f'));return}
  var r=e.target.closest('[data-open]');if(r){var id=r.getAttribute('data-open');OPEN=OPEN===id?null:id;render();return}
  var sp=e.target.closest('#sp button');if(sp){SPD=parseFloat(sp.getAttribute('data-v'));A.playbackRate=SPD;render();return}
  if(e.target.closest('#pp')){if(OPEN!==CUR)start(OPEN);else if(A.paused)A.play();else A.pause();return}
  if(e.target.closest('#bk')){if(OPEN===CUR)A.currentTime=Math.max(0,A.currentTime-15);return}
  if(e.target.closest('#fw')){if(OPEN===CUR)A.currentTime=Math.min(A.duration||1e9,A.currentTime+15);return}
});
document.addEventListener('input',function(e){if(e.target.id==='sk'){SEEK=true;document.getElementById('ct').textContent=fm(e.target.value)}});
document.addEventListener('change',function(e){if(e.target.id==='sk'){A.currentTime=+e.target.value;SEEK=false}});
['timeupdate','loadedmetadata','play','pause','ended'].forEach(function(n){A.addEventListener(n,tick)});
load();
</script></body></html>`;

// ---- 整个 Audio 页面的公开分享(只读:可听、可下载,不能改) ----
app.post("/api/audio-library-share", authMiddleware, (req, res) => {
  if (req.user.role !== "admin") return res.status(403).json({ error: "没有权限" });
  const lib = readAudioLib(req.user.username);
  const days = Number(req.body && req.body.days);
  if (!lib.libToken) lib.libToken = crypto.randomBytes(12).toString("hex");
  lib.libExpires = days > 0 && days <= 365 ? Date.now() + Math.round(days) * 86400000 : 0;
  writeAudioLib(req.user.username, lib);
  res.json({ libToken: lib.libToken, libExpires: lib.libExpires });
});
app.delete("/api/audio-library-share", authMiddleware, (req, res) => {
  if (req.user.role !== "admin") return res.status(403).json({ error: "没有权限" });
  const lib = readAudioLib(req.user.username);
  lib.libToken = ""; lib.libExpires = 0;
  writeAudioLib(req.user.username, lib);
  res.json({ success: true });
});
function findSharedLibrary(token) {
  if (!/^[a-f0-9]{24}$/.test(String(token))) return null;
  for (const u of readUsers()) {
    if (u.role !== "admin") continue;
    const lib = readAudioLib(u.username);
    if (lib.libToken && lib.libToken === token) {
      if (lib.libExpires && Date.now() > lib.libExpires) return { expired: true };
      return { owner: u.username, lib };
    }
  }
  return null;
}
app.get("/l/:token/data", (req, res) => {
  const f = findSharedLibrary(req.params.token);
  if (!f || f.expired) return res.status(404).json({ error: "expired" });
  res.setHeader("Cache-Control", "no-store");
  res.json({
    uncatName: f.lib.uncatName || "",
    categories: f.lib.categories,
    items: f.lib.items.filter((i) => i.status !== "processing").map((i) => ({ id: i.id, title: i.title, size: i.size, category: i.category || "" })),
  });
});
function sharedLibItem(req) {
  const f = findSharedLibrary(req.params.token);
  if (!f || f.expired || !/^[a-f0-9]{16}$/.test(req.params.id)) return null;
  const item = f.lib.items.find((i) => i.id === req.params.id && i.status !== "processing");
  return item ? { owner: f.owner, item } : null;
}
app.get("/l/:token/file/:id", (req, res) => {
  const f = sharedLibItem(req);
  if (!f) return res.status(404).end();
  res.setHeader("Content-Type", AUDIO_MIME[f.item.ext] || "audio/mpeg");
  res.setHeader("Cache-Control", "private, max-age=3600");
  res.sendFile(path.join(audioDir(f.owner), f.item.id + "." + f.item.ext), (err) => { if (err && !res.headersSent) res.status(404).end(); });
});
app.get("/l/:token/dl/:id", (req, res) => {
  const f = sharedLibItem(req);
  if (!f) return res.status(404).end();
  const base = (String(f.item.title || "audio").replace(/[\\/:*?"<>|\r\n]+/g, " ").trim().slice(0, 80)) || "audio";
  res.setHeader("Content-Type", AUDIO_MIME[f.item.ext] || "audio/mpeg");
  res.setHeader("Content-Disposition", `attachment; filename="audio.${f.item.ext}"; filename*=UTF-8''${encodeURIComponent(base + "." + f.item.ext)}`);
  res.setHeader("Cache-Control", "private, no-store");
  res.sendFile(path.join(audioDir(f.owner), f.item.id + "." + f.item.ext), (err) => { if (err && !res.headersSent) res.status(404).end(); });
});
app.get("/l/:token", (req, res) => {
  const f = findSharedLibrary(req.params.token);
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.setHeader("X-Robots-Tag", "noindex");
  if (!f || f.expired) return res.status(404).send('<!DOCTYPE html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><body style="font-family:sans-serif;background:#14121c;color:#eee;text-align:center;padding:80px 20px"><h2>🎧</h2>' + (f && f.expired ? '<p>这个分享链接已过期<br>This link has expired</p>' : '<p>这个分享链接已失效<br>This link is no longer available</p>'));
  res.send(LIB_PAGE_HTML);
});
app.get("/api/prefs", authMiddleware, (req, res) => {
  const saved = readUserPrefs(req.user.username);
  res.json(saved || {});
});

app.put("/api/prefs", authMiddleware, (req, res) => {
  const saved = writeUserPrefs(req.user.username, req.body);
  res.json(saved);
});

function readDashboard(username) {
  try {
    const raw = fs.readFileSync(userFilePath(username, "dashboard.json"), "utf-8");
    const parsed = JSON.parse(raw);
    return {
      poster: parsed.poster || "",
      posterType: parsed.posterType === "video" ? "video" : "image",
      posterX: clampNumber(parsed.posterX, 0, 1, 0.5),
      posterY: clampNumber(parsed.posterY, 0, 1, 0.5),
      posterScale: clampNumber(parsed.posterScale, 1, 3, 1),
      posterImage: (parsed.posterImage || "").toString(),
      posterImageX: clampNumber(parsed.posterImageX, 0, 1, 0.5),
      posterImageY: clampNumber(parsed.posterImageY, 0, 1, 0.5),
      posterImageScale: clampNumber(parsed.posterImageScale, 1, 3, 1),
      posterVideo: (parsed.posterVideo || "").toString(),
      tagline: parsed.tagline || "",
      announcement: parsed.announcement || "",
      appTitle: (parsed.appTitle || "").toString(),
      appSubtitle: (parsed.appSubtitle || "").toString(),
      customIcon: (parsed.customIcon || "").toString(),
      bankDetails: (parsed.bankDetails || "").toString().slice(0, 500),
      qrImage: (parsed.qrImage || "").toString(),
      qrImage2: (parsed.qrImage2 || "").toString(),
    };
  } catch (e) {
    return {
      poster: "", posterType: "image", posterX: 0.5, posterY: 0.5, posterScale: 1,
      posterImage: "", posterImageX: 0.5, posterImageY: 0.5, posterImageScale: 1,
      posterVideo: "", tagline: "", announcement: "", appTitle: "", appSubtitle: "", customIcon: "", bankDetails: "", qrImage: "", qrImage2: "",
    };
  }
}

function writeDashboard(username, data) {
  fs.mkdirSync(userDataDir(username), { recursive: true });
  const safe = {
    poster: (data.poster || "").toString(),
    posterType: data.posterType === "video" ? "video" : "image",
    posterX: clampNumber(data.posterX, 0, 1, 0.5),
    posterY: clampNumber(data.posterY, 0, 1, 0.5),
    posterScale: clampNumber(data.posterScale, 1, 3, 1),
    posterImage: (data.posterImage || "").toString(),
    posterImageX: clampNumber(data.posterImageX, 0, 1, 0.5),
    posterImageY: clampNumber(data.posterImageY, 0, 1, 0.5),
    posterImageScale: clampNumber(data.posterImageScale, 1, 3, 1),
    posterVideo: (data.posterVideo || "").toString(),
    tagline: (data.tagline || "").toString().trim(),
    announcement: (data.announcement || "").toString().trim(),
    appTitle: (data.appTitle || "").toString().trim().slice(0, 60),
    appSubtitle: (data.appSubtitle || "").toString().trim().slice(0, 120),
    customIcon: (data.customIcon || "").toString(),
    bankDetails: (data.bankDetails || "").toString().trim().slice(0, 500),
    qrImage: (data.qrImage || "").toString().slice(0, 1500000),
    qrImage2: (data.qrImage2 || "").toString().slice(0, 1500000),
  };
  fs.writeFileSync(userFilePath(username, "dashboard.json"), JSON.stringify(safe, null, 2), "utf-8");
  return safe;
}

/* ============================================================
   顾客 API(全部需要登录;GET 支持上线用 ?viewAs= 查看下线资料,只读)
   ============================================================ */

app.get("/api/customers", authMiddleware, (req, res) => {
  res.json(readData(resolveDataUsername(req, true)));
});

app.post("/api/customers", authMiddleware, (req, res) => {
  const err = validationError(req.body);
  if (err) return res.status(400).json({ error: err });
  const username = req.user.username;
  const customers = readData(username);
  const now = new Date().toISOString();
  const newCustomer = { id: Date.now().toString(), ...buildCustomerFields(req.body), createdAt: now, updatedAt: now };
  customers.push(newCustomer);
  writeData(username, customers);
  res.status(201).json(newCustomer);
});

app.put("/api/customers/:id", authMiddleware, (req, res) => {
  const err = validationError(req.body);
  if (err) return res.status(400).json({ error: err });
  const username = req.user.username;
  const customers = readData(username);
  const idx = customers.findIndex((c) => c.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: "未找到该记录" });
  customers[idx] = { id: customers[idx].id, ...buildCustomerFields(req.body), createdAt: customers[idx].createdAt || new Date().toISOString(), updatedAt: new Date().toISOString() };
  writeData(username, customers);
  res.json(customers[idx]);
});

app.delete("/api/customers/:id", authMiddleware, (req, res) => {
  const username = req.user.username;
  const customers = readData(username);
  const filtered = customers.filter((c) => c.id !== req.params.id);
  if (filtered.length === customers.length) return res.status(404).json({ error: "未找到该记录" });
  writeData(username, filtered);
  res.status(204).end();
});

/* ============================================================
   OPP 名单 API
   ============================================================ */

app.get("/api/prospects", authMiddleware, (req, res) => {
  res.json(readProspects(resolveDataUsername(req, true)));
});

app.post("/api/prospects", authMiddleware, (req, res) => {
  const err = prospectValidationError(req.body);
  if (err) return res.status(400).json({ error: err });
  const username = req.user.username;
  const prospects = readProspects(username);
  const now = new Date().toISOString();
  const newProspect = { id: Date.now().toString(), ...buildProspectFields(req.body), createdAt: now, updatedAt: now };
  prospects.push(newProspect);
  writeProspects(username, prospects);
  res.status(201).json(newProspect);
});

app.put("/api/prospects/:id", authMiddleware, (req, res) => {
  const err = prospectValidationError(req.body);
  if (err) return res.status(400).json({ error: err });
  const username = req.user.username;
  const prospects = readProspects(username);
  const idx = prospects.findIndex((p) => p.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: "未找到该记录" });
  prospects[idx] = { id: prospects[idx].id, ...buildProspectFields(req.body, prospects[idx]), createdAt: prospects[idx].createdAt || new Date().toISOString(), updatedAt: new Date().toISOString() };
  writeProspects(username, prospects);
  res.json(prospects[idx]);
});

app.delete("/api/prospects/:id", authMiddleware, (req, res) => {
  const username = req.user.username;
  const prospects = readProspects(username);
  const filtered = prospects.filter((p) => p.id !== req.params.id);
  if (filtered.length === prospects.length) return res.status(404).json({ error: "未找到该记录" });
  writeProspects(username, filtered);
  res.status(204).end();
});

/* ============================================================
   生日名单 API
   ============================================================ */

app.get("/api/birthdays", authMiddleware, (req, res) => {
  res.json(readBirthdays(resolveDataUsername(req, true)));
});

app.post("/api/birthdays", authMiddleware, (req, res) => {
  const err = birthdayValidationError(req.body);
  if (err) return res.status(400).json({ error: err });
  const username = req.user.username;
  const birthdays = readBirthdays(username);
  const newBirthday = { id: Date.now().toString(), ...buildBirthdayFields(req.body) };
  birthdays.push(newBirthday);
  writeBirthdays(username, birthdays);
  res.status(201).json(newBirthday);
});

app.put("/api/birthdays/:id", authMiddleware, (req, res) => {
  const err = birthdayValidationError(req.body);
  if (err) return res.status(400).json({ error: err });
  const username = req.user.username;
  const birthdays = readBirthdays(username);
  const idx = birthdays.findIndex((b) => b.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: "未找到该记录" });
  birthdays[idx] = { id: birthdays[idx].id, ...buildBirthdayFields(req.body) };
  writeBirthdays(username, birthdays);
  res.json(birthdays[idx]);
});

app.delete("/api/birthdays/:id", authMiddleware, (req, res) => {
  const username = req.user.username;
  const birthdays = readBirthdays(username);
  const filtered = birthdays.filter((b) => b.id !== req.params.id);
  if (filtered.length === birthdays.length) return res.status(404).json({ error: "未找到该记录" });
  writeBirthdays(username, filtered);
  res.status(204).end();
});

/* ============================================================
   跟进对象(新ABO / 刚OPP完成的伙伴)API
   ============================================================ */

app.get("/api/abos", authMiddleware, (req, res) => {
  res.json(readAbos(resolveDataUsername(req, true)));
});

app.post("/api/abos", authMiddleware, (req, res) => {
  const err = aboValidationError(req.body);
  if (err) return res.status(400).json({ error: err });
  const username = req.user.username;
  const abos = readAbos(username);
  const now = new Date().toISOString();
  const newAbo = { id: Date.now().toString(), createdAt: now, updatedAt: now, ...buildAboFields(req.body) };
  abos.push(newAbo);
  writeAbos(username, abos);
  res.status(201).json(newAbo);
});

app.put("/api/abos/:id", authMiddleware, (req, res) => {
  const err = aboValidationError(req.body);
  if (err) return res.status(400).json({ error: err });
  const username = req.user.username;
  const abos = readAbos(username);
  const idx = abos.findIndex((a) => a.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: "未找到该记录" });
  abos[idx] = { id: abos[idx].id, createdAt: abos[idx].createdAt || new Date().toISOString(), updatedAt: new Date().toISOString(), ...buildAboFields(req.body) };
  writeAbos(username, abos);
  res.json(abos[idx]);
});

app.delete("/api/abos/:id", authMiddleware, (req, res) => {
  const username = req.user.username;
  const abos = readAbos(username);
  const filtered = abos.filter((a) => a.id !== req.params.id);
  if (filtered.length === abos.length) return res.status(404).json({ error: "未找到该记录" });
  writeAbos(username, filtered);
  res.status(204).end();
});

/* ============================================================
   ABO(正式合伙人)API
   ============================================================ */

app.get("/api/partners", authMiddleware, (req, res) => {
  res.json(readPartners(resolveDataUsername(req, true)));
});

app.post("/api/partners", authMiddleware, (req, res) => {
  const err = partnerValidationError(req.body);
  if (err) return res.status(400).json({ error: err });
  const username = req.user.username;
  const partners = readPartners(username);
  const now = new Date().toISOString();
  const newPartner = { id: Date.now().toString(), ...buildPartnerFields(req.body), createdAt: now, updatedAt: now };
  partners.push(newPartner);
  writePartners(username, partners);
  res.status(201).json(newPartner);
});

app.put("/api/partners/:id", authMiddleware, (req, res) => {
  const err = partnerValidationError(req.body);
  if (err) return res.status(400).json({ error: err });
  const username = req.user.username;
  const partners = readPartners(username);
  const idx = partners.findIndex((p) => p.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: "未找到该记录" });
  partners[idx] = { id: partners[idx].id, ...buildPartnerFields(req.body), createdAt: partners[idx].createdAt || new Date().toISOString(), updatedAt: new Date().toISOString() };
  writePartners(username, partners);
  res.json(partners[idx]);
});

app.delete("/api/partners/:id", authMiddleware, (req, res) => {
  const username = req.user.username;
  const partners = readPartners(username);
  const filtered = partners.filter((p) => p.id !== req.params.id);
  if (filtered.length === partners.length) return res.status(404).json({ error: "未找到该记录" });
  writePartners(username, filtered);
  res.status(204).end();
});

/* ============================================================
   Dashboard 展示区 API
   ============================================================ */

app.get("/api/dashboard", authMiddleware, (req, res) => {
  res.json(readDashboard(resolveDataUsername(req, true)));
});

app.put("/api/dashboard", authMiddleware, (req, res) => {
  const saved = writeDashboard(req.user.username, req.body || {});
  res.json(saved);
});

app.listen(PORT, () => {
  console.log(`服务器已启动,监听端口 ${PORT}`);
});
