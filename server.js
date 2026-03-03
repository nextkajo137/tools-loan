const express = require("express");
const cookieParser = require("cookie-parser");
const path = require("path");
const { randomBytes } = require("crypto");
const bcrypt = require("bcrypt");
const db = require("./db");

const app = express();

app.use(express.urlencoded({ extended: false }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, "public")));

// ==== helper render (template sederhana) ====
function render(filePath, replacements = {}) {
  const fs = require("fs");
  let html = fs.readFileSync(filePath, "utf8");
  for (const [k, v] of Object.entries(replacements)) {
    html = html.replaceAll(`{{${k}}}`, String(v));
  }
  return html;
}

function escapeHtml(s) {
  return String(s)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

// ======================================================
// SESSION AMAN (cookie hanya menyimpan sessionId random)
// server menyimpan sessionId -> userId + expiry di DB
// ======================================================
const SESSION_MAX_AGE_DAYS = 30;

function nowUnix() {
  return Math.floor(Date.now() / 1000);
}

function createSession(userId) {
  const sessionId = randomBytes(16).toString("hex");
  const expiresAt = nowUnix() + SESSION_MAX_AGE_DAYS * 24 * 60 * 60;

  db.prepare("INSERT INTO sessions(session_id, user_id, expires_at) VALUES(?,?,?)")
    .run(sessionId, userId, expiresAt);

  return { sessionId, expiresAt };
}

function deleteSession(sessionId) {
  db.prepare("DELETE FROM sessions WHERE session_id=?").run(sessionId);
}

function getUserFromRequest(req) {
  const sid = req.cookies.sessionId;
  if (!sid) return null;

  const s = db.prepare("SELECT user_id, expires_at FROM sessions WHERE session_id=?").get(sid);
  if (!s) return null;

  if (s.expires_at <= nowUnix()) {
    deleteSession(sid);
    return null;
  }

  const user = db.prepare("SELECT id, username, role FROM users WHERE id=?").get(s.user_id);
  return user || null;
}

function requireAuth(req, res, next) {
  const user = getUserFromRequest(req);
  if (!user) return res.redirect("/");
  req.user = user;
  next();
}

// ==== Seed admin + tools default kalau DB masih kosong ====
function seedIfEmpty() {
  const userCount = db.prepare("SELECT COUNT(*) as c FROM users").get().c;

  if (userCount === 0) {
    const adminPass = "admin123"; // demo awal, nanti ganti
    const hash = bcrypt.hashSync(adminPass, 10);

    db.prepare("INSERT INTO users(username, password_hash, role) VALUES(?,?,?)")
      .run("admin", hash, "admin");

    db.prepare("INSERT INTO tools(name, stock) VALUES(?,?)").run("Obeng", 3);
    db.prepare("INSERT INTO tools(name, stock) VALUES(?,?)").run("Tang", 2);
    db.prepare("INSERT INTO tools(name, stock) VALUES(?,?)").run("Multimeter", 1);

    console.log("Seed created: admin/admin123 + tools default");
  }
}
seedIfEmpty();

// bersihin session expired tiap 10 menit
setInterval(() => {
  const n = nowUnix();
  const info = db.prepare("DELETE FROM sessions WHERE expires_at <= ?").run(n);
  if (info.changes > 0) {
    console.log("Cleaned expired sessions:", info.changes);
  }
}, 10 * 60 * 1000);

// ================= ROUTES =================

// Login page
app.get("/", (req, res) => {
  const user = getUserFromRequest(req);
  if (user) return res.redirect("/dashboard");
  res.sendFile(path.join(__dirname, "views", "login.html"));
});

// Register user baru
app.post("/register", async (req, res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");

  if (username.length < 3 || password.length < 4) {
    return res.status(400).send("Username min 3 chars, password min 4 chars. <a href='/'>Back</a>");
  }

  const exists = db.prepare("SELECT id FROM users WHERE username=?").get(username);
  if (exists) return res.status(400).send("Username sudah ada. <a href='/'>Back</a>");

  const hash = await bcrypt.hash(password, 10);
  db.prepare("INSERT INTO users(username, password_hash, role) VALUES(?,?,?)")
    .run(username, hash, "user");

  res.redirect("/");
});

// Login
app.post("/login", async (req, res) => {
  const username = String(req.body.username || "").trim();
  const password = String(req.body.password || "");

  const user = db.prepare("SELECT id, username, password_hash, role FROM users WHERE username=?").get(username);
  if (!user) return res.status(401).send("Login gagal. <a href='/'>Back</a>");

  const ok = await bcrypt.compare(password, user.password_hash);
  if (!ok) return res.status(401).send("Login gagal. <a href='/'>Back</a>");

  const { sessionId, expiresAt } = createSession(user.id);

  res.cookie("sessionId", sessionId, {
    httpOnly: true,       // JS tidak bisa baca cookie (lebih aman)
    sameSite: "lax",      // bantu cegah CSRF sederhana
    // secure: true,      // aktifkan kalau sudah HTTPS
    expires: new Date(expiresAt * 1000),
  });

  res.redirect("/dashboard");
});

// Logout
app.get("/logout", (req, res) => {
  const sid = req.cookies.sessionId;
  if (sid) deleteSession(sid);
  res.clearCookie("sessionId");
  res.redirect("/");
});

// Dashboard
app.get("/dashboard", requireAuth, (req, res) => {
  const tools = db.prepare("SELECT id, name, stock FROM tools ORDER BY id DESC").all();

  const loans = db.prepare(`
    SELECT loans.id as loan_id, tools.name as tool_name, loans.borrowed_at
    FROM loans
    JOIN tools ON tools.id = loans.tool_id
    WHERE loans.user_id=? AND loans.returned_at IS NULL
    ORDER BY loans.borrowed_at DESC
  `).all(req.user.id);

    const history = db.prepare(`
    SELECT tools.name as tool_name, loans.borrowed_at, loans.returned_at
    FROM loans
    JOIN tools ON tools.id = loans.tool_id
    WHERE loans.user_id=?
    ORDER BY loans.borrowed_at DESC
    LIMIT 50
  `).all(req.user.id);

  const historyRows = history.map(h => {
    const b = new Date(h.borrowed_at * 1000).toLocaleString();
    const r = h.returned_at ? new Date(h.returned_at * 1000).toLocaleString() : "-";
    return `
      <tr>
        <td>${escapeHtml(h.tool_name)}</td>
        <td>${b}</td>
        <td>${r}</td>
      </tr>
    `;
  }).join("");

  const toolsRows = tools.map(t => {
  const isOut = t.stock <= 0;
  const stockHtml = isOut
    ? `<span class="badge stock-out">Habis</span>`
    : `<span class="badge stock-ok">${t.stock}</span>`;

  const disabled = isOut ? "disabled" : "";

  return `
    <tr>
      <td>${escapeHtml(t.name)}</td>
      <td>${stockHtml}</td>
      <td>
        <form class="inline" method="POST" action="/borrow">
          <input type="hidden" name="tool_id" value="${t.id}" />
          <button class="small btn-borrow" ${disabled}>Pinjam</button>
        </form>
      </td>
    </tr>
  `;
}).join("");

  const loansRows = loans.map(l => {
  const dt = new Date(l.borrowed_at * 1000).toLocaleString();
  return `
    <tr>
      <td>${escapeHtml(l.tool_name)}</td>
      <td>${dt}</td>
      <td>
        <form class="inline" method="POST" action="/return">
          <input type="hidden" name="loan_id" value="${l.loan_id}" />
          <button class="small btn-return">Kembalikan</button>
        </form>
      </td>
    </tr>
  `;
}).join("");

  const adminAddTool = (req.user.role === "admin")
    ? `
      <hr/>
      <h3>Admin: Tambah Tool</h3>
      <form method="POST" action="/tools/add">
        <label>Nama Tool</label>
        <input name="name" required />
        <label>Stock</label>
        <input name="stock" type="number" min="1" value="1" required />
        <button type="submit">Tambah</button>
      </form>
    `
    : "";

  const html = render(path.join(__dirname, "views", "dashboard.html"), {
    username: escapeHtml(req.user.username),
    role: escapeHtml(req.user.role),
    toolsRows,
    loansRows,
    historyRows,
    adminAddTool
  });

  res.send(html);
});

// Pinjam tool
app.post("/borrow", requireAuth, (req, res) => {
  const toolId = Number(req.body.tool_id);

  const tool = db.prepare("SELECT id, stock FROM tools WHERE id=?").get(toolId);
  if (!tool) return res.status(404).send("Tool tidak ditemukan");

  if (tool.stock <= 0) return res.status(400).send("Stock habis. <a href='/dashboard'>Back</a>");

  const tx = db.transaction(() => {
    db.prepare("UPDATE tools SET stock=stock-1 WHERE id=?").run(toolId);
    db.prepare("INSERT INTO loans(user_id, tool_id, borrowed_at) VALUES(?,?,?)")
      .run(req.user.id, toolId, nowUnix());
  });
  tx();

  res.redirect("/dashboard");
});

// Kembalikan tool
app.post("/return", requireAuth, (req, res) => {
  const loanId = Number(req.body.loan_id);

  const loan = db.prepare(`
    SELECT id, tool_id, user_id, returned_at
    FROM loans WHERE id=?
  `).get(loanId);

  if (!loan) return res.status(404).send("Loan tidak ditemukan");
  if (loan.user_id !== req.user.id && req.user.role !== "admin") {
    return res.status(403).send("Tidak boleh akses loan orang lain");
  }
  if (loan.returned_at !== null) return res.status(400).send("Loan sudah dikembalikan");

  const tx = db.transaction(() => {
    db.prepare("UPDATE loans SET returned_at=? WHERE id=?").run(nowUnix(), loanId);
    db.prepare("UPDATE tools SET stock=stock+1 WHERE id=?").run(loan.tool_id);
  });
  tx();

  res.redirect("/dashboard");
});

// Admin: tambah tool
app.post("/tools/add", requireAuth, (req, res) => {
  if (req.user.role !== "admin") return res.status(403).send("Admin only");

  const name = String(req.body.name || "").trim();
  const stock = Number(req.body.stock || 1);

  if (!name || !Number.isFinite(stock) || stock < 1) {
    return res.status(400).send("Input invalid");
  }

  db.prepare("INSERT INTO tools(name, stock) VALUES(?,?)").run(name, stock);
  res.redirect("/dashboard");
});

app.post("/password/change", requireAuth, async (req, res) => {
  const oldPass = String(req.body.old_password || "");
  const newPass = String(req.body.new_password || "");

  if (newPass.length < 6) {
    return res.status(400).send("Password baru minimal 6 karakter. <a href='/dashboard'>Back</a>");
  }

  const user = db.prepare("SELECT id, password_hash FROM users WHERE id=?").get(req.user.id);
  const ok = await bcrypt.compare(oldPass, user.password_hash);
  if (!ok) {
    return res.status(400).send("Password lama salah. <a href='/dashboard'>Back</a>");
  }

  const hash = await bcrypt.hash(newPass, 10);
  db.prepare("UPDATE users SET password_hash=? WHERE id=?").run(hash, req.user.id);

  // opsional: logout semua sesi user ini (biar lebih aman)
  db.prepare("DELETE FROM sessions WHERE user_id=?").run(req.user.id);
  res.clearCookie("sessionId");

  res.send("Password diganti. Silakan login ulang. <a href='/'>Login</a>");
});

app.listen(8000, () => {
  console.log("Server running: http://localhost:8000");
});