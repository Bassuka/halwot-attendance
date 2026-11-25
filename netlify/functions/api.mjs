import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

// Serves every URL that starts with /api/
export const config = { path: "/api/*" };

const TZ = "Africa/Addis_Ababa"; // timestamps are recorded in this time zone
const now = () => new Date().toLocaleString("sv-SE", { timeZone: TZ }); // 2026-11-26 09:05:00
const todayStr = () => new Date().toLocaleDateString("sv-SE", { timeZone: TZ });
const SESSION_HOURS = 12;

class Err extends Error { constructor(m, c = 400) { super(m); this.code = c; } }
const J = (o, c = 200) => Response.json(o, { status: c, headers: { "Cache-Control": "no-store" } });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const digits = (s) => String(s ?? "").replace(/\D/g, "");
const validDate = (d) => /^\d{4}-\d{2}-\d{2}$/.test(d || "") && !isNaN(new Date(d + "T00:00:00Z"));
const addDays = (d, n) => { const x = new Date(d + "T00:00:00Z"); x.setUTCDate(x.getUTCDate() + n); return x.toISOString().slice(0, 10); };

/* ---------- passwords & tokens ---------- */
const hash = (pw, salt = crypto.randomBytes(16).toString("hex")) =>
  salt + "$" + crypto.scryptSync(pw, salt, 32).toString("hex");
const check = (pw, stored) => {
  const a = Buffer.from(hash(pw, stored.split("$")[0])), b = Buffer.from(stored);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
};
const mac = (cfg, p) => crypto.createHmac("sha256", cfg.secret).update(p).digest("hex");
const makeToken = (cfg, role) => { const p = `${role}.${Date.now() + SESSION_HOURS * 3600e3}`; return `${p}.${mac(cfg, p)}`; };
function roleOf(cfg, tok) {
  if (!cfg || !tok) return null;
  const [role, exp, sig] = tok.split(".");
  if (!sig || Number(exp) < Date.now()) return null;
  const good = mac(cfg, `${role}.${exp}`);
  if (sig.length !== good.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(good))) return null;
  return role === "admin" || role === "staff" ? role : null;
}

/* ---------- storage helpers (Netlify Blobs) ---------- */
// Read-modify-write with a conditional write so two people saving at once can't overwrite each other.
async function update(S, key, init, fn) {
  for (let i = 0; i < 8; i++) {
    const r = await S.getWithMetadata(key, { type: "json" });
    const cur = r && r.data ? r.data : structuredClone(init);
    const res = fn(cur) || {};
    if (res.skip) return res.value;
    const w = await S.setJSON(key, cur, r ? { onlyIfMatch: r.etag } : { onlyIfNew: true });
    if (!w || w.modified !== false) return res.value;
    await sleep(40 + Math.random() * 120);
  }
  throw new Err("Server busy, please try again", 409);
}
const getDoc = async (S, key, init) => (await S.get(key, { type: "json" })) ?? init;
const STUDENTS = ["students", { next: 1, items: [] }];
const SESSIONS = ["sessions", { next: 1, items: [] }];

/* ---------- CSV ---------- */
const cell = (v) => {
  let s = v == null ? "" : String(v);
  if (/^[=+\-@]/.test(s)) s = "'" + s; // stop spreadsheet formula injection
  return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
};
const csvResponse = (header, rows, name) =>
  new Response("﻿" + [header, ...rows].map((r) => r.map(cell).join(",")).join("\r\n"), {
    headers: { "Content-Type": "text/csv; charset=utf-8", "Content-Disposition": `attachment; filename="${name}"`, "Cache-Control": "no-store" },
  });

/* ---------- handler ---------- */
export default async (req) => {
  try {
    const S = getStore({ name: "halwot", consistency: "strong" });
    const url = new URL(req.url);
    const p = url.pathname.replace(/^\/api\/?/, "").replace(/\/$/, "");
    const parts = p.split("/");
    const m = req.method;
    const qs = Object.fromEntries(url.searchParams);
    const cfg = await S.get("config", { type: "json" });
    const role = roleOf(cfg, req.headers.get("x-token"));
    const body = m === "POST" || m === "PUT" ? await req.json().catch(() => ({})) : {};
    const needStaff = () => { if (!role) throw new Err("Please login", 401); };
    const needAdmin = () => { needStaff(); if (role !== "admin") throw new Err("Admin only", 403); };
    const stamp = () => todayStr().replace(/-/g, "");

    /* --- public: status / setup / login --- */
    if (p === "status") return J({ has_password: !!cfg, role, has_pin: role === "admin" ? !!cfg.pin : undefined });

    if (p === "setup" && m === "POST") {
      if (cfg) throw new Err("Password already set", 403);
      const pw = body.password || "";
      if (pw.length < 8) throw new Err("Admin password must be at least 8 characters");
      const fresh = { pw: hash(pw), pin: null, secret: crypto.randomBytes(32).toString("hex") };
      const w = await S.setJSON("config", fresh, { onlyIfNew: true });
      if (w && w.modified === false) throw new Err("Password already set", 403);
      return J({ token: makeToken(fresh, "admin"), role: "admin" });
    }

    if (p === "login" && m === "POST") {
      if (!cfg) throw new Err("Set the admin password first", 403);
      const pw = body.password || "";
      if (check(pw, cfg.pw)) return J({ token: makeToken(cfg, "admin"), role: "admin" });
      if (cfg.pin && check(pw, cfg.pin)) return J({ token: makeToken(cfg, "staff"), role: "staff" });
      await sleep(800); // slows down password guessing
      throw new Err("Wrong password or PIN", 401);
    }

    /* --- everything below needs a login --- */
    needStaff();

    if (p === "password" && m === "POST") {
      needAdmin();
      if (!check(body.old || "", cfg.pw)) throw new Err("Current password is wrong", 401);
      if ((body.new || "").length < 8) throw new Err("New password must be at least 8 characters");
      const next = { ...cfg, pw: hash(body.new), secret: crypto.randomBytes(32).toString("hex") };
      await S.setJSON("config", next);
      return J({ token: makeToken(next, "admin") });
    }
    if (p === "pin" && m === "POST") {
      needAdmin();
      const pin = body.pin || "";
      if (pin && pin.length < 6) throw new Err("Helper PIN must be at least 6 characters (or leave empty to turn it off)");
      if (pin && check(pin, cfg.pw)) throw new Err("PIN must be different from the admin password");
      const next = { ...cfg, pin: pin ? hash(pin) : null, secret: crypto.randomBytes(32).toString("hex") };
      await S.setJSON("config", next); // new secret signs out helpers who used the old PIN
      return J({ token: makeToken(next, "admin"), has_pin: !!pin });
    }

    /* --- sessions --- */
    if (parts[0] === "sessions") {
      if (m === "GET" && parts.length === 1) {
        const doc = await getDoc(S, ...SESSIONS);
        const items = [...doc.items].sort((a, b) => (b.date + b.time).localeCompare(a.date + a.time));
        const att = await Promise.all(items.map((s) => getDoc(S, `att/${s.id}`, {})));
        return J(items.map((s, i) => ({ ...s, present: Object.keys(att[i]).length })));
      }
      needAdmin();
      if (m === "POST" && parts[1] === "generate") {
        if (!validDate(body.start_date)) throw new Err("Invalid start date");
        const weeks = parseInt(body.weeks, 10);
        if (!(weeks >= 1 && weeks <= 104)) throw new Err("Weeks must be 1 to 104");
        const created = await update(S, ...SESSIONS, (doc) => {
          let made = 0;
          for (let i = 0; i < weeks; i++) {
            const d = addDays(body.start_date, 7 * i);
            if (!doc.items.some((s) => s.date === d)) { doc.items.push({ id: doc.next++, date: d, time: body.time || "", title: body.title || "" }); made++; }
          }
          return { value: made };
        });
        return J({ created });
      }
      if (m === "POST") {
        if (!validDate(body.date)) throw new Err("Invalid date");
        const id = await update(S, ...SESSIONS, (doc) => {
          const id = doc.next++;
          doc.items.push({ id, date: body.date, time: body.time || "", title: (body.title || "").trim() });
          return { value: id };
        });
        return J({ id });
      }
      if (m === "PUT") {
        if (!validDate(body.date)) throw new Err("Invalid date");
        const id = Number(parts[1]);
        await update(S, ...SESSIONS, (doc) => {
          const s = doc.items.find((x) => x.id === id);
          if (!s) throw new Err("Session not found", 404);
          Object.assign(s, { date: body.date, time: body.time || "", title: (body.title || "").trim() });
        });
        return J({ ok: true });
      }
      if (m === "DELETE") {
        const id = Number(parts[1]);
        await update(S, ...SESSIONS, (doc) => { doc.items = doc.items.filter((x) => x.id !== id); });
        await S.delete(`att/${id}`);
        return J({ ok: true });
      }
    }

    /* --- students --- */
    if (parts[0] === "students") {
      if (m === "GET") {
        const doc = await getDoc(S, ...STUDENTS);
        const items = [...doc.items].sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: "base" }));
        return J(items.map((s) => (role === "admin" ? s : { ...s, remarks: undefined })));
      }
      needAdmin();
      if (m === "POST" || m === "PUT") {
        const name = (body.name || "").trim();
        if (!name) throw new Err("Name is required");
        const phone = (body.phone || "").trim();
        const age = String(body.age ?? "").trim() === "" ? null : parseInt(body.age, 10);
        if (age !== null && !(age >= 1 && age <= 120)) throw new Err("Age looks wrong");
        const rec = { name, phone, age, remarks: (body.remarks || "").trim() };
        if (m === "POST") {
          const id = await update(S, ...STUDENTS, (doc) => {
            const id = doc.next++;
            doc.items.push({ id, ...rec, created_at: now() });
            return { value: id };
          });
          return J({ id });
        }
        const id = Number(parts[1]);
        await update(S, ...STUDENTS, (doc) => {
          const s = doc.items.find((x) => x.id === id);
          if (!s) throw new Err("Student not found", 404);
          Object.assign(s, rec);
        });
        return J({ ok: true });
      }
      if (m === "DELETE") {
        const id = Number(parts[1]);
        await update(S, ...STUDENTS, (doc) => { doc.items = doc.items.filter((x) => x.id !== id); });
        const sess = await getDoc(S, ...SESSIONS);
        await Promise.all(sess.items.map((s) =>
          update(S, `att/${s.id}`, {}, (a) => { if (!(id in a)) return { skip: true }; delete a[id]; })));
        return J({ ok: true });
      }
    }

    /* --- attendance --- */
    if (parts[0] === "attendance") {
      if (m === "GET") {
        const a = await getDoc(S, `att/${Number(qs.session_id)}`, {});
        return J(Object.entries(a).map(([student_id, ts]) => ({ student_id: Number(student_id), ts })));
      }
      if (m === "POST") { // tick
        const st = Number(body.student_id), se = Number(body.session_id);
        const [studs, sess] = await Promise.all([getDoc(S, ...STUDENTS), getDoc(S, ...SESSIONS)]);
        if (!studs.items.some((x) => x.id === st)) throw new Err("Student not found");
        if (!sess.items.some((x) => x.id === se)) throw new Err("Session not found");
        const out = await update(S, `att/${se}`, {}, (a) => {
          if (a[st]) return { skip: true, value: { already: true, ts: a[st] } };
          const ts = now(); a[st] = ts;
          return { value: { already: false, ts } };
        });
        return J(out);
      }
      if (m === "DELETE") { // undo a tick
        needAdmin();
        const st = Number(qs.student_id), se = Number(qs.session_id);
        await update(S, `att/${se}`, {}, (a) => { if (!(st in a)) return { skip: true }; delete a[st]; });
        return J({ ok: true });
      }
    }

    /* --- search by name or phone --- */
    if (p === "search") {
      const q = (qs.q || "").trim().toLowerCase();
      if (!q) return J([]);
      const dq = digits(q);
      const [studs, sess] = await Promise.all([getDoc(S, ...STUDENTS), getDoc(S, ...SESSIONS)]);
      const found = studs.items
        .filter((s) => s.name.toLowerCase().includes(q) || (dq && digits(s.phone).includes(dq)))
        .sort((a, b) => a.name.localeCompare(b.name)).slice(0, 30);
      if (!found.length) return J([]);
      const sessions = [...sess.items].sort((a, b) => b.date.localeCompare(a.date));
      const att = await Promise.all(sessions.map((s) => getDoc(S, `att/${s.id}`, {})));
      const today = todayStr();
      return J(found.map((s) => {
        let present = 0, held = 0;
        const history = sessions.map((se, i) => {
          const ts = att[i][s.id];
          let status;
          if (ts) { status = "Present"; present++; held++; }
          else if (se.date <= today) { status = "Absent"; held++; }
          else status = "Upcoming";
          return { date: se.date, time: se.time, title: se.title, status, ts: ts || "" };
        });
        const d = { id: s.id, name: s.name, phone: s.phone, age: s.age, present, held, history };
        if (role === "admin") d.remarks = s.remarks;
        return d;
      }));
    }

    /* --- CSV exports (admin) --- */
    if (parts[0] === "export") {
      needAdmin();
      const kind = parts[1];
      const [studs, sess] = await Promise.all([getDoc(S, ...STUDENTS), getDoc(S, ...SESSIONS)]);
      const byName = [...studs.items].sort((a, b) => a.name.localeCompare(b.name));
      if (kind === "students")
        return csvResponse(["Name", "Phone", "Age", "Remarks", "Added"], byName.map((s) => [s.name, s.phone, s.age, s.remarks, s.created_at]), `students_${stamp()}.csv`);
      const sessions = [...sess.items].sort((a, b) => a.date.localeCompare(b.date));
      if (kind === "session") {
        const se = sessions.find((x) => x.id === Number(qs.session_id));
        if (!se) throw new Err("Session not found");
        const a = await getDoc(S, `att/${se.id}`, {});
        return csvResponse(["Name", "Phone", "Age", "Status", "Ticked At"],
          byName.map((s) => [s.name, s.phone, s.age, a[s.id] ? "Present" : "Absent", a[s.id] || ""]), `session_${se.date}.csv`);
      }
      const att = await Promise.all(sessions.map((s) => getDoc(S, `att/${s.id}`, {})));
      if (kind === "log") {
        const sById = Object.fromEntries(studs.items.map((s) => [s.id, s]));
        const rows = [];
        sessions.forEach((se, i) => Object.entries(att[i]).forEach(([id, ts]) => {
          const s = sById[id]; if (s) rows.push([se.date, se.time, se.title, s.name, s.phone, s.age, ts]);
        }));
        rows.sort((a, b) => a[6].localeCompare(b[6]));
        return csvResponse(["Session Date", "Session Time", "Session Title", "Name", "Phone", "Age", "Ticked At (timestamp)"], rows, `attendance_log_${stamp()}.csv`);
      }
      if (kind === "summary") {
        const rows = byName.map((s) => {
          const cells = att.map((a) => a[s.id] || "");
          return [s.name, s.phone, s.age, ...cells, cells.filter(Boolean).length];
        });
        return csvResponse(["Name", "Phone", "Age", ...sessions.map((s) => s.date), "Total Present"], rows, `attendance_grid_${stamp()}.csv`);
      }
    }

    throw new Err("Not found", 404);
  } catch (e) {
    if (e instanceof Err) return J({ error: e.message }, e.code);
    console.error(e);
    return J({ error: "Server error" }, 500);
  }
};
