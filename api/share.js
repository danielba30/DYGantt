const crypto = require("crypto");
const { checkPassword, wait } = require("./_auth");

const ID_RE = /^[a-z0-9]{6,20}$/;
const TOKEN_RE = /^[a-f0-9]{32,64}$/;
const MAX_BYTES = 400 * 1024;
const pathOf = id => `shares/${id}.json`;
const sha = s => crypto.createHash("sha256").update(s).digest("hex");

function newId() {
  // 8 תווים אקראיים (a-z0-9) — קשה לניחוש
  const bytes = crypto.randomBytes(8);
  let s = "";
  for (const b of bytes) s += "abcdefghijklmnopqrstuvwxyz0123456789"[b % 36];
  return s;
}

/** קורא שיתוף קיים מהאחסון; מחזיר את האובייקט או null אם אינו קיים */
async function readShare(blob, id) {
  try {
    const r = await blob.get(pathOf(id), { access: "private", useCache: false });
    if (!r || r.statusCode !== 200 || !r.stream) return null;
    return JSON.parse(await new Response(r.stream).text());
  } catch (e) {
    return null;
  }
}

/** האם הבקשה מורשית לשנות/למחוק שיתוף קיים: מפתח העריכה של הקישור, או סיסמת העריכה של הבעלים */
function authorized(existing, body) {
  if (checkPassword(body.password) === true) return true;
  const token = typeof body.token === "string" ? body.token : "";
  if (!existing || !existing.tokenHash || !TOKEN_RE.test(token)) return false;
  const a = Buffer.from(sha(token));
  const b = Buffer.from(String(existing.tokenHash));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  const blob = await import("@vercel/blob");

  /* ---- קריאה: פתוחה לכל מי שיש לו את המזהה (בלי חשיפת טביעת המפתח) ---- */
  if (req.method === "GET") {
    const id = String((req.query || {}).id || "");
    if (!ID_RE.test(id)) return res.status(400).json({ error: "bad_id" });
    const obj = await readShare(blob, id);
    if (!obj) return res.status(404).json({ error: "not_found" });
    delete obj.tokenHash;
    return res.status(200).json(obj);
  }

  if (req.method === "POST" || req.method === "DELETE") {
    const body = req.body || {};

    if (req.method === "DELETE") {
      const id = String(body.id || "");
      if (!ID_RE.test(id)) return res.status(400).json({ error: "bad_id" });
      const existing = await readShare(blob, id);
      if (existing && !authorized(existing, body)) { await wait(500); return res.status(401).json({ error: "forbidden" }); }
      try { await blob.del(pathOf(id)); } catch (e) { /* כבר לא קיים */ }
      return res.status(200).json({ ok: true });
    }

    const data = body.data;
    if (!data || !Array.isArray(data.tasks)) return res.status(400).json({ error: "bad_data" });

    /* יצירה: פתוחה. כל קישור חדש מקבל מפתח עריכה סודי שמוחזר פעם אחת, ורק טביעת האצבע שלו נשמרת.
       עדכון: חייב את המפתח הזה (או את סיסמת העריכה). */
    let id = body.id ? String(body.id) : "";
    if (id && !ID_RE.test(id)) return res.status(400).json({ error: "bad_id" });
    const existing = id ? await readShare(blob, id) : null;

    let token = null, tokenHash;
    if (existing) {
      if (!authorized(existing, body)) { await wait(500); return res.status(401).json({ error: "forbidden" }); }
      tokenHash = existing.tokenHash;                       // נשמר כמו שהוא
    } else {
      id = newId();                                         // חדש (או שהקישור הקודם נמחק)
      token = crypto.randomBytes(16).toString("hex");
      tokenHash = sha(token);
    }

    const payload = JSON.stringify({ v: 1, app: "mini-gantt", at: new Date().toISOString(), tokenHash, data });
    if (Buffer.byteLength(payload) > MAX_BYTES) return res.status(413).json({ error: "too_large" });

    await blob.put(pathOf(id), payload, {
      access: "private",
      contentType: "application/json",
      addRandomSuffix: false,
      allowOverwrite: true
    });
    return res.status(200).json(token ? { id, token } : { id });
  }

  res.setHeader("Allow", "GET, POST, DELETE");
  return res.status(405).json({ error: "method_not_allowed" });
};
