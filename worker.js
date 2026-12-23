const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
});
const clean = (v, max = 120) => String(v ?? "").trim().slice(0, max);
const validPhone = v => /^[0-9+()\-\s]{9,18}$/.test(v);
const bloodTypes = new Set(["A+","A-","B+","B-","AB+","AB-","O+","O-"]);
async function hashToken(token) {
  const bytes = new TextEncoder().encode(token);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map(x => x.toString(16).padStart(2,"0")).join("");
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/migrations/")) return new Response("Not found", { status: 404 });
    if (!url.pathname.startsWith("/api/")) return env.ASSETS.fetch(request);
    if (!env.DB) return json({ error: "قاعدة البيانات غير مربوطة بعد." }, 503);
    if (request.method === "GET" && url.pathname === "/api/donors") {
      const blood = clean(url.searchParams.get("blood"), 3);
      const city = clean(url.searchParams.get("city"), 80);
      let query = "SELECT id, name, blood, city, available, created_at FROM donors WHERE consent = 1";
      const args = [];
      if (blood && bloodTypes.has(blood)) { query += " AND blood = ?"; args.push(blood); }
      if (city) { query += " AND city LIKE ?"; args.push("%" + city + "%"); }
      query += " ORDER BY available DESC, created_at DESC LIMIT 100";
      const result = await env.DB.prepare(query).bind(...args).all();
      return json({ donors: result.results || [] });
    }
    if (request.method === "POST" && url.pathname === "/api/donors") {
      let body;
      try { body = await request.json(); } catch { return json({ error: "بيانات غير صالحة." }, 400); }
      const name = clean(body.name, 80), phone = clean(body.phone, 18);
      const blood = clean(body.blood, 3), city = clean(body.city, 80);
      const available = body.available === true ? 1 : 0;
      if (name.length < 2 || !validPhone(phone) || !bloodTypes.has(blood) || city.length < 2 || body.consent !== true) {
        return json({ error: "يرجى إكمال المعلومات والموافقة على حفظها." }, 400);
      }
      const id = crypto.randomUUID();
      const token = crypto.randomUUID() + crypto.randomUUID();
      const tokenHash = await hashToken(token);
      await env.DB.prepare("INSERT INTO donors (id,name,phone,blood,city,available,consent,delete_token_hash,created_at) VALUES (?,?,?,?,?,?,1,?,?)")
        .bind(id,name,phone,blood,city,available,tokenHash,new Date().toISOString()).run();
      return json({ ok: true, id, management_token: token }, 201);
    }
    const contact = url.pathname.match(/^\/api\/donors\/([0-9a-f-]{36})\/contact$/i);
    if (request.method === "POST" && contact) {
      let body;
      try { body = await request.json(); } catch { return json({ error: "يرجى إدخال معلومات طالب التبرع." }, 400); }
      const requesterName = clean(body.requester_name, 80);
      const requesterPhone = clean(body.requester_phone, 18);
      const reason = clean(body.reason, 300);
      if (requesterName.length < 2 || !validPhone(requesterPhone) || reason.length < 10) {
        return json({ error: "أدخل اسمك ورقم هاتف صحيحاً وسبب التواصل (10 أحرف على الأقل)." }, 400);
      }
      const row = await env.DB.prepare("SELECT phone FROM donors WHERE id = ? AND consent = 1").bind(contact[1]).first();
      if (!row) return json({ error: "المتبرع غير موجود أو ألغى تسجيله." }, 404);
      await env.DB.prepare("INSERT INTO contact_requests (id, donor_id, requester_name, requester_phone, reason, created_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(crypto.randomUUID(), contact[1], requesterName, requesterPhone, reason, new Date().toISOString()).run();
      return json({ phone: row.phone });
    }
    const remove = url.pathname.match(/^\/api\/donors\/([0-9a-f-]{36})$/i);
    if (request.method === "DELETE" && remove) {
      let body;
      try { body = await request.json(); } catch { return json({ error: "رمز الإدارة مطلوب." }, 400); }
      const token = clean(body.management_token, 100);
      if (token.length < 30) return json({ error: "رمز الإدارة غير صحيح." }, 403);
      const digest = await hashToken(token);
      const result = await env.DB.prepare("DELETE FROM donors WHERE id = ? AND delete_token_hash = ?").bind(remove[1], digest).run();
      if (!result.meta?.changes) return json({ error: "تعذر إلغاء التسجيل؛ تحقق من رمز الإدارة." }, 403);
      return json({ ok: true });
    }
    return json({ error: "المسار غير موجود." }, 404);
  }
};