const json = (data, status = 200, extra = {}) => new Response(JSON.stringify(data), {
  status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...extra }
});
const clean = (v, max = 120) => String(v ?? "").trim().slice(0, max);
const validPhone = v => /^[0-9+()\-\s]{9,18}$/.test(v);
const bloodTypes = new Set(["A+","A-","B+","B-","AB+","AB-","O+","O-"]);
async function hashToken(token) {
  const bytes = new TextEncoder().encode(token);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map(x => x.toString(16).padStart(2,"0")).join("");
}
function b64url(bytes) {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
}
function unb64url(value) {
  const s = value.replace(/-/g,"+").replace(/_/g,"/");
  const binary = atob(s + "=".repeat((4 - s.length % 4) % 4));
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}
async function adminKey(env) {
  if (!env.ADMIN_PASSWORD || String(env.ADMIN_PASSWORD).length < 12) return null;
  return crypto.subtle.importKey("raw", new TextEncoder().encode(env.ADMIN_PASSWORD), {name:"HMAC",hash:"SHA-256"}, false, ["sign","verify"]);
}
async function makeSession(env) {
  const key = await adminKey(env);
  if (!key) return null;
  const payload = new TextEncoder().encode(Date.now()+"."+crypto.randomUUID());
  const sig = await crypto.subtle.sign("HMAC",key,payload);
  return b64url(payload)+"."+b64url(new Uint8Array(sig));
}
async function validSession(request, env) {
  const key = await adminKey(env);
  if (!key) return false;
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\s*)nz_admin=([^;]+)/);
  if (!match) return false;
  try {
    const parts = match[1].split(".");
    if (parts.length !== 2) return false;
    const payload = unb64url(parts[0]);
    const data = new TextDecoder().decode(payload);
    const issued = Number(data.split(".")[0]);
    if (!Number.isFinite(issued) || Date.now()-issued > 8*60*60*1000 || issued > Date.now()+60000) return false;
    return crypto.subtle.verify("HMAC",key,unb64url(parts[1]),payload);
  } catch { return false; }
}
const adminCookie = token => "nz_admin="+token+"; Path=/api/admin; HttpOnly; Secure; SameSite=Strict; Max-Age=28800";
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/migrations/")) return new Response("Not found", { status: 404 });

    if (url.pathname.startsWith("/api/admin/")) {
      if (request.method === "POST" && url.pathname === "/api/admin/login") {
        if (!env.ADMIN_PASSWORD) return json({error:"لم يتم إعداد كلمة مرور المسؤول في Cloudflare."},503);
        let body;
        try { body = await request.json(); } catch { return json({error:"بيانات الدخول غير صالحة."},400); }
        if (clean(body.username,40) !== "zerizer" || String(body.password ?? "") !== String(env.ADMIN_PASSWORD)) {
          return json({error:"اسم المستخدم أو كلمة المرور غير صحيحة."},401);
        }
        const token = await makeSession(env);
        if (!token) return json({error:"كلمة المرور الإدارية يجب أن تكون 12 حرفاً على الأقل."},503);
        return json({ok:true},200,{"set-cookie":adminCookie(token)});
      }
      if (request.method === "POST" && url.pathname === "/api/admin/logout") {
        return json({ok:true},200,{"set-cookie":"nz_admin=; Path=/api/admin; HttpOnly; Secure; SameSite=Strict; Max-Age=0"});
      }
      if (!(await validSession(request,env))) return json({error:"يلزم تسجيل الدخول إلى لوحة الإدارة."},401);
      if (request.method === "GET" && url.pathname === "/api/admin/me") return json({ok:true,username:"zerizer"});
      if (!env.DB) return json({error:"قاعدة البيانات غير متاحة."},503);
      if (request.method === "GET" && url.pathname === "/api/admin/donors") {
        const result = await env.DB.prepare("SELECT id,name,phone,blood,city,available,created_at FROM donors WHERE consent=1 ORDER BY created_at DESC LIMIT 500").all();
        return json({donors:result.results || []});
      }
      const adminDonor = url.pathname.match(/^\/api\/admin\/donors\/([0-9a-f-]{36})$/i);
      if (adminDonor && request.method === "PATCH") {
        let body;
        try { body = await request.json(); } catch { return json({error:"طلب غير صالح."},400); }
        if (typeof body.available !== "boolean") return json({error:"حالة التوفر غير صالحة."},400);
        const result = await env.DB.prepare("UPDATE donors SET available=? WHERE id=? AND consent=1").bind(body.available?1:0,adminDonor[1]).run();
        if (!result.meta?.changes) return json({error:"المتبرع غير موجود."},404);
        return json({ok:true});
      }
      if (adminDonor && request.method === "DELETE") {
        const result = await env.DB.prepare("DELETE FROM donors WHERE id=?").bind(adminDonor[1]).run();
        if (!result.meta?.changes) return json({error:"المتبرع غير موجود."},404);
        return json({ok:true});
      }
      return json({error:"المسار غير موجود."},404);
    }

    if (url.pathname === "/sitemap.xml") {
      const xml = '<?xml version="1.0" encoding="UTF-8"?>\n' +
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' +
        '  <url><loc>https://nase-zerizer.soufienefelfoul.workers.dev/</loc><changefreq>weekly</changefreq><priority>1.0</priority></url>\n' +
        '</urlset>';
      return new Response(xml, { headers: { "content-type": "application/xml; charset=utf-8", "cache-control": "public, max-age=3600" } });
    }
    if (url.pathname === "/robots.txt") {
      const robots = "User-agent: *\\nAllow: /\\nDisallow: /admin.html\\nDisallow: /api/\\nSitemap: https://nase-zerizer.soufienefelfoul.workers.dev/sitemap.xml\\n";
      return new Response(robots, { headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "public, max-age=3600" } });
    }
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
      const hospitalAddress = clean(body.hospital_address, 160);
      const bloodType = clean(body.blood_type, 3);
      if (requesterName.length < 2 || !validPhone(requesterPhone) || hospitalAddress.length < 3 || !bloodTypes.has(bloodType)) {
        return json({ error: "أدخل الاسم واللقب ورقم هاتف صحيحاً وعنوان المستشفى وزمرة الدم المطلوبة." }, 400);
      }
      const row = await env.DB.prepare("SELECT phone FROM donors WHERE id = ? AND consent = 1").bind(contact[1]).first();
      if (!row) return json({ error: "المتبرع غير موجود أو ألغى تسجيله." }, 404);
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