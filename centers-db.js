// منصة center — ملف واحد. Bindings: DB (D1), FILES (R2). Variables: VF_CASH, ADMIN_PHONE, ADMIN_PASS (Secret)
const SQL = [
 'CREATE TABLE IF NOT EXISTS c_users(id INTEGER PRIMARY KEY,role TEXT,name TEXT,phone TEXT UNIQUE,parent TEXT,salt TEXT,hash TEXT,until TEXT)',
 'CREATE TABLE IF NOT EXISTS c_sessions(token TEXT PRIMARY KEY,uid INTEGER,exp INTEGER)',
 'CREATE TABLE IF NOT EXISTS c_links(teacher INTEGER,student INTEGER,ok INTEGER,PRIMARY KEY(teacher,student))',
 'CREATE TABLE IF NOT EXISTS c_att(teacher INTEGER,student INTEGER,day TEXT,present INTEGER,PRIMARY KEY(teacher,student,day))',
 'CREATE TABLE IF NOT EXISTS c_pay(teacher INTEGER,student INTEGER,month TEXT,PRIMARY KEY(teacher,student,month))',
 'CREATE TABLE IF NOT EXISTS c_info(teacher INTEGER PRIMARY KEY,code TEXT UNIQUE,subject TEXT)',
 'CREATE TABLE IF NOT EXISTS c_center(teacher INTEGER PRIMARY KEY,center INTEGER)',
 'CREATE TABLE IF NOT EXISTS c_groups(id INTEGER PRIMARY KEY,teacher INTEGER,name TEXT,days TEXT,time TEXT)',
 'CREATE TABLE IF NOT EXISTS c_members(teacher INTEGER,student INTEGER,grp INTEGER,PRIMARY KEY(teacher,student))',
 'CREATE TABLE IF NOT EXISTS c_plan(uid INTEGER PRIMARY KEY,plan INTEGER)',
 'CREATE TABLE IF NOT EXISTS c_grades(teacher INTEGER PRIMARY KEY,grades TEXT)',
 'CREATE TABLE IF NOT EXISTS c_gcodes(grp INTEGER PRIMARY KEY,code TEXT UNIQUE)',
 'CREATE TABLE IF NOT EXISTS c_files(name TEXT,part INTEGER,data BLOB,PRIMARY KEY(name,part))'
];
const LIMIT = [4, 25, 60, 100000], PDFS = [5, 30, 100, 100000];
const json = (d, s = 200) => Response.json(d, { status: s });
const fail = (m, s = 400) => json({ error: m }, s);
const digits = v => String(v || '').replace(/[٠-٩]/g, c => '٠١٢٣٤٥٦٧٨٩'.indexOf(c)).replace(/\D/g, '');
async function hash(pass, salt) {
  const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveBits']);
  const b = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: new TextEncoder().encode(salt), iterations: 20000 }, k, 256);
  return btoa(String.fromCharCode(...new Uint8Array(b)));
}
async function session(env, uid) {
  const t = crypto.randomUUID();
  await env.DB.prepare('INSERT INTO c_sessions VALUES(?,?,?)').bind(t, uid, Date.now() + 2592e6).run();
  return t;
}
// تخزين الملفات جوه D1 على أجزاء (بديل R2)
const dbFiles = db => ({
  async list({ prefix }) {
    const { results } = await db.prepare('SELECT DISTINCT name FROM c_files WHERE name LIKE ?').bind(prefix + '%').all();
    return { objects: results.map(r => ({ key: r.name })) };
  },
  async get(name) {
    const { results } = await db.prepare('SELECT part FROM c_files WHERE name=? ORDER BY part').bind(name).all();
    if (!results.length) return null;
    let n = 0;
    return { body: new ReadableStream({ async pull(c) {
      const row = await db.prepare('SELECT data FROM c_files WHERE name=? AND part=?').bind(name, n++).first();
      c.enqueue(new Uint8Array(row.data));
      if (n >= results.length) c.close();
    } }) };
  },
  async put(name, data) {
    const q = [db.prepare('DELETE FROM c_files WHERE name=?').bind(name)];
    for (let i = 0; i * 1e6 < data.byteLength; i++) q.push(db.prepare('INSERT INTO c_files VALUES(?,?,?)').bind(name, i, data.slice(i * 1e6, (i + 1) * 1e6)));
    await db.batch(q);
  }
});
let ready;

async function api(req, env, url) {
  if (!ready) { await env.DB.batch(SQL.map(s => env.DB.prepare(s))); ready = true; }
  const path = url.pathname.slice(5), q = url.searchParams;
  const run = (s, ...a) => env.DB.prepare(s).bind(...a).run();
  const all = async (s, ...a) => (await env.DB.prepare(s).bind(...a).all()).results;
  const one = (s, ...a) => env.DB.prepare(s).bind(...a).first();
  const body = req.method === 'POST' && path !== 'upload' ? await req.json().catch(() => ({})) : {};

  if (path === 'register') {
    const phone = digits(body.phone), parent = digits(body.parent), role = ['teacher', 'center'].includes(body.role) ? body.role : 'student';
    const name = String(body.name || '').trim().slice(0, 60), pass = String(body.pass || '');
    if (!name || !/^01\d{9}$/.test(phone) || pass.length < 6) return fail('اكتب الاسم ورقم من 11 رقم وكلمة سر 6 حروف على الأقل');
    if (role === 'student' && !/^01\d{9}$/.test(parent)) return fail('رقم ولي الأمر لازم يكون 11 رقم');
    if (await one('SELECT id FROM c_users WHERE phone=?', phone)) return fail('الرقم مسجل قبل كده');
    const salt = crypto.randomUUID();
    const r = await run('INSERT INTO c_users(role,name,phone,parent,salt,hash) VALUES(?,?,?,?,?,?)', role, name, phone, parent, salt, await hash(pass, salt));
    if (role === 'teacher') await run('INSERT INTO c_info VALUES(?,?,?)', r.meta.last_row_id, crypto.randomUUID().slice(0, 8), String(body.subject || '').slice(0, 40));
    return json({ token: await session(env, r.meta.last_row_id) });
  }
  if (path === 'login') {
    const phone = digits(body.phone), pass = String(body.pass || '');
    const u = await one('SELECT * FROM c_users WHERE phone=?', phone);
    if (!u || u.hash !== await hash(pass, u.salt)) return fail('الرقم أو كلمة السر غلط');
    return json({ token: await session(env, u.id) });
  }

  const s = await one('SELECT uid FROM c_sessions WHERE token=? AND exp>?', req.headers.get('x-token') || '', Date.now());
  if (!s) return fail('سجل الدخول', 401);
  const u = await one('SELECT id,role,name,phone,until FROM c_users WHERE id=?', s.uid);
  if (!u) return fail('سجل الدخول', 401);
  const today = new Date().toISOString().slice(0, 10);
  let level = 0;
  if (u.until >= today) level = (await one('SELECT plan FROM c_plan WHERE uid=?', u.id))?.plan || 1;
  if (u.role === 'teacher') {
    const c = await one('SELECT p.plan FROM c_center c JOIN c_users o ON o.id=c.center LEFT JOIN c_plan p ON p.uid=o.id WHERE c.teacher=? AND o.until>=?', u.id, today);
    if (c) level = Math.max(level, c.plan || 1);
  }
  if (path === 'me' && u.role === 'teacher') {
    await run("INSERT OR IGNORE INTO c_info VALUES(?,?,'')", u.id, crypto.randomUUID().slice(0, 8));
    Object.assign(u, await one('SELECT code,subject FROM c_info WHERE teacher=?', u.id));
    u.grades = (await one('SELECT grades FROM c_grades WHERE teacher=?', u.id))?.grades || '';
  }
  if (path === 'me') return json({ ...u, level, limit: LIMIT[level], cash: env.VF_CASH || '01007968078', instapay: env.INSTAPAY || '' });

  // الملفات: المدرس أو طالب مقبول عنده
  const canRead = async t => (u.role === 'teacher' && t === u.id) || !!await one('SELECT 1 x FROM c_links WHERE teacher=? AND student=? AND ok=1', t, u.id);
  if (!env.FILES) env = { ...env, FILES: dbFiles(env.DB) };
  const inGroup = async (t, k) => {
    const g = k.match(/^t\d+\/g(\d+)\//);
    return !g || (u.role === 'teacher' && t === u.id) || !!await one('SELECT 1 x FROM c_members WHERE teacher=? AND student=? AND grp=?', t, u.id, Number(g[1]));
  };
  if (path === 'files') {
    const t = Number(q.get('t') || u.id);
    if (!await canRead(t)) return fail('غير مسموح', 403);
    const keys = [];
    for (const o of (await env.FILES.list({ prefix: 't' + t + '/' })).objects) if (await inGroup(t, o.key)) keys.push(o.key);
    return json(keys);
  }
  if (path === 'file') {
    const k = q.get('k') || '', m = k.match(/^t(\d+)\//);
    if (!m || !await canRead(Number(m[1])) || !await inGroup(Number(m[1]), k)) return fail('غير مسموح', 403);
    const o = await env.FILES.get(k);
    return o ? new Response(o.body, { headers: { 'content-type': 'application/pdf' } }) : fail('الملف مش موجود', 404);
  }

  if (u.role === 'student') {
    if (path === 'joincode') {
      const g = await one('SELECT g.id,g.teacher FROM c_gcodes c JOIN c_groups g ON g.id=c.grp WHERE c.code=?', String(body.code || '').trim().toUpperCase());
      if (!g) return fail('كود المجموعة غلط');
      const rows = await all('SELECT p.plan FROM c_users o LEFT JOIN c_plan p ON p.uid=o.id WHERE o.until>=? AND (o.id=? OR o.id IN (SELECT center FROM c_center WHERE teacher=?))', today, g.teacher, g.teacher);
      const max = LIMIT[Math.max(0, ...rows.map(r => r.plan || 1))];
      if ((await one('SELECT COUNT(*) n FROM c_members WHERE teacher=? AND grp=? AND student<>?', g.teacher, g.id, u.id)).n >= max) return fail('المجموعة كاملة، كلم المدرس');
      await run('INSERT OR REPLACE INTO c_links VALUES(?,?,1)', g.teacher, u.id);
      await run('INSERT OR REPLACE INTO c_members VALUES(?,?,?)', g.teacher, u.id, g.id);
      return json({ ok: 1 });
    }
    if (path === 'join') {
      const t = await one("SELECT id FROM c_users WHERE phone=? AND role='teacher'", digits(body.phone));
      if (!t) return fail('مفيش مدرس بالرقم ده');
      await run('INSERT OR IGNORE INTO c_links VALUES(?,?,0)', t.id, u.id);
      return json({ ok: 1 });
    }
    if (path === 'mine') return json(await all("SELECT u.id,u.name,l.ok,i.subject,g.name grp,g.days,g.time,(SELECT COUNT(*) FROM c_att x WHERE x.teacher=u.id AND x.student=l.student) total,(SELECT COUNT(*) FROM c_att x WHERE x.teacher=u.id AND x.student=l.student AND present=1) came,(SELECT group_concat(day,'، ') FROM c_att x WHERE x.teacher=u.id AND x.student=l.student AND present=0) absent FROM c_links l JOIN c_users u ON u.id=l.teacher LEFT JOIN c_info i ON i.teacher=u.id LEFT JOIN c_members m ON m.teacher=u.id AND m.student=l.student LEFT JOIN c_groups g ON g.id=m.grp WHERE l.student=?", u.id));
  }

  if (u.role === 'center') {
    if (path === 'center') return json(await all('SELECT u.id,u.name,i.subject,(SELECT COUNT(*) FROM c_links l WHERE l.teacher=u.id AND ok=1) n FROM c_center c JOIN c_users u ON u.id=c.teacher LEFT JOIN c_info i ON i.teacher=u.id WHERE c.center=?', u.id));
    if (path === 'addteacher') {
      const t = await one('SELECT teacher FROM c_info WHERE code=?', String(body.code || '').trim());
      if (!t) return fail('الكود غلط');
      const r = await run('INSERT OR IGNORE INTO c_center VALUES(?,?)', t.teacher, u.id);
      return r.meta.changes ? json({ ok: 1 }) : fail('المدرس مربوط بسنتر قبل كده');
    }
    if (path === 'addstudent') {
      if (!await one('SELECT 1 x FROM c_center WHERE teacher=? AND center=?', body.teacher, u.id)) return fail('غير مسموح', 403);
      const st = await one("SELECT id FROM c_users WHERE phone=? AND role='student'", digits(body.phone));
      if (!st) return fail('الطالب لازم يعمل حساب الأول');
      await run('INSERT OR REPLACE INTO c_links VALUES(?,?,1)', body.teacher, st.id);
      return json({ ok: 1 });
    }
  }

  if (u.role !== 'teacher') return fail('غير مسموح', 403);
  const mine = async id => !!await one('SELECT 1 x FROM c_links WHERE teacher=? AND student=? AND ok=1', u.id, id);
  if (path === 'subject') { await run('UPDATE c_info SET subject=? WHERE teacher=?', String(body.subject || '').slice(0, 40), u.id);
    await run('INSERT OR REPLACE INTO c_grades VALUES(?,?)', u.id, String(body.grades || '').slice(0, 200)); return json({ ok: 1 }); }
  if (path === 'group') {
    const name = String(body.name || '').trim().slice(0, 40);
    if (!name || !body.days) return fail('اكتب اسم المجموعة واختار الأيام');
    const r = await run('INSERT INTO c_groups(teacher,name,days,time) VALUES(?,?,?,?)', u.id, name, String(body.days).slice(0, 80), String(body.time || '').slice(0, 5));
    return json({ id: r.meta.last_row_id });
  }
  if (path === 'member') {
    if (!await mine(body.id) || (body.group && !await one('SELECT 1 x FROM c_groups WHERE id=? AND teacher=?', body.group, u.id))) return fail('غير مسموح', 403);
    if (body.group && (await one('SELECT COUNT(*) n FROM c_members WHERE teacher=? AND grp=? AND student<>?', u.id, body.group, body.id)).n >= LIMIT[level]) return fail('المجموعة وصلت لحد باقتك. رقّي الباقة من حسابي');
    await run('INSERT OR REPLACE INTO c_members VALUES(?,?,?)', u.id, body.id, body.group || 0);
    return json({ ok: 1 });
  }
  if (path === 'add') {
    const st = await one("SELECT id FROM c_users WHERE phone=? AND role='student'", digits(body.phone));
    if (!st) return fail('الطالب لازم يعمل حساب طالب الأول');
    if (!await one('SELECT 1 x FROM c_groups WHERE id=? AND teacher=?', body.group, u.id)) return fail('اختار المجموعة');
    if ((await one('SELECT COUNT(*) n FROM c_members WHERE teacher=? AND grp=? AND student<>?', u.id, body.group, st.id)).n >= LIMIT[level]) return fail('المجموعة وصلت لحد باقتك');
    await run('INSERT OR REPLACE INTO c_links VALUES(?,?,1)', u.id, st.id);
    await run('INSERT OR REPLACE INTO c_members VALUES(?,?,?)', u.id, st.id, body.group);
    return json({ ok: 1 });
  }
  if (path === 'board') {
    const day = q.get('day') || today;
    for (const g of await all('SELECT id FROM c_groups WHERE teacher=? AND id NOT IN (SELECT grp FROM c_gcodes)', u.id)) await run('INSERT OR IGNORE INTO c_gcodes VALUES(?,?)', g.id, crypto.randomUUID().slice(0, 6).toUpperCase());
    return json({
      students: await all('SELECT u.id,u.name,u.parent,l.ok,a.present,(SELECT grp FROM c_members m WHERE m.teacher=l.teacher AND m.student=u.id) grp,(SELECT COUNT(*) FROM c_att x WHERE x.teacher=l.teacher AND x.student=u.id AND present=1) came,(SELECT COUNT(*) FROM c_att x WHERE x.teacher=l.teacher AND x.student=u.id) total FROM c_links l JOIN c_users u ON u.id=l.student LEFT JOIN c_att a ON a.teacher=l.teacher AND a.student=u.id AND a.day=? WHERE l.teacher=? ORDER BY u.name', day, u.id),
      groups: await all('SELECT id,name,days,time,code FROM c_groups g LEFT JOIN c_gcodes c ON c.grp=g.id WHERE teacher=?', u.id),
      pay: await all('SELECT student,month FROM c_pay WHERE teacher=?', u.id)
    });
  }
  if (path === 'accept') { await run('UPDATE c_links SET ok=1 WHERE teacher=? AND student=?', u.id, body.id); return json({ ok: 1 }); }
  if (path === 'attend') {
    if (!/^\d{4}-\d\d-\d\d$/.test(body.day)) return fail('اختار اليوم');
    for (const r of body.list || []) if (await mine(r.id) && await one('SELECT 1 x FROM c_members WHERE teacher=? AND student=? AND grp>0', u.id, r.id)) await run('INSERT OR REPLACE INTO c_att VALUES(?,?,?,?)', u.id, r.id, body.day, r.present ? 1 : 0);
    return json({ ok: 1 });
  }
  if (path === 'pay') {
    if (!await mine(body.id) || !/^\d{4}-\d\d$/.test(body.month)) return fail('غير مسموح', 403);
    await run(body.paid ? 'INSERT OR IGNORE INTO c_pay VALUES(?,?,?)' : 'DELETE FROM c_pay WHERE teacher=? AND student=? AND month=?', u.id, body.id, body.month);
    return json({ ok: 1 });
  }
  if (path === 'upload') {
    const data = await req.arrayBuffer(), name = (q.get('name') || 'file.pdf').replace(/[\/\\]/g, '_').slice(-80);
    if (data.byteLength > 4e6 || new TextDecoder().decode(data.slice(0, 4)) !== '%PDF') return fail('PDF بس، وأقل من 4 ميجا');
    const g = Number(q.get('group'));
    if (!await one('SELECT 1 x FROM c_groups WHERE id=? AND teacher=?', g, u.id)) return fail('اختار المجموعة الأول');
    const key = 't' + u.id + '/g' + g + '/' + name;
    const old = (await env.FILES.list({ prefix: 't' + u.id + '/' })).objects.map(o => o.key);
    if (!old.includes(key) && old.length >= PDFS[level]) return fail('وصلت لحد ملفات باقتك');
    await env.FILES.put(key, data);
    return json({ ok: 1 });
  }
  return fail('غير موجود', 404);
}

const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-headers': 'x-token,content-type', 'access-control-allow-methods': 'GET,POST,OPTIONS' };

// لوحة المسؤول فقط. Bindings: DB (نفس قاعدة المنصة). Variables: ADMIN_PHONE, ADMIN_PASS (Secret)
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => '&#' + c.charCodeAt(0) + ';');
const page = body => new Response(`<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>لوحة المسؤول</title>
<style>body{font:16px sans-serif;max-width:600px;margin:auto;padding:14px;background:#f6faf7;color:#14261d}input,button{font:inherit;width:100%;box-sizing:border-box;padding:10px;margin:4px 0;border:1px solid #9db8a9;border-radius:6px}button{background:#14513a;color:#fff}.r{border-bottom:1px solid #bcd3c5;padding:10px 0}</style>${body}`, { headers: { 'content-type': 'text/html;charset=utf-8', 'cache-control': 'no-store' } });

async function admin(req, env) {
    const want = env.ADMIN_PASS && 'Basic ' + btoa(env.ADMIN_PHONE + ':' + env.ADMIN_PASS);
    if (!want || req.headers.get('authorization') !== want)
      return new Response('غير مسموح', { status: 401, headers: { 'www-authenticate': 'Basic realm="admin"', 'content-type': 'text/plain;charset=utf-8' } });
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS c_users(id INTEGER PRIMARY KEY,role TEXT,name TEXT,phone TEXT UNIQUE,parent TEXT,salt TEXT,hash TEXT,until TEXT)').run();
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS c_links(teacher INTEGER,student INTEGER,ok INTEGER,PRIMARY KEY(teacher,student))').run();
    const url = new URL(req.url), today = new Date().toISOString().slice(0, 10);
    await env.DB.prepare('CREATE TABLE IF NOT EXISTS c_plan(uid INTEGER PRIMARY KEY,plan INTEGER)').run();
  let msg = '';
    if (req.method === 'POST') {
      if (req.headers.get('origin') !== url.origin) return new Response('غير مسموح', { status: 403 });
      const f = await req.formData(), n = Math.floor(Number(f.get('months')));
      const phone = String(f.get('phone')).replace(/[٠-٩]/g, c => '٠١٢٣٤٥٦٧٨٩'.indexOf(c)).replace(/\D/g, '');
      const t = await env.DB.prepare("SELECT id,name,until FROM c_users WHERE phone=? AND role IN ('teacher','center')").bind(phone).first();
      if (t && f.get('cancel')) {
        await env.DB.prepare('UPDATE c_users SET until=NULL WHERE id=?').bind(t.id).run();
        msg = 'اتلغى اشتراك ' + t.name;
      }
      else if (!t || !(n >= 1 && n <= 12)) msg = 'مفيش حساب بالرقم ده أو عدد الشهور غلط';
      else {
        const d = new Date(t.until > today ? t.until : today);
        d.setUTCMonth(d.getUTCMonth() + n);
        const until = d.toISOString().slice(0, 10);
        await env.DB.prepare('UPDATE c_users SET until=? WHERE id=?').bind(until, t.id).run();
        const plan = Math.min(3, Math.max(1, Number(f.get('plan')) || 1));
        await env.DB.prepare('INSERT OR REPLACE INTO c_plan VALUES(?,?)').bind(t.id, plan).run();
        msg = 'اتفعل ' + t.name + ' لحد ' + until;
      }
    }
    const { results } = await env.DB.prepare("SELECT role,name,phone,until,(SELECT plan FROM c_plan p WHERE p.uid=u.id) plan,(SELECT COUNT(*) FROM c_links l WHERE l.teacher=u.id AND ok=1) n FROM c_users u WHERE role IN ('teacher','center') ORDER BY role DESC,id DESC").all();
    return page(`<h2>تفعيل اشتراك</h2><p><b>${esc(msg)}</b></p>
<form method="post"><input name="phone" type="tel" placeholder="رقم الحساب" required><select name="plan"><option value="1">فضية</option><option value="2">ذهبية</option><option value="3">ماسية</option></select><input name="months" type="number" min="1" max="12" placeholder="عدد الشهور" required><button>فعّل</button></form>
<h2>الحسابات (${results.length})</h2>` + results.map(t => `<div class="r"><b>${esc(t.name)}</b> ${esc(t.phone)}<br>${({ teacher: 'مدرس', center: 'سنتر', student: 'طالب' })[t.role]}${t.role === 'teacher' ? '، طلاب: ' + t.n : ''}، الاشتراك لحد: ${esc(t.until || 'مش مفعل')}، الباقة: ${t.until >= today ? ['مجانية', 'فضية', 'ذهبية', 'ماسية'][t.plan || 1] : 'مجانية'}
<form method="post"><input type="hidden" name="phone" value="${esc(t.phone)}"><select name="plan"><option value="1">فضية</option><option value="2">ذهبية</option><option value="3">ماسية</option></select><button name="months" value="1">اشترك شهر</button><button name="months" value="3">3 شهور</button><button name="months" value="11">سنة دراسية (11 شهر)</button></form>
<details><summary>إلغاء الاشتراك</summary><form method="post"><input type="hidden" name="phone" value="${esc(t.phone)}"><button name="cancel" value="1">أكد الإلغاء</button></form></details></div>`).join(''));
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });
    if (!url.pathname.startsWith('/api/')) return admin(req, env);
    const r = await api(req, env, url).catch(e => (console.error(e), fail('حصل خطأ في السيرفر', 500)));
    const res = new Response(r.body, r);
    for (const [k, v] of Object.entries(CORS)) res.headers.set(k, v);
    return res;
  }
};
