const PLANS={free:{g:4,s:20},basic:{g:15,s:100},pro:{g:40,s:400},max:{g:1e9,s:1e9}};
const enc=new TextEncoder();
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b)));
const ub64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const J=(o,s=200)=>new Response(JSON.stringify(o),{status:s,headers:{'content-type':'application/json'}});
const fail=(m,s=400)=>{throw Object.assign(new Error(m),{status:s})};
const id=()=>crypto.randomUUID();
const mon=()=>new Date().toISOString().slice(0,7);
async function hash(pw,salt){const k=await crypto.subtle.importKey('raw',enc.encode(pw),'PBKDF2',false,['deriveBits']);return b64(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:ub64(salt),iterations:100000},k,256))}
async function sign(d,sec){const k=await crypto.subtle.importKey('raw',enc.encode(sec),{name:'HMAC',hash:'SHA-256'},false,['sign']);return b64(await crypto.subtle.sign('HMAC',k,enc.encode(d)))}
const mkToken=async(u,env)=>{const p=u+'.'+(Date.now()+30*864e5);return p+'.'+await sign(p,env.SECRET)};
async function readToken(t,env){const [u,e,s]=(t||'').split('.');if(!s||+e<Date.now()||s!==await sign(u+'.'+e,env.SECRET))return null;return u}

export default{async fetch(req,env){
 const url=new URL(req.url);
 if(!url.pathname.startsWith('/api/'))return env.ASSETS.fetch(req);
 try{return await api(req,env,url)}catch(e){return J({error:e.message||'خطأ'},e.status||500)}
}};

async function api(req,env,url){
 const db=env.DB,p=url.pathname.slice(5),m=req.method;
 const q=(s,...a)=>db.prepare(s).bind(...a),all=async(s,...a)=>(await q(s,...a).all()).results,one=(s,...a)=>q(s,...a).first();
 const isJson=m==='POST'&&p!=='files';
 const body=isJson?await req.json().catch(()=>({})):{};

 if(p==='signup'&&m==='POST'){
  const {role,name,phone,password,code,year,subject,parent_phone}=body;
  if(!name||!phone||!password||password.length<6||!['center','teacher','student'].includes(role))fail('البيانات ناقصة. الباسورد 6 حروف على الأقل.');
  if(await one('SELECT 1 FROM users WHERE phone=?',phone))fail('الرقم ده مسجل قبل كده.',409);
  let t=null;
  if(role==='teacher'&&code){t=await one('SELECT * FROM teachers WHERE code=? AND user_id IS NULL',String(code).trim().toUpperCase());if(!t)fail('الكود غلط أو مستخدم قبل كده.')}
  const uid=id(),salt=b64(crypto.getRandomValues(new Uint8Array(16)));
  const st=[q('INSERT INTO users(id,role,name,phone,salt,hash,year,parent_phone) VALUES(?,?,?,?,?,?,?,?)',uid,role,name,phone,salt,await hash(password,salt),year||null,parent_phone||null)];
  const rc=()=>crypto.randomUUID().slice(0,6).toUpperCase();
  if(role==='teacher')st.push(t?q('UPDATE teachers SET user_id=?,join_code=? WHERE id=?',uid,rc(),t.id):q('INSERT INTO teachers(id,user_id,name,subject,code,join_code) VALUES(?,?,?,?,?,?)',id(),uid,name,subject||'',rc(),rc()));
  await db.batch(st);
  return J({token:await mkToken(uid,env)});
 }
 if(p==='login'&&m==='POST'){
  const u=await one('SELECT * FROM users WHERE phone=?',body.phone);
  if(!u||u.hash!==await hash(body.password||'',u.salt))fail('الرقم أو الباسورد غلط.',401);
  return J({token:await mkToken(u.id,env)});
 }

 const uid=await readToken((req.headers.get('authorization')||'').slice(7),env);
 const planOf=async o=>{const r=await one('SELECT plan,plan_until FROM users WHERE id=?',o);return r.plan!=='free'&&(r.plan_until||0)<Date.now()?'free':r.plan};
 const U=uid&&await one('SELECT id,role,name,plan,year,phone FROM users WHERE id=?',uid);
 if(!U)fail('سجّل دخول الأول.',401);
 U.plan=await planOf(U.id);
 const ADM=!!env.ADMIN_PHONE&&U.phone===env.ADMIN_PHONE;
 const need=r=>{if(U.role!==r)fail('غير مسموح.',403)};
 const TR=U.role==='teacher'?await one('SELECT * FROM teachers WHERE user_id=?',U.id):null;
 const O=U.role==='center'?U.id:TR&&(TR.center_id||U.id);
 const planKey=async()=>U.role==='student'?null:await planOf(O);
 const usage=async o=>({
  s:(await one('SELECT COUNT(DISTINCT e.student_id) n FROM enrollments e JOIN teachers t ON t.id=e.teacher_id WHERE COALESCE(t.center_id,t.user_id)=?',o)).n,
  g:(await one('SELECT COALESCE(MAX(c),0) n FROM (SELECT COUNT(*) c FROM enrollments e JOIN teachers t ON t.id=e.teacher_id JOIN users u ON u.id=e.student_id WHERE COALESCE(t.center_id,t.user_id)=? GROUP BY e.teacher_id,u.year)',o)).n});
 const canPay=async tid=>{const t=await one('SELECT * FROM teachers WHERE id=?',tid);if(!t||!(U.role==='teacher'&&t.id===TR?.id||U.role==='center'&&t.center_id===U.id))fail('غير مسموح.',403);return t};

 const admit=async(t,st)=>{const pl=PLANS[await planOf(t.center_id||t.user_id)],o=t.center_id||t.user_id;
  const c=(await one('SELECT COUNT(*) n FROM enrollments e JOIN users u ON u.id=e.student_id WHERE e.teacher_id=? AND u.year IS ?',t.id,st.year)).n;
  if(c>=pl.g)fail('وصلت لأقصى عدد طلاب في صف '+(st.year||'')+' في باقتك.',402);
  if(!await one('SELECT 1 FROM enrollments e JOIN teachers x ON x.id=e.teacher_id WHERE e.student_id=? AND COALESCE(x.center_id,x.user_id)=?',st.id,o)&&(await usage(o)).s>=pl.s)fail('وصلت لحد باقتك في إجمالي الطلاب.',402);
  await db.batch([q('INSERT OR IGNORE INTO enrollments(student_id,teacher_id) VALUES(?,?)',st.id,t.id),q('DELETE FROM join_requests WHERE student_id=? AND teacher_id=?',st.id,t.id)])};
 if(p==='me')return J({...U,admin:ADM,pay:env.PAY_NUMBER,pending:(await one("SELECT plan FROM payreqs WHERE user_id=? AND status='pending'",U.id))?.plan||null});

 if(p==='center'){need('center');
  const T=await all('SELECT id,name,subject,code,user_id FROM teachers WHERE center_id=?',U.id);
  const S=await all('SELECT DISTINCT u.id,u.name,u.year FROM users u JOIN enrollments e ON e.student_id=u.id JOIN teachers t ON t.id=e.teacher_id WHERE t.center_id=?',U.id);
  const E=await all('SELECT e.student_id sid,t.id tid,t.name tname,COALESCE(p.paid,0) paid FROM enrollments e JOIN teachers t ON t.id=e.teacher_id LEFT JOIN payments p ON p.teacher_id=t.id AND p.student_id=e.student_id AND p.month=? WHERE t.center_id=?',mon(),U.id);
  return J({plan:U.plan,usage:await usage(U.id),teachers:T,students:S.map(s=>({...s,enr:E.filter(e=>e.sid===s.id)}))});
 }
 if(p==='teachers'&&m==='POST'){need('center');
  if(!body.name)fail('اكتب اسم المدرس.');
  await q('INSERT INTO teachers(id,center_id,name,subject,code) VALUES(?,?,?,?,?)',id(),U.id,body.name,body.subject||'',crypto.randomUUID().slice(0,6).toUpperCase()).run();
  return J({ok:1});
 }
 if(p==='teachers/link'&&m==='POST'){need('center');
  const c=String(body.code||'').trim().toUpperCase();if(!c)fail('اكتب كود المدرس.');
  const t=await one('SELECT * FROM teachers WHERE code=? AND user_id IS NOT NULL',c);
  if(!t)fail('الكود غلط أو المدرس لسه مسجّلش حساب.',404);
  if(t.center_id===U.id)fail('المدرس ده مرتبط بالسنتر بالفعل.');
  if(t.center_id)fail('المدرس ده تابع لسنتر تاني.',409);
  await q('UPDATE teachers SET center_id=? WHERE id=?',U.id,t.id).run();return J({ok:1});
 }
 if(p.startsWith('teachers/')&&m==='DELETE'){need('center');const tid=p.slice(9);
  const t=await one('SELECT id,user_id FROM teachers WHERE id=? AND center_id=?',tid,U.id);
  if(!t)fail('غير موجود.',404);
  if(t.user_id)await q('UPDATE teachers SET center_id=NULL WHERE id=?',tid).run();
  else await db.batch([q('DELETE FROM enrollments WHERE teacher_id=?',tid),q('DELETE FROM teachers WHERE id=?',tid)]);
  return J({ok:1});
 }
 if(p==='teacher'){need('teacher');if(!TR)fail('مفيش حساب مدرس.',404);
  if(!TR.join_code){TR.join_code=crypto.randomUUID().slice(0,6).toUpperCase();await q('UPDATE teachers SET join_code=? WHERE id=?',TR.join_code,TR.id).run()}
  if(!TR.code){TR.code=crypto.randomUUID().slice(0,6).toUpperCase();await q('UPDATE teachers SET code=? WHERE id=?',TR.code,TR.id).run()}
  const day=url.searchParams.get('day')||new Date().toISOString().slice(0,10),ml=mon()+'%';
  const students=await all('SELECT u.id,u.name,u.parent_phone,u.year,COALESCE(a.present,0) present,COALESCE(p.paid,0) paid,(SELECT COUNT(*) FROM attendance x WHERE x.teacher_id=e.teacher_id AND x.student_id=u.id AND x.present=1 AND x.day LIKE ?) n FROM users u JOIN enrollments e ON e.student_id=u.id AND e.teacher_id=? LEFT JOIN attendance a ON a.teacher_id=e.teacher_id AND a.student_id=u.id AND a.day=? LEFT JOIN payments p ON p.teacher_id=e.teacher_id AND p.student_id=u.id AND p.month=?',ml,TR.id,day,mon());
  const sessions=(await one('SELECT COUNT(DISTINCT day) n FROM attendance WHERE teacher_id=? AND day LIKE ?',TR.id,ml)).n;
  const files=await all('SELECT id,name FROM files WHERE teacher_id=? ORDER BY created DESC',TR.id);
  const gs=await all('SELECT id,name,link FROM cgroups WHERE teacher_id=?',TR.id),gm=await all('SELECT group_id,student_id FROM cmembers WHERE group_id IN (SELECT id FROM cgroups WHERE teacher_id=?)',TR.id);
  const requests=await all('SELECT u.id,u.name,u.year,r.created FROM join_requests r JOIN users u ON u.id=r.student_id WHERE r.teacher_id=? ORDER BY r.created',TR.id);
  return J({teacher:TR,requests,plan:await planKey(),students,sessions,files,groups:gs.map(g=>({...g,members:gm.filter(x=>x.group_id===g.id).map(x=>x.student_id)}))});
 }
 if(p==='groups'&&m==='POST'){need('teacher');
  const name=String(body.name||'').trim();if(!name)fail('اكتب اسم المجموعة.');
  const link=String(body.link||'').trim();if(link&&!/^https:\/\/chat\.whatsapp\.com\//.test(link))fail('لينك الجروب لازم يبدأ بـ https://chat.whatsapp.com/');
  const gid=body.id||id();
  if(body.id&&!await one('SELECT 1 FROM cgroups WHERE id=? AND teacher_id=?',gid,TR.id))fail('غير موجود.',404);
  const ok=(await all('SELECT student_id FROM enrollments WHERE teacher_id=?',TR.id)).map(r=>r.student_id),mem=(body.members||[]).filter(x=>ok.includes(x));
  await db.batch([q('INSERT OR REPLACE INTO cgroups(id,teacher_id,name,link) VALUES(?,?,?,?)',gid,TR.id,name,link),q('DELETE FROM cmembers WHERE group_id=?',gid),...mem.map(x=>q('INSERT INTO cmembers(group_id,student_id) VALUES(?,?)',gid,x))]);
  return J({ok:1});
 }
 if(p.startsWith('groups/')&&m==='DELETE'){need('teacher');const g=p.slice(7);
  if(!await one('SELECT 1 FROM cgroups WHERE id=? AND teacher_id=?',g,TR.id))fail('غير موجود.',404);
  await db.batch([q('DELETE FROM cmembers WHERE group_id=?',g),q('DELETE FROM cgroups WHERE id=?',g)]);return J({ok:1});
 }
 if(p==='attendance'&&m==='POST'){need('teacher');
  if(!await one('SELECT 1 FROM enrollments WHERE teacher_id=? AND student_id=?',TR.id,body.student_id))fail('الطالب مش مشترك معاك.',403);
  await q('INSERT OR REPLACE INTO attendance(teacher_id,student_id,day,present) VALUES(?,?,?,?)',TR.id,body.student_id,String(body.day).slice(0,10),body.present?1:0).run();return J({ok:1});
 }
 if(p==='pay'&&m==='POST'){const t=await canPay(body.teacher_id||TR?.id);
  await q('INSERT OR REPLACE INTO payments(teacher_id,student_id,month,paid) VALUES(?,?,?,?)',t.id,body.student_id,mon(),body.paid?1:0).run();return J({ok:1});
 }

 if(p==='files'&&m==='POST'){need('teacher');if(!env.FILES)fail('رفع الملفات لسه مش متفعّل.',503);
  const f=(await req.formData()).get('file');
  if(!f||f.type!=='application/pdf'||f.size>15e6)fail('ارفع ملف PDF أقل من 15 ميجا.');
  const key=id();await env.FILES.put(key,f.stream());
  await q('INSERT INTO files(id,teacher_id,name,key,created) VALUES(?,?,?,?,?)',id(),TR.id,f.name,key,Date.now()).run();return J({ok:1});
 }
 if(p.startsWith('files/')){if(!env.FILES)fail('رفع الملفات لسه مش متفعّل.',503);const f=await one('SELECT f.*,t.user_id tu,t.center_id tc FROM files f JOIN teachers t ON t.id=f.teacher_id WHERE f.id=?',p.slice(6));
  if(!f)fail('غير موجود.',404);
  const ok=U.role==='teacher'?f.tu===U.id:U.role==='center'?f.tc===U.id:!!await one('SELECT 1 FROM enrollments WHERE student_id=? AND teacher_id=?',U.id,f.teacher_id);
  if(!ok)fail('غير مسموح.',403);
  if(m==='DELETE'){if(U.role!=='teacher')fail('غير مسموح.',403);await env.FILES.delete(f.key);await q('DELETE FROM files WHERE id=?',f.id).run();return J({ok:1})}
  const o=await env.FILES.get(f.key);if(!o)fail('الملف مش موجود.',404);
  return new Response(o.body,{headers:{'content-type':'application/pdf','content-disposition':'inline'}});
 }

 if(p==='student'){need('student');const ml=mon()+'%';
  const mine=await all('SELECT t.id,t.name,t.subject,COALESCE(p.paid,0) paid,(SELECT COUNT(*) FROM attendance a WHERE a.teacher_id=t.id AND a.student_id=? AND a.present=1 AND a.day LIKE ?) n,(SELECT COUNT(DISTINCT day) FROM attendance a WHERE a.teacher_id=t.id AND a.day LIKE ?) sessions FROM teachers t JOIN enrollments e ON e.teacher_id=t.id AND e.student_id=? LEFT JOIN payments p ON p.teacher_id=t.id AND p.student_id=? AND p.month=?',U.id,ml,ml,U.id,U.id,mon());
  const files=await all('SELECT f.id,f.name,f.teacher_id tid FROM files f JOIN enrollments e ON e.teacher_id=f.teacher_id WHERE e.student_id=? ORDER BY f.created DESC',U.id);
  const avail=await all('SELECT id,name,subject FROM teachers WHERE user_id IS NOT NULL AND id NOT IN (SELECT teacher_id FROM enrollments WHERE student_id=?) AND id NOT IN (SELECT teacher_id FROM join_requests WHERE student_id=?)',U.id,U.id);
  const pending=await all('SELECT t.id,t.name,t.subject FROM join_requests r JOIN teachers t ON t.id=r.teacher_id WHERE r.student_id=?',U.id);
  return J({me:U,mine,files,avail,pending});
 }
 const request=async t=>{
  if(await one('SELECT 1 FROM enrollments WHERE student_id=? AND teacher_id=?',U.id,t.id))fail('أنت مشترك مع المدرس ده بالفعل.');
  await q('INSERT OR IGNORE INTO join_requests(student_id,teacher_id,created) VALUES(?,?,?)',U.id,t.id,Date.now()).run();return J({ok:1,teacher:t.name})};
 if(p==='enroll'&&m==='POST'){need('student');
  const t=await one('SELECT * FROM teachers WHERE id=? AND user_id IS NOT NULL',body.teacher_id);if(!t)fail('المدرس مش متاح.',404);return request(t)}
 if(p==='join'&&m==='POST'){need('student');
  const t=await one('SELECT * FROM teachers WHERE join_code=? AND user_id IS NOT NULL',String(body.code||'').trim().toUpperCase());if(!t)fail('الكود غلط.',404);return request(t)}
 if(p==='requests/decide'&&m==='POST'){need('teacher');
  const r=await one('SELECT * FROM join_requests WHERE student_id=? AND teacher_id=?',body.student_id,TR.id);if(!r)fail('الطلب مش موجود.',404);
  if(body.ok)await admit(TR,await one("SELECT id,year FROM users WHERE id=? AND role='student'",r.student_id));
  else await q('DELETE FROM join_requests WHERE student_id=? AND teacher_id=?',r.student_id,TR.id).run();
  return J({ok:1})}
 if(p==='addstudent'&&m==='POST'){need('teacher');
  const st=await one("SELECT id,year FROM users WHERE phone=? AND role='student'",String(body.phone||'').trim());
  if(!st)fail('مفيش طالب بالرقم ده عنده حساب. خليه يسجل في المنصة ويكتب كودك.',404);
  if(await one('SELECT 1 FROM enrollments WHERE student_id=? AND teacher_id=?',st.id,TR.id))fail('الطالب مضاف عندك بالفعل.');
  await admit(TR,st);return J({ok:1})}
 if(p==='payreq'&&m==='POST'){
  if(U.role==='student'||(TR&&TR.center_id))fail('غير مسموح.',403);
  if(!PLANS[body.plan]||body.plan==='free')fail('باقة غير معروفة.');
  if(!body.ref||String(body.ref).trim().length<4)fail('اكتب رقم الموبايل اللي حوّلت منه أو رقم العملية.');
  if(await one("SELECT 1 FROM payreqs WHERE user_id=? AND status='pending'",U.id))fail('عندك طلب لسه بيتراجع.');
  await q('INSERT INTO payreqs(id,user_id,plan,ref,status,created) VALUES(?,?,?,?,?,?)',id(),U.id,body.plan,String(body.ref).trim().slice(0,60),'pending',Date.now()).run();return J({ok:1});
 }
 if(p==='plan'&&m==='POST'){
  if(U.role==='student'||(TR&&TR.center_id)||body.plan!=='free')fail('غير مسموح.',403);
  const us=await usage(U.id),n=PLANS.free;
  if(us.g>n.g||us.s>n.s)fail('الباقة المجانية أقل من استخدامك الحالي.');
  await q("UPDATE users SET plan='free',plan_until=NULL WHERE id=?",U.id).run();return J({ok:1});
 }
 if(p==='admin'){if(!ADM)fail('غير مسموح.',403);
  return J(await all("SELECT r.id,r.plan,r.ref,r.created,u.name,u.phone,u.role FROM payreqs r JOIN users u ON u.id=r.user_id WHERE r.status='pending' ORDER BY r.created"));
 }
 if(p==='admin/activate'&&m==='POST'){if(!ADM)fail('غير مسموح.',403);
  const phone=String(body.phone||'').trim(),plan=String(body.plan||'').trim(),days=Math.max(1,Math.min(365,Number(body.days)||30));
  if(!phone)fail('اكتب رقم الموبايل.');if(!PLANS[plan])fail('باقة غير معروفة.');
  const target=await one('SELECT id,role,phone FROM users WHERE phone=?',phone);if(!target)fail('مفيش حساب مسجل بالرقم ده.',404);
  const until=plan==='free'?null:Date.now()+days*864e5;
  await db.batch([q('UPDATE users SET plan=?,plan_until=? WHERE id=?',plan,until,target.id),q("UPDATE payreqs SET status='approved' WHERE user_id=? AND status='pending'",target.id)]);
  return J({ok:1,phone:target.phone,role:target.role,plan,until});
 }
 if(p==='admin/decide'&&m==='POST'){if(!ADM)fail('غير مسموح.',403);
  const r=await one("SELECT * FROM payreqs WHERE id=? AND status='pending'",body.id);if(!r)fail('الطلب مش موجود.',404);
  const st=[q('UPDATE payreqs SET status=? WHERE id=?',body.ok?'approved':'rejected',r.id)];
  if(body.ok)st.push(q('UPDATE users SET plan=?,plan_until=? WHERE id=?',r.plan,Date.now()+30*864e5,r.user_id));
  await db.batch(st);return J({ok:1});
 }
 fail('غير موجود.',404);
}
