import { db } from '../lib/supabase-db.js';
export const access = 'public';
export const methods = ['GET','POST'];
const enc=new TextEncoder();
const b64=a=>btoa(String.fromCharCode(...new Uint8Array(a))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const randomToken=()=>{const a=new Uint8Array(32);crypto.getRandomValues(a);return b64(a)};
async function digest(s){return b64(await crypto.subtle.digest('SHA-256',enc.encode(s)))}
async function passwordHash(p,s){const k=await crypto.subtle.importKey('raw',enc.encode(p),'PBKDF2',false,['deriveBits']);return b64(await crypto.subtle.deriveBits({name:'PBKDF2',salt:enc.encode(s),iterations:210000,hash:'SHA-256'},k,256))}
function cookie(req){const m=(req.headers?.cookie||'').match(/(?:^|;\s*)gw_session=([^;]+)/);return m?decodeURIComponent(m[1]):''}
function setCookie(res,v,age){res.setHeader('Set-Cookie',v?'gw_session='+encodeURIComponent(v)+'; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age='+age:'gw_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0')}
async function current(req){const t=cookie(req);if(!t)return null;const r=await db.query("SELECT u.id,u.username,u.role,u.group_id FROM app_sessions s JOIN app_users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>now() AND u.active=true LIMIT 1",[await digest(t)]);return r.rows[0]||null}
export default async function(req,res){try{
 if(req.method==='GET'){const t=cookie(req);const r=await db.query("SELECT (SELECT count(*)::int FROM app_users) AS n,(SELECT jsonb_build_object('username',u.username,'role',u.role,'group_id',u.group_id) FROM app_sessions s JOIN app_users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>now() AND u.active=true LIMIT 1) AS user",[t?await digest(t):'']);return res.json({setup_required:Number(r.rows[0].n)===0,user:r.rows[0].user||null})}
 const b=req.body||{};
 if(b.action==='setup'){const boot=await db.query("SELECT setup_token FROM app_bootstrap WHERE id=1");const n=await db.query("SELECT count(*)::int AS n FROM app_users");if(Number(n.rows[0].n)!==0)return res.status(409).json({error:'管理员已经初始化，请直接登录'});if(!boot.rows.length||b.setup_token!==boot.rows[0].setup_token)return res.status(403).json({error:'首次初始化口令不正确'});if(!/^[\p{L}\p{M}·•・.'’ -]{2,32}$/u.test(String(b.username||'').trim())||(b.password||'').length<10)return res.status(400).json({error:'请输入2-32个字符的真实姓名（可使用中文或英文姓名），密码至少10位'});const salt=randomToken(),hash=await passwordHash(b.password,salt);const u=await db.query("INSERT INTO app_users(username,password_hash,password_salt,role) VALUES($1,$2,$3,'admin') RETURNING id,username,role",[b.username,hash,salt]);await db.query("DELETE FROM app_bootstrap WHERE id=1");const t=randomToken();await db.query("INSERT INTO app_sessions(user_id,token_hash,expires_at) VALUES($1,$2,now()+interval '7 days')",[u.rows[0].id,await digest(t)]);setCookie(res,t,604800);return res.json({user:u.rows[0]})}
 if(b.action==='login'){
  const r=await db.query("SELECT id,username,password_hash,password_salt,role,group_id,active FROM app_users WHERE lower(username)=lower($1) LIMIT 1",[b.username||'']);
  if(!r.rows.length){await db.query("INSERT INTO system_security_events(username,event_type,success) VALUES($1,'login_failed',false)",[String(b.username||'').slice(0,80)]);return res.status(401).json({error:'用户名或密码错误'});}
  const u=r.rows[0];
  if(u.active===false){await db.query("INSERT INTO system_security_events(username,event_type,success) VALUES($1,'login_disabled',false)",[u.username]);return res.status(403).json({error:'账号已停用，请联系管理员处理'});}
  if(await passwordHash(b.password||'',u.password_salt)!==u.password_hash){await db.query("INSERT INTO system_security_events(username,event_type,success) VALUES($1,'login_failed',false)",[u.username]);return res.status(401).json({error:'用户名或密码错误'});}
  const lock=await db.query("SELECT value FROM system_settings WHERE key='emergency_lock' LIMIT 1");
  if(lock.rows[0]?.value?.enabled===true&&u.role!=='system_admin'){await db.query("INSERT INTO system_security_events(username,event_type,success) VALUES($1,'login_blocked_lock',false)",[u.username]);return res.status(423).json({error:'系统目前处于紧急锁定状态，请联系系统管理员'});}
  await db.query("INSERT INTO system_security_events(username,event_type,success) VALUES($1,'login_success',true)",[u.username]);const t=randomToken();await db.query("INSERT INTO app_sessions(user_id,token_hash,expires_at) VALUES($1,$2,now()+interval '7 days')",[u.id,await digest(t)]);setCookie(res,t,604800);return res.json({user:{username:u.username,role:u.role,group_id:u.group_id}})}
 if(b.action==='register_invite'){
  const code=String(b.invite_code||'').trim().toUpperCase();
  if(!/^[A-Z2-9]{8,16}$/.test(code))return res.status(400).json({error:'请输入有效的邀请码'});
  if(!/^[\p{L}\p{M}·•・.'’ -]{2,32}$/u.test(String(b.username||'').trim())||(b.password||'').length<10)return res.status(400).json({error:'请输入2-32个字符的真实姓名（可使用中文或英文姓名），密码至少10位'});
  const salt=randomToken(),hash=await passwordHash(b.password,salt),codeHash=await digest(code);
  const created=await db.query("WITH claimed AS (UPDATE member_invites SET used_at=now() WHERE code_hash=$1 AND used_at IS NULL AND expires_at>now() RETURNING member_id,invite_role,group_id) INSERT INTO app_users(username,password_hash,password_salt,role,member_id,group_id) SELECT $2,$3,$4,invite_role,member_id,group_id FROM claimed RETURNING id,username,role,member_id,group_id",[codeHash,String(b.username||'').trim(),hash,salt]);
  if(!created.rows.length)return res.status(400).json({error:'邀请码无效、已使用或已过期'});
  const t=randomToken();await db.query("INSERT INTO app_sessions(user_id,token_hash,expires_at) VALUES($1,$2,now()+interval '7 days')",[created.rows[0].id,await digest(t)]);setCookie(res,t,604800);
  return res.json({user:{username:created.rows[0].username,role:created.rows[0].role,group_id:created.rows[0].group_id}});
 }
 if(b.action==='logout'){const t=cookie(req);if(t)await db.query("DELETE FROM app_sessions WHERE token_hash=$1",[await digest(t)]);setCookie(res,'',0);return res.json({ok:true})}
 return res.status(400).json({error:'未知操作'});
 }catch(e){return res.status(400).json({error:e.message||'认证失败'})}}
