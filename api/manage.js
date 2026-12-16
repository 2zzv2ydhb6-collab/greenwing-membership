import { db } from '../lib/supabase-db.js';
export const access = 'public';
export const methods = ['GET','POST','DELETE'];
const ok = (v) => typeof v === 'string' && v.trim().length > 0;
const enc=new TextEncoder();
const inviteCode=()=>{const alphabet='ABCDEFGHJKLMNPQRSTUVWXYZ23456789';const a=new Uint8Array(10);crypto.getRandomValues(a);return Array.from(a,x=>alphabet[x%alphabet.length]).join('')};
const b64=a=>btoa(String.fromCharCode(...new Uint8Array(a))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
async function tokenHash(s){return b64(await crypto.subtle.digest('SHA-256',enc.encode(s)))}
function sessionCookie(req){const m=(req.headers?.cookie||'').match(/(?:^|;\s*)gw_session=([^;]+)/);return m?decodeURIComponent(m[1]):''}
export default async function(req,res){
 try {
  const token=sessionCookie(req);if(!token)return res.status(401).json({error:'请先登录'});
  const session=await db.query("SELECT u.id,u.username,u.role,u.member_id,u.group_id FROM app_sessions s JOIN app_users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>now() AND u.active=true LIMIT 1",[await tokenHash(token)]);
  if(!session.rows.length)return res.status(401).json({error:'登录已过期，请重新登录'});
  const currentUser=session.rows[0];
  const lock=await db.query("SELECT value FROM system_settings WHERE key='emergency_lock' LIMIT 1");
  if(lock.rows[0]?.value?.enabled===true&&currentUser.role!=='system_admin')return res.status(423).json({error:'系统目前处于紧急锁定状态，请联系系统管理员'});
  const isSystemAdmin=currentUser.role==='system_admin';
  const dataRole=isSystemAdmin?'admin':currentUser.role;
  if(req.method!=='GET'&&currentUser.role!=='admin'&&currentUser.role!=='system_admin'&&currentUser.role!=='group_leader')return res.status(403).json({error:'普通会员只有查看权限'});
  if(req.method==='GET'){
   // Fetch all dashboard datasets in one database round-trip to reduce latency.
   const result=await db.query(`
    SELECT jsonb_build_object(
     'members',COALESCE((SELECT jsonb_agg(to_jsonb(q)) FROM (
      SELECT m.id,m.member_no,m.name,
       CASE WHEN $1='admin' OR EXISTS(SELECT 1 FROM group_roles own WHERE own.group_id=$3 AND own.member_id=m.id) THEN m.phone ELSE NULL END AS phone,
       CASE WHEN $1='admin' OR EXISTS(SELECT 1 FROM group_roles own WHERE own.group_id=$3 AND own.member_id=m.id) THEN m.email ELSE NULL END AS email,
       m.joined_on,m.status,
       CASE WHEN $1='admin' OR EXISTS(SELECT 1 FROM group_roles own WHERE own.group_id=$3 AND own.member_id=m.id) THEN m.notes ELSE '' END AS notes,
       m.created_at,m.updated_at,
       CASE WHEN $1='admin' OR EXISTS(SELECT 1 FROM group_roles own WHERE own.group_id=$3 AND own.member_id=m.id) THEN m.photo_url ELSE '' END AS photo_url
      FROM members m
      WHERE ($1='admin' OR ($1='group_leader' AND m.status IN ('active','suspended') AND EXISTS(SELECT 1 FROM app_users au WHERE au.member_id=m.id AND au.active=true) AND EXISTS(SELECT 1 FROM group_roles own WHERE own.group_id=$3 AND own.member_id=m.id)) OR m.id=$2)
      ORDER BY m.created_at DESC
     ) q),'[]'::jsonb),
     'groups',COALESCE((SELECT jsonb_agg(to_jsonb(q)) FROM (
      SELECT g.*,(SELECT count(*) FROM group_roles r WHERE r.group_id=g.id) AS member_count,
       (SELECT m.name FROM group_roles r JOIN members m ON m.id=r.member_id WHERE r.group_id=g.id AND r.role='leader' LIMIT 1) AS leader,
       (SELECT m.name FROM group_roles r JOIN members m ON m.id=r.member_id WHERE r.group_id=g.id AND r.role='deputy' LIMIT 1) AS deputy
      FROM groups g
      WHERE ($1='admin' OR ($1='group_leader' AND g.id=$3) OR EXISTS(SELECT 1 FROM group_roles mine WHERE mine.group_id=g.id AND mine.member_id=$2))
      ORDER BY g.name
     ) q),'[]'::jsonb),
     'dues',COALESCE((SELECT jsonb_agg(to_jsonb(q)) FROM (
      SELECT d.*,m.name AS member_name,m.member_no,COALESCE(x.total_paid,0) AS group_paid_total,COALESCE(x.target_amount,d.amount) AS group_due_amount
      FROM dues d JOIN members m ON m.id=d.member_id
      LEFT JOIN (SELECT member_id,period,SUM(paid_amount) AS total_paid,MAX(amount) AS target_amount FROM dues GROUP BY member_id,period) x ON x.member_id=d.member_id AND x.period=d.period
      WHERE ($1='admin' OR ($1='group_leader' AND EXISTS(SELECT 1 FROM group_roles gr WHERE gr.member_id=d.member_id AND gr.group_id=$3)) OR d.member_id=$2)
      ORDER BY d.period DESC,m.name,d.created_at
     ) q),'[]'::jsonb),
     'events',COALESCE((SELECT jsonb_agg(to_jsonb(q)) FROM (
      SELECT * FROM events WHERE ($1 IN ('admin','group_leader') OR id IN (SELECT event_id FROM attendance WHERE member_id=$2)) ORDER BY event_date DESC
     ) q),'[]'::jsonb),
     'attendance',COALESCE((SELECT jsonb_agg(to_jsonb(q)) FROM (
      SELECT a.*,m.name AS member_name,m.member_no,e.title AS event_title,e.event_date
      FROM attendance a JOIN members m ON m.id=a.member_id JOIN events e ON e.id=a.event_id
      WHERE ($1='admin' OR ($1='group_leader' AND EXISTS(SELECT 1 FROM group_roles gr WHERE gr.member_id=a.member_id AND gr.group_id=$3)) OR a.member_id=$2)
      ORDER BY e.event_date DESC,m.name
     ) q),'[]'::jsonb),
     'statusHistory',COALESCE((SELECT jsonb_agg(to_jsonb(q)) FROM (
      SELECT h.*,m.name AS member_name FROM member_status_history h JOIN members m ON m.id=h.member_id
      WHERE ($1='admin' OR h.member_id=$2) ORDER BY h.changed_at DESC LIMIT 100
     ) q),'[]'::jsonb),
     'groupRoles',COALESCE((SELECT jsonb_agg(to_jsonb(q)) FROM (
      SELECT r.*,g.name AS group_name,m.name AS member_name,m.member_no
      FROM group_roles r JOIN groups g ON g.id=r.group_id JOIN members m ON m.id=r.member_id
      WHERE ($1='admin' OR ($1='group_leader' AND r.group_id=$3) OR r.member_id=$2)
      ORDER BY g.name,m.name
     ) q),'[]'::jsonb),
     'users',COALESCE((SELECT jsonb_agg(to_jsonb(q)) FROM (
      SELECT u.id,u.username,u.role,u.active,u.member_id,u.created_at,m.name AS member_name
      FROM app_users u LEFT JOIN members m ON m.id=u.member_id WHERE $1='admin' ORDER BY u.created_at DESC
     ) q),'[]'::jsonb)
    ) AS data
   `,[dataRole,currentUser.member_id,currentUser.group_id]);
   const dashboard=result.rows[0]?.data||{members:[],groups:[],dues:[],events:[],attendance:[],statusHistory:[],groupRoles:[],users:[]};
   const notificationRows=await db.query("SELECT n.id,n.title,n.body,n.category,n.created_at::text AS created_at,n.read_at::text AS read_at,s.username AS sender_name FROM user_notifications n LEFT JOIN app_users s ON s.id=n.sender_id WHERE n.user_id=$1 ORDER BY n.created_at DESC LIMIT 100",[currentUser.id]);
   dashboard.notifications=notificationRows.rows;
   dashboard.unreadNotifications=notificationRows.rows.filter(n=>!n.read_at).length;
   const publicName=await db.query("SELECT value FROM system_settings WHERE key='organization_name' LIMIT 1");
   dashboard.publicSettings={organization_name:publicName.rows[0]?.value?.value||'绿翼京师'};
   if(isSystemAdmin){
    const t0=Date.now();
    const center=await db.query(`
     SELECT jsonb_build_object(
      'monitor',jsonb_build_object('database','online','checked_at',now(),'active_sessions',(SELECT count(*)::int FROM app_sessions WHERE expires_at>now()),'active_accounts',(SELECT count(*)::int FROM app_users WHERE active=true),'response_ms',0),
      'stats',jsonb_build_object('members',(SELECT count(*)::int FROM members),'active_members',(SELECT count(*)::int FROM members WHERE status='active'),'groups',(SELECT count(*)::int FROM groups),'dues',(SELECT count(*)::int FROM dues),'events',(SELECT count(*)::int FROM events),'accounts',(SELECT count(*)::int FROM app_users),'complete_profiles',(SELECT count(*)::int FROM members WHERE NULLIF(trim(phone),'') IS NOT NULL AND joined_on IS NOT NULL),'incomplete_profiles',(SELECT count(*)::int FROM members WHERE NULLIF(trim(phone),'') IS NULL OR joined_on IS NULL)),
      'settings',COALESCE((SELECT jsonb_object_agg(key,value) FROM system_settings),'{}'::jsonb),
      'audit',COALESCE((SELECT jsonb_agg(to_jsonb(q)) FROM (SELECT id,actor_name,actor_role,action,target_type,target_id,details,created_at FROM system_audit_logs ORDER BY created_at DESC LIMIT 100) q),'[]'::jsonb),
      'security',COALESCE((SELECT jsonb_agg(to_jsonb(q)) FROM (SELECT id,username,event_type,success,created_at FROM system_security_events ORDER BY created_at DESC LIMIT 100) q),'[]'::jsonb),
      'backups',COALESCE((SELECT jsonb_agg(to_jsonb(q)) FROM (SELECT id,label,created_at FROM system_backups ORDER BY created_at DESC LIMIT 50) q),'[]'::jsonb),
      'handovers',COALESCE((SELECT jsonb_agg(to_jsonb(q)) FROM (SELECT h.id,h.incoming_user_id,h.summary,h.status,h.created_at,h.accepted_at,o.username AS outgoing_name,i.username AS incoming_name FROM system_handover_records h LEFT JOIN app_users o ON o.id=h.outgoing_user_id LEFT JOIN app_users i ON i.id=h.incoming_user_id ORDER BY h.created_at DESC LIMIT 50) q),'[]'::jsonb)
     ) AS center
    `);
    dashboard.systemCenter=center.rows[0]?.center||{};
    dashboard.systemCenter.monitor.response_ms=Date.now()-t0;
   }
   return res.json(dashboard);
  }
  const b=req.body||{}, action=b.action;
  if(req.method!=='GET'&&!['mark_notification_read','mark_all_notifications_read'].includes(action)){
   await db.query("INSERT INTO system_audit_logs(actor_id,actor_name,actor_role,action,details) VALUES($1,$2,$3,$4,$5::jsonb)",[currentUser.id,currentUser.username,currentUser.role,String(action||req.method),JSON.stringify({method:req.method})]);
  }
  if(action==='system_admin_set_role'){
   if(!isSystemAdmin)return res.status(403).json({error:'仅系统管理员可调整账号权限'});
   if(!ok(b.id)||!['system_admin','admin','group_leader','member'].includes(b.role))return res.status(400).json({error:'账号或权限无效'});
   if(b.id===currentUser.id&&b.role!=='system_admin')return res.status(400).json({error:'不能降低当前系统管理员自己的权限'});
   const target=await db.query("SELECT id,role FROM app_users WHERE id=$1",[b.id]);
   if(!target.rows.length)return res.status(404).json({error:'账号不存在'});
   if(target.rows[0].role==='system_admin'&&b.role!=='system_admin'){
    const n=await db.query("SELECT count(*)::int AS n FROM app_users WHERE role='system_admin' AND active=true");
    if(Number(n.rows[0].n)<=1)return res.status(409).json({error:'至少保留一名正常启用的系统管理员'});
   }
   const changed=await db.query("UPDATE app_users SET role=$2 WHERE id=$1 RETURNING id,username,role,active",[b.id,b.role]);
   return res.json({user:changed.rows[0]});
  }
  if(action==='system_admin_emergency_lock'){
   if(!isSystemAdmin)return res.status(403).json({error:'仅系统管理员可执行'});
   await db.query("INSERT INTO system_settings(key,value,updated_by,updated_at) VALUES('emergency_lock',jsonb_build_object('enabled',$1::boolean),$2,now()) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_by=EXCLUDED.updated_by,updated_at=now()",[!!b.enabled,currentUser.id]);
   return res.json({enabled:!!b.enabled});
  }
  if(action==='system_admin_update_setting'){
   if(!isSystemAdmin)return res.status(403).json({error:'仅系统管理员可修改系统设置'});
   const allowed=['organization_name','maintenance_message','profile_completeness_required'];
   if(!allowed.includes(b.key))return res.status(400).json({error:'不支持的系统设置'});
   await db.query("INSERT INTO system_settings(key,value,updated_by,updated_at) VALUES($1,$2::jsonb,$3,now()) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_by=EXCLUDED.updated_by,updated_at=now()",[b.key,JSON.stringify(b.value??{}),currentUser.id]);
   return res.json({ok:true});
  }
  if(action==='system_admin_create_backup'){
   if(!isSystemAdmin)return res.status(403).json({error:'仅系统管理员可创建备份'});
   const snap=await db.query(`SELECT jsonb_build_object(
    'version',1,'created_at',now(),
    'members',COALESCE((SELECT jsonb_agg(to_jsonb(x)) FROM members x),'[]'::jsonb),
    'groups',COALESCE((SELECT jsonb_agg(to_jsonb(x)) FROM groups x),'[]'::jsonb),
    'dues',COALESCE((SELECT jsonb_agg(to_jsonb(x)) FROM dues x),'[]'::jsonb),
    'events',COALESCE((SELECT jsonb_agg(to_jsonb(x)) FROM events x),'[]'::jsonb),
    'attendance',COALESCE((SELECT jsonb_agg(to_jsonb(x)) FROM attendance x),'[]'::jsonb),
    'group_roles',COALESCE((SELECT jsonb_agg(to_jsonb(x)) FROM group_roles x),'[]'::jsonb),
    'member_status_history',COALESCE((SELECT jsonb_agg(to_jsonb(x)) FROM member_status_history x),'[]'::jsonb),
    'member_invites',COALESCE((SELECT jsonb_agg(to_jsonb(x)) FROM member_invites x),'[]'::jsonb),
    'user_links',COALESCE((SELECT jsonb_agg(jsonb_build_object('id',id,'member_id',member_id,'group_id',group_id)) FROM app_users),'[]'::jsonb)
   ) AS snapshot`);
   const label=String(b.label||'系统备份').slice(0,100);
   const saved=await db.query("INSERT INTO system_backups(label,snapshot,created_by) VALUES($1,$2::jsonb,$3) RETURNING id,label,created_at,snapshot",[label,JSON.stringify(snap.rows[0].snapshot),currentUser.id]);
   return res.json({backup:{id:saved.rows[0].id,label:saved.rows[0].label,created_at:saved.rows[0].created_at},snapshot:saved.rows[0].snapshot});
  }
  if(action==='system_admin_restore_preview'){
   if(!isSystemAdmin)return res.status(403).json({error:'仅系统管理员可恢复数据'});
   const r=await db.query("SELECT id,label,created_at,jsonb_build_object('members',jsonb_array_length(snapshot->'members'),'groups',jsonb_array_length(snapshot->'groups'),'dues',jsonb_array_length(snapshot->'dues'),'events',jsonb_array_length(snapshot->'events'),'attendance',jsonb_array_length(snapshot->'attendance')) AS counts FROM system_backups WHERE id=$1",[b.id]);
   if(!r.rows.length)return res.status(404).json({error:'备份不存在'});
   return res.json({backup:r.rows[0],warning:'恢复将覆盖会员、小组、会费、活动、考勤和相关历史数据。账号密码和登录账号不会被覆盖。'});
  }
  if(action==='system_admin_restore_backup'){
   if(!isSystemAdmin)return res.status(403).json({error:'仅系统管理员可恢复数据'});
   if(b.confirm_text!=='RESTORE'||! /^[0-9a-f-]{36}$/i.test(String(b.id||'')))return res.status(400).json({error:'请输入 RESTORE 并确认备份编号'});
   const restoreSql=`DO $ DECLARE snap jsonb; BEGIN SELECT snapshot INTO snap FROM public.system_backups WHERE id='${b.id}'::uuid; IF snap IS NULL THEN RAISE EXCEPTION 'Backup not found'; END IF;
    UPDATE public.app_users SET member_id=NULL,group_id=NULL;
    DELETE FROM public.attendance; DELETE FROM public.dues; DELETE FROM public.group_roles; DELETE FROM public.member_status_history; DELETE FROM public.member_invites; DELETE FROM public.events; DELETE FROM public.groups; DELETE FROM public.members;
    INSERT INTO public.members SELECT * FROM jsonb_populate_recordset(NULL::public.members,snap->'members');
    INSERT INTO public.groups SELECT * FROM jsonb_populate_recordset(NULL::public.groups,snap->'groups');
    INSERT INTO public.events SELECT * FROM jsonb_populate_recordset(NULL::public.events,snap->'events');
    INSERT INTO public.dues SELECT * FROM jsonb_populate_recordset(NULL::public.dues,snap->'dues');
    INSERT INTO public.group_roles SELECT * FROM jsonb_populate_recordset(NULL::public.group_roles,snap->'group_roles');
    INSERT INTO public.member_status_history SELECT * FROM jsonb_populate_recordset(NULL::public.member_status_history,snap->'member_status_history');
    INSERT INTO public.member_invites SELECT * FROM jsonb_populate_recordset(NULL::public.member_invites,snap->'member_invites');
    INSERT INTO public.attendance SELECT * FROM jsonb_populate_recordset(NULL::public.attendance,snap->'attendance');
    UPDATE public.app_users u SET member_id=l.member_id,group_id=l.group_id FROM jsonb_to_recordset(snap->'user_links') AS l(id uuid,member_id uuid,group_id uuid) WHERE u.id=l.id;
    PERFORM setval('public.member_number_seq',GREATEST(COALESCE((SELECT MAX(member_no::bigint) FROM public.members WHERE member_no ~ '^[0-9]+`;
   await db.query(restoreSql);
   await db.query("DELETE FROM app_sessions WHERE user_id<>$1",[currentUser.id]);
   return res.json({ok:true,message:'数据恢复完成；其他账号需要重新登录'});
  }
  if(action==='system_admin_create_handover'){
   if(!isSystemAdmin)return res.status(403).json({error:'仅系统管理员可创建交接'});
   if(!ok(b.incoming_user_id)||!ok(b.summary))return res.status(400).json({error:'请选择接任账号并填写交接摘要'});
   const r=await db.query("INSERT INTO system_handover_records(outgoing_user_id,incoming_user_id,summary,created_by) SELECT $1,u.id,$3,$1 FROM app_users u WHERE u.id=$2 AND u.active=true RETURNING id,status,created_at",[currentUser.id,b.incoming_user_id,String(b.summary).slice(0,4000)]);
   if(!r.rows.length)return res.status(404).json({error:'接任账号不存在或已停用'});
   return res.json({handover:r.rows[0]});
  }
  if(action==='system_admin_accept_handover'){
   if(!isSystemAdmin)return res.status(403).json({error:'仅系统管理员可确认交接'});
   const r=await db.query("UPDATE system_handover_records SET status='accepted',accepted_at=now() WHERE id=$1 AND incoming_user_id=$2 AND status='pending' RETURNING id,status,accepted_at",[b.id,currentUser.id]);
   if(!r.rows.length)return res.status(404).json({error:'没有找到分配给当前账号的待确认交接'});
   return res.json({handover:r.rows[0]});
  }
  if(action==='mark_notification_read'){
   await db.query("UPDATE user_notifications SET read_at=COALESCE(read_at,now()) WHERE id=$1 AND user_id=$2",[b.id,currentUser.id]);
   return res.json({ok:true});
  }
  if(action==='mark_all_notifications_read'){
   await db.query("UPDATE user_notifications SET read_at=now() WHERE user_id=$1 AND read_at IS NULL",[currentUser.id]);
   return res.json({ok:true});
  }
  if(action==='send_notification'){
   if(!['admin','system_admin','group_leader'].includes(currentUser.role))return res.status(403).json({error:'只有管理员或组长可以发送通知'});
   if(!ok(b.title)||!ok(b.body))return res.status(400).json({error:'请填写通知标题和内容'});
   if(currentUser.role==='group_leader'){
    const r=await db.query("INSERT INTO user_notifications(user_id,title,body,category,sender_id) SELECT DISTINCT au.id,$1,$2,'group',$3 FROM app_users au JOIN group_roles gr ON gr.member_id=au.member_id WHERE gr.group_id=$4 AND au.active=true",[String(b.title).trim(),String(b.body).trim(),currentUser.id,currentUser.group_id]);
    return res.json({sent:r.rowCount||0});
   }
   const target=['all','member','group_leader','admin','system_admin'].includes(b.target)?b.target:'all';
   const r=await db.query("INSERT INTO user_notifications(user_id,title,body,category,sender_id) SELECT id,$1,$2,'general',$3 FROM app_users WHERE active=true AND ($4='all' OR role=$4)",[String(b.title).trim(),String(b.body).trim(),currentUser.id,target]);
   return res.json({sent:r.rowCount||0});
  }
  if(currentUser.role==='group_leader'&&!['bulk_manage_group_members','record_dues','mark_attendance','send_notification','mark_notification_read','mark_all_notifications_read'].includes(action))return res.status(403).json({error:'组长只能管理自己小组的组员、会费和考勤'});
  if(action==='create_group_leader_invite'){
   if(!ok(b.member_id)||!ok(b.group_id))return res.status(400).json({error:'请选择组长会员档案和负责小组'});
   const member=await db.query("SELECT id,name,member_no FROM members WHERE id=$1",[b.member_id]);
   const group=await db.query("SELECT id,name FROM groups WHERE id=$1",[b.group_id]);
   if(!member.rows.length||!group.rows.length)return res.status(404).json({error:'找不到会员或小组'});
   const linked=await db.query("SELECT id FROM app_users WHERE member_id=$1",[b.member_id]);
   if(linked.rows.length)return res.status(409).json({error:'该会员已经拥有账号'});
   await db.query("DELETE FROM group_roles WHERE group_id=$1 AND role='leader' AND member_id<>$2",[b.group_id,b.member_id]);
   await db.query("INSERT INTO group_roles(group_id,member_id,role) VALUES($1,$2,'leader') ON CONFLICT(group_id,member_id) DO UPDATE SET role='leader'",[b.group_id,b.member_id]);
   await db.query("UPDATE member_invites SET used_at=now() WHERE member_id=$1 AND used_at IS NULL",[b.member_id]);
   const code=inviteCode();
   await db.query("INSERT INTO member_invites(member_id,code_hash,expires_at,invite_role,group_id) VALUES($1,$2,now()+interval '30 days','group_leader',$3)",[b.member_id,await tokenHash(code),b.group_id]);
   return res.json({code,member:member.rows[0],group:group.rows[0],expires_in_days:30});
  }
  if(action==='create_invite'){
   if(!ok(b.member_id))return res.status(400).json({error:'请选择要邀请的会员'});
   const member=await db.query("SELECT id,name,member_no FROM members WHERE id=$1",[b.member_id]);
   if(!member.rows.length)return res.status(404).json({error:'找不到该会员档案'});
   const linked=await db.query("SELECT id FROM app_users WHERE member_id=$1",[b.member_id]);
   if(linked.rows.length)return res.status(409).json({error:'该会员已经拥有账号'});
   await db.query("UPDATE member_invites SET used_at=now() WHERE member_id=$1 AND used_at IS NULL",[b.member_id]);
   const code=inviteCode();
   await db.query("INSERT INTO member_invites(member_id,code_hash,expires_at) VALUES($1,$2,now()+interval '30 days')",[b.member_id,await tokenHash(code)]);
   return res.json({code,member:member.rows[0],expires_in_days:30});
  }
  if(action==='create_user'){
   if(b.role==='member')return res.status(400).json({error:'普通会员必须使用一次性邀请码注册'});
   if(!/^[a-zA-Z0-9_]{3,32}$/.test(b.username||'')||(b.password||'').length<10||!['admin','member'].includes(b.role))return res.status(400).json({error:'用户名需3-32位字母、数字或下划线，密码至少10位，并选择有效权限'});if(b.role==='member'&&!ok(b.member_id))return res.status(400).json({error:'普通成员账号必须关联一位会员档案'});if(b.role==='member'){const linked=await db.query("SELECT id FROM app_users WHERE member_id=$1",[b.member_id]);if(linked.rows.length)return res.status(409).json({error:'该会员已经关联账号'});}
   const salt=crypto.randomUUID()+crypto.randomUUID();
   const key=await crypto.subtle.importKey('raw',enc.encode(b.password),'PBKDF2',false,['deriveBits']);
   const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:enc.encode(salt),iterations:210000,hash:'SHA-256'},key,256);
   const hash=b64(bits);
   const r=await db.query("INSERT INTO app_users(username,password_hash,password_salt,role,member_id) VALUES($1,$2,$3,$4,$5) RETURNING id,username,role,member_id,active,created_at",[b.username,hash,salt,b.role,b.role==='member'?b.member_id:null]);
   return res.json({user:r.rows[0]});
  }
  if(action==='delete_user'){
   if(!ok(b.id)||b.id===currentUser.id)return res.status(400).json({error:'不能删除当前登录账号'});
   const target=await db.query("SELECT role FROM app_users WHERE id=$1",[b.id]);
   if(target.rows[0]?.role==='system_admin'&&!isSystemAdmin)return res.status(403).json({error:'只有系统管理员可以管理系统管理员账号'});
   if(target.rows[0]?.role==='system_admin'){const n=await db.query("SELECT count(*)::int AS n FROM app_users WHERE role='system_admin' AND active=true");if(Number(n.rows[0].n)<=1)return res.status(409).json({error:'不能删除最后一名系统管理员'});}
   const r=await db.query("DELETE FROM app_users WHERE id=$1 RETURNING id",[b.id]);
   return res.json({deleted:r.rows.length>0});
  }
  if(action==='set_user_active'){
   if(!ok(b.id)||b.id===currentUser.id)return res.status(400).json({error:'不能停用当前登录账号'});
   const target=await db.query("SELECT role FROM app_users WHERE id=$1",[b.id]);if(target.rows[0]?.role==='system_admin'&&!isSystemAdmin)return res.status(403).json({error:'只有系统管理员可以管理系统管理员账号'});if(target.rows[0]?.role==='system_admin'&&!b.active){const n=await db.query("SELECT count(*)::int AS n FROM app_users WHERE role='system_admin' AND active=true");if(Number(n.rows[0].n)<=1)return res.status(409).json({error:'不能停用最后一名系统管理员'});}
   const r=await db.query("UPDATE app_users SET active=$2 WHERE id=$1 AND ($2=false OR NOT EXISTS(SELECT 1 FROM members WHERE members.id=app_users.member_id AND members.status='left')) RETURNING id,username,active",[b.id,!!b.active]);
   if(!r.rows.length)return res.status(409).json({error:'该会员已退出，不能重新启用账号；请先在会员档案恢复状态'});
   if(!b.active)await db.query("DELETE FROM app_sessions WHERE user_id=$1",[b.id]);
   return res.json({user:r.rows[0]});
  }
  if(action==='add_member'){
   if(!ok(b.name)) return res.status(400).json({error:'请填写会员姓名'});
   const r=await db.query("INSERT INTO members(member_no,name,phone,email,joined_on,notes,photo_url) VALUES(COALESCE(NULLIF(trim($1),''),lpad(nextval('member_number_seq')::text,4,'0')),$2,$3,$4,COALESCE($5::date,CURRENT_DATE),$6,$7) RETURNING *",[b.member_no||'',b.name.trim(),b.phone||'',b.email||'',b.joined_on||null,b.notes||'',b.photo_url||'']); return res.json({member:r.rows[0]});
  }
  if(action==='bulk_add_members'){
   if(!Array.isArray(b.members)||!b.members.length)return res.status(400).json({error:'请先填写批量会员资料'});
   if(b.members.length>500)return res.status(400).json({error:'单次最多添加500位会员'});
   const added=[];
   for(const item of b.members){
    if(!ok(item.name))continue;
    const r=await db.query("INSERT INTO members(member_no,name,phone,joined_on) VALUES(lpad(nextval('member_number_seq')::text,4,'0'),$1,$2,COALESCE($3::date,CURRENT_DATE)) RETURNING *",[item.name.trim(),item.phone||'',item.joined_on||null]);
    added.push(r.rows[0]);
   }
   return res.json({members:added,count:added.length});
  }
  if(action==='delete_member'){
   if(!ok(b.id))return res.status(400).json({error:'会员编号无效'});
   await db.query("DELETE FROM group_roles WHERE member_id=$1",[b.id]);
   await db.query("DELETE FROM dues WHERE member_id=$1",[b.id]);
   await db.query("DELETE FROM attendance WHERE member_id=$1",[b.id]);
   await db.query("DELETE FROM member_status_history WHERE member_id=$1",[b.id]);
   const r=await db.query("DELETE FROM members WHERE id=$1 RETURNING id",[b.id]);
   if(!r.rows.length)return res.status(404).json({error:'找不到该会员'});
   return res.json({deleted:true});
  }
  if(action==='edit_member'){
   if(!ok(b.id)||!ok(b.name)) return res.status(400).json({error:'会员资料不完整'});
   const r=await db.query("UPDATE members SET member_no=$2,name=$3,phone=$4,email=$5,joined_on=COALESCE($6::date,joined_on),notes=$7,photo_url=$8,updated_at=now() WHERE id=$1 RETURNING *",[b.id,b.member_no||null,b.name.trim(),b.phone||'',b.email||'',b.joined_on||null,b.notes||'',b.photo_url||'']); return res.json({member:r.rows[0]});
  }
  if(action==='set_status'){
   if(!['active','left','expelled','suspended'].includes(b.status))return res.status(400).json({error:'会员状态无效'});
   const old=await db.query("SELECT status FROM members WHERE id=$1",[b.id]); if(!old.rows.length)return res.status(404).json({error:'找不到会员'});
   await db.query("INSERT INTO member_status_history(member_id,old_status,new_status,reason) VALUES($1,$2,$3,$4)",[b.id,old.rows[0].status,b.status,b.reason||'']);
   const r=await db.query("UPDATE members SET status=$2,updated_at=now() WHERE id=$1 RETURNING *",[b.id,b.status]); if(b.status==='left'){await db.query("UPDATE app_users SET active=false WHERE member_id=$1",[b.id]);await db.query("DELETE FROM app_sessions WHERE user_id IN (SELECT id FROM app_users WHERE member_id=$1)",[b.id]);await db.query("UPDATE member_invites SET used_at=now() WHERE member_id=$1 AND used_at IS NULL",[b.id]);} return res.json({member:r.rows[0],account_deactivated:b.status==='left'});
  }
  if(action==='add_group'){
   if(!ok(b.name))return res.status(400).json({error:'请填写小组名称'});
   const r=await db.query("INSERT INTO groups(name,description) VALUES($1,$2) RETURNING *",[b.name.trim(),b.description||'']); return res.json({group:r.rows[0]});
  }
  if(action==='assign_role'){
   if(!['leader','deputy','member'].includes(b.role))return res.status(400).json({error:'职务无效'});
   if(b.role!=='member') await db.query("DELETE FROM group_roles WHERE group_id=$1 AND role=$2 AND member_id<>$3",[b.group_id,b.role,b.member_id]);
   const r=await db.query("INSERT INTO group_roles(group_id,member_id,role) VALUES($1,$2,$3) ON CONFLICT(group_id,member_id) DO UPDATE SET role=EXCLUDED.role RETURNING *",[b.group_id,b.member_id,b.role]); return res.json({assignment:r.rows[0]});
  }
  if(action==='bulk_manage_group_members'){
   if(currentUser.role==='group_leader'&&b.group_id!==currentUser.group_id)return res.status(403).json({error:'不能管理其他小组'});
   if(!ok(b.group_id)||!Array.isArray(b.member_ids)||!b.member_ids.length)return res.status(400).json({error:'请选择小组和会员'});
   if(b.member_ids.length>500)return res.status(400).json({error:'单次最多管理500位会员'});
   if(!['add','remove'].includes(b.operation))return res.status(400).json({error:'操作类型无效'});
   let changed=0;
   for(const memberId of b.member_ids){
    if(b.operation==='add'){
     const r=await db.query("INSERT INTO group_roles(group_id,member_id,role) SELECT $1,m.id,'member' FROM members m WHERE m.id=$2 AND ($3='admin' OR (EXISTS(SELECT 1 FROM app_users au WHERE au.member_id=m.id AND au.active=true) AND NOT EXISTS(SELECT 1 FROM group_roles other WHERE other.member_id=m.id AND other.group_id<>$1))) ON CONFLICT(group_id,member_id) DO NOTHING RETURNING id",[b.group_id,memberId]);
     changed+=r.rowCount||0;
    }else{
     const r=await db.query("DELETE FROM group_roles WHERE group_id=$1 AND member_id=$2 AND ($3='admin' OR role='member') RETURNING id",[b.group_id,memberId,currentUser.role==='system_admin'?'admin':currentUser.role]);
     changed+=r.rowCount||0;
    }
   }
   return res.json({changed,operation:b.operation});
  }
  if(action==='record_dues'){
   if(currentUser.role==='group_leader'){const allowed=await db.query("SELECT 1 FROM group_roles WHERE group_id=$1 AND member_id=$2",[currentUser.group_id,b.member_id]);if(!allowed.rows.length)return res.status(403).json({error:'只能登记自己小组成员的会费'});}
   if(!ok(b.member_id)||!ok(b.period)||Number(b.amount)<0||Number(b.paid_amount)<0)return res.status(400).json({error:'会费资料不正确'});
   const r=await db.query("INSERT INTO dues(member_id,period,amount,paid_amount,paid_on,method,note) VALUES($1,$2,$3,$4,CASE WHEN $4::numeric>0 THEN COALESCE($5::date,CURRENT_DATE) ELSE NULL END,$6,$7) RETURNING *",[b.member_id,b.period,Number(b.amount),Number(b.paid_amount),b.paid_on||null,b.method||'',b.note||'']); return res.json({due:r.rows[0]});
  }
  if(action==='add_event'){
   if(!ok(b.title)||!ok(b.event_date))return res.status(400).json({error:'请填写活动名称和日期'});
   const r=await db.query("INSERT INTO events(title,event_date,location,note,event_type) VALUES($1,$2,$3,$4,$5) RETURNING *",[b.title,b.event_date,b.location||'',b.note||'',b.event_type||'match']); return res.json({event:r.rows[0]});
  }
  if(action==='mark_attendance'){
   if(currentUser.role==='group_leader'){const allowed=await db.query("SELECT 1 FROM group_roles WHERE group_id=$1 AND member_id=$2",[currentUser.group_id,b.member_id]);if(!allowed.rows.length)return res.status(403).json({error:'只能登记自己小组成员的考勤'});}
   if(!['present','absent','excused','not_registered','suspended'].includes(b.status))return res.status(400).json({error:'考勤状态无效'});
   const r=await db.query("INSERT INTO attendance(event_id,member_id,status,note) VALUES($1,$2,$3,$4) ON CONFLICT(event_id,member_id) DO UPDATE SET status=EXCLUDED.status,note=EXCLUDED.note,marked_at=now() RETURNING *",[b.event_id,b.member_id,b.status,b.note||'']); return res.json({attendance:r.rows[0]});
  }
  return res.status(400).json({error:'未知操作'});
 } catch(e){ return res.status(400).json({error:e.message||'操作失败'}); }
}),0),1),true);
   END $`;
   await db.query(restoreSql);
   await db.query("DELETE FROM app_sessions WHERE user_id<>$1",[currentUser.id]);
   return res.json({ok:true,message:'数据恢复完成；其他账号需要重新登录'});
  }
  if(action==='system_admin_create_handover'){
   if(!isSystemAdmin)return res.status(403).json({error:'仅系统管理员可创建交接'});
   if(!ok(b.incoming_user_id)||!ok(b.summary))return res.status(400).json({error:'请选择接任账号并填写交接摘要'});
   const r=await db.query("INSERT INTO system_handover_records(outgoing_user_id,incoming_user_id,summary,created_by) SELECT $1,u.id,$3,$1 FROM app_users u WHERE u.id=$2 AND u.active=true RETURNING id,status,created_at",[currentUser.id,b.incoming_user_id,String(b.summary).slice(0,4000)]);
   if(!r.rows.length)return res.status(404).json({error:'接任账号不存在或已停用'});
   return res.json({handover:r.rows[0]});
  }
  if(action==='system_admin_accept_handover'){
   if(!isSystemAdmin)return res.status(403).json({error:'仅系统管理员可确认交接'});
   const r=await db.query("UPDATE system_handover_records SET status='accepted',accepted_at=now() WHERE id=$1 AND incoming_user_id=$2 AND status='pending' RETURNING id,status,accepted_at",[b.id,currentUser.id]);
   if(!r.rows.length)return res.status(404).json({error:'没有找到分配给当前账号的待确认交接'});
   return res.json({handover:r.rows[0]});
  }
  if(action==='mark_notification_read'){
   await db.query("UPDATE user_notifications SET read_at=COALESCE(read_at,now()) WHERE id=$1 AND user_id=$2",[b.id,currentUser.id]);
   return res.json({ok:true});
  }
  if(action==='mark_all_notifications_read'){
   await db.query("UPDATE user_notifications SET read_at=now() WHERE user_id=$1 AND read_at IS NULL",[currentUser.id]);
   return res.json({ok:true});
  }
  if(action==='send_notification'){
   if(!['admin','system_admin','group_leader'].includes(currentUser.role))return res.status(403).json({error:'只有管理员或组长可以发送通知'});
   if(!ok(b.title)||!ok(b.body))return res.status(400).json({error:'请填写通知标题和内容'});
   if(currentUser.role==='group_leader'){
    const r=await db.query("INSERT INTO user_notifications(user_id,title,body,category,sender_id) SELECT DISTINCT au.id,$1,$2,'group',$3 FROM app_users au JOIN group_roles gr ON gr.member_id=au.member_id WHERE gr.group_id=$4 AND au.active=true",[String(b.title).trim(),String(b.body).trim(),currentUser.id,currentUser.group_id]);
    return res.json({sent:r.rowCount||0});
   }
   const target=['all','member','group_leader','admin','system_admin'].includes(b.target)?b.target:'all';
   const r=await db.query("INSERT INTO user_notifications(user_id,title,body,category,sender_id) SELECT id,$1,$2,'general',$3 FROM app_users WHERE active=true AND ($4='all' OR role=$4)",[String(b.title).trim(),String(b.body).trim(),currentUser.id,target]);
   return res.json({sent:r.rowCount||0});
  }
  if(currentUser.role==='group_leader'&&!['bulk_manage_group_members','record_dues','mark_attendance','send_notification','mark_notification_read','mark_all_notifications_read'].includes(action))return res.status(403).json({error:'组长只能管理自己小组的组员、会费和考勤'});
  if(action==='create_group_leader_invite'){
   if(!ok(b.member_id)||!ok(b.group_id))return res.status(400).json({error:'请选择组长会员档案和负责小组'});
   const member=await db.query("SELECT id,name,member_no FROM members WHERE id=$1",[b.member_id]);
   const group=await db.query("SELECT id,name FROM groups WHERE id=$1",[b.group_id]);
   if(!member.rows.length||!group.rows.length)return res.status(404).json({error:'找不到会员或小组'});
   const linked=await db.query("SELECT id FROM app_users WHERE member_id=$1",[b.member_id]);
   if(linked.rows.length)return res.status(409).json({error:'该会员已经拥有账号'});
   await db.query("DELETE FROM group_roles WHERE group_id=$1 AND role='leader' AND member_id<>$2",[b.group_id,b.member_id]);
   await db.query("INSERT INTO group_roles(group_id,member_id,role) VALUES($1,$2,'leader') ON CONFLICT(group_id,member_id) DO UPDATE SET role='leader'",[b.group_id,b.member_id]);
   await db.query("UPDATE member_invites SET used_at=now() WHERE member_id=$1 AND used_at IS NULL",[b.member_id]);
   const code=inviteCode();
   await db.query("INSERT INTO member_invites(member_id,code_hash,expires_at,invite_role,group_id) VALUES($1,$2,now()+interval '30 days','group_leader',$3)",[b.member_id,await tokenHash(code),b.group_id]);
   return res.json({code,member:member.rows[0],group:group.rows[0],expires_in_days:30});
  }
  if(action==='create_invite'){
   if(!ok(b.member_id))return res.status(400).json({error:'请选择要邀请的会员'});
   const member=await db.query("SELECT id,name,member_no FROM members WHERE id=$1",[b.member_id]);
   if(!member.rows.length)return res.status(404).json({error:'找不到该会员档案'});
   const linked=await db.query("SELECT id FROM app_users WHERE member_id=$1",[b.member_id]);
   if(linked.rows.length)return res.status(409).json({error:'该会员已经拥有账号'});
   await db.query("UPDATE member_invites SET used_at=now() WHERE member_id=$1 AND used_at IS NULL",[b.member_id]);
   const code=inviteCode();
   await db.query("INSERT INTO member_invites(member_id,code_hash,expires_at) VALUES($1,$2,now()+interval '30 days')",[b.member_id,await tokenHash(code)]);
   return res.json({code,member:member.rows[0],expires_in_days:30});
  }
  if(action==='create_user'){
   if(b.role==='member')return res.status(400).json({error:'普通会员必须使用一次性邀请码注册'});
   if(!/^[a-zA-Z0-9_]{3,32}$/.test(b.username||'')||(b.password||'').length<10||!['admin','member'].includes(b.role))return res.status(400).json({error:'用户名需3-32位字母、数字或下划线，密码至少10位，并选择有效权限'});if(b.role==='member'&&!ok(b.member_id))return res.status(400).json({error:'普通成员账号必须关联一位会员档案'});if(b.role==='member'){const linked=await db.query("SELECT id FROM app_users WHERE member_id=$1",[b.member_id]);if(linked.rows.length)return res.status(409).json({error:'该会员已经关联账号'});}
   const salt=crypto.randomUUID()+crypto.randomUUID();
   const key=await crypto.subtle.importKey('raw',enc.encode(b.password),'PBKDF2',false,['deriveBits']);
   const bits=await crypto.subtle.deriveBits({name:'PBKDF2',salt:enc.encode(salt),iterations:210000,hash:'SHA-256'},key,256);
   const hash=b64(bits);
   const r=await db.query("INSERT INTO app_users(username,password_hash,password_salt,role,member_id) VALUES($1,$2,$3,$4,$5) RETURNING id,username,role,member_id,active,created_at",[b.username,hash,salt,b.role,b.role==='member'?b.member_id:null]);
   return res.json({user:r.rows[0]});
  }
  if(action==='delete_user'){
   if(!ok(b.id)||b.id===currentUser.id)return res.status(400).json({error:'不能删除当前登录账号'});
   const target=await db.query("SELECT role FROM app_users WHERE id=$1",[b.id]);
   if(target.rows[0]?.role==='system_admin'&&!isSystemAdmin)return res.status(403).json({error:'只有系统管理员可以管理系统管理员账号'});
   if(target.rows[0]?.role==='system_admin'){const n=await db.query("SELECT count(*)::int AS n FROM app_users WHERE role='system_admin' AND active=true");if(Number(n.rows[0].n)<=1)return res.status(409).json({error:'不能删除最后一名系统管理员'});}
   const r=await db.query("DELETE FROM app_users WHERE id=$1 RETURNING id",[b.id]);
   return res.json({deleted:r.rows.length>0});
  }
  if(action==='set_user_active'){
   if(!ok(b.id)||b.id===currentUser.id)return res.status(400).json({error:'不能停用当前登录账号'});
   const target=await db.query("SELECT role FROM app_users WHERE id=$1",[b.id]);if(target.rows[0]?.role==='system_admin'&&!isSystemAdmin)return res.status(403).json({error:'只有系统管理员可以管理系统管理员账号'});if(target.rows[0]?.role==='system_admin'&&!b.active){const n=await db.query("SELECT count(*)::int AS n FROM app_users WHERE role='system_admin' AND active=true");if(Number(n.rows[0].n)<=1)return res.status(409).json({error:'不能停用最后一名系统管理员'});}
   const r=await db.query("UPDATE app_users SET active=$2 WHERE id=$1 AND ($2=false OR NOT EXISTS(SELECT 1 FROM members WHERE members.id=app_users.member_id AND members.status='left')) RETURNING id,username,active",[b.id,!!b.active]);
   if(!r.rows.length)return res.status(409).json({error:'该会员已退出，不能重新启用账号；请先在会员档案恢复状态'});
   if(!b.active)await db.query("DELETE FROM app_sessions WHERE user_id=$1",[b.id]);
   return res.json({user:r.rows[0]});
  }
  if(action==='add_member'){
   if(!ok(b.name)) return res.status(400).json({error:'请填写会员姓名'});
   const r=await db.query("INSERT INTO members(member_no,name,phone,email,joined_on,notes,photo_url) VALUES(COALESCE(NULLIF(trim($1),''),lpad(nextval('member_number_seq')::text,4,'0')),$2,$3,$4,COALESCE($5::date,CURRENT_DATE),$6,$7) RETURNING *",[b.member_no||'',b.name.trim(),b.phone||'',b.email||'',b.joined_on||null,b.notes||'',b.photo_url||'']); return res.json({member:r.rows[0]});
  }
  if(action==='bulk_add_members'){
   if(!Array.isArray(b.members)||!b.members.length)return res.status(400).json({error:'请先填写批量会员资料'});
   if(b.members.length>500)return res.status(400).json({error:'单次最多添加500位会员'});
   const added=[];
   for(const item of b.members){
    if(!ok(item.name))continue;
    const r=await db.query("INSERT INTO members(member_no,name,phone,joined_on) VALUES(lpad(nextval('member_number_seq')::text,4,'0'),$1,$2,COALESCE($3::date,CURRENT_DATE)) RETURNING *",[item.name.trim(),item.phone||'',item.joined_on||null]);
    added.push(r.rows[0]);
   }
   return res.json({members:added,count:added.length});
  }
  if(action==='delete_member'){
   if(!ok(b.id))return res.status(400).json({error:'会员编号无效'});
   await db.query("DELETE FROM group_roles WHERE member_id=$1",[b.id]);
   await db.query("DELETE FROM dues WHERE member_id=$1",[b.id]);
   await db.query("DELETE FROM attendance WHERE member_id=$1",[b.id]);
   await db.query("DELETE FROM member_status_history WHERE member_id=$1",[b.id]);
   const r=await db.query("DELETE FROM members WHERE id=$1 RETURNING id",[b.id]);
   if(!r.rows.length)return res.status(404).json({error:'找不到该会员'});
   return res.json({deleted:true});
  }
  if(action==='edit_member'){
   if(!ok(b.id)||!ok(b.name)) return res.status(400).json({error:'会员资料不完整'});
   const r=await db.query("UPDATE members SET member_no=$2,name=$3,phone=$4,email=$5,joined_on=COALESCE($6::date,joined_on),notes=$7,photo_url=$8,updated_at=now() WHERE id=$1 RETURNING *",[b.id,b.member_no||null,b.name.trim(),b.phone||'',b.email||'',b.joined_on||null,b.notes||'',b.photo_url||'']); return res.json({member:r.rows[0]});
  }
  if(action==='set_status'){
   if(!['active','left','expelled','suspended'].includes(b.status))return res.status(400).json({error:'会员状态无效'});
   const old=await db.query("SELECT status FROM members WHERE id=$1",[b.id]); if(!old.rows.length)return res.status(404).json({error:'找不到会员'});
   await db.query("INSERT INTO member_status_history(member_id,old_status,new_status,reason) VALUES($1,$2,$3,$4)",[b.id,old.rows[0].status,b.status,b.reason||'']);
   const r=await db.query("UPDATE members SET status=$2,updated_at=now() WHERE id=$1 RETURNING *",[b.id,b.status]); if(b.status==='left'){await db.query("UPDATE app_users SET active=false WHERE member_id=$1",[b.id]);await db.query("DELETE FROM app_sessions WHERE user_id IN (SELECT id FROM app_users WHERE member_id=$1)",[b.id]);await db.query("UPDATE member_invites SET used_at=now() WHERE member_id=$1 AND used_at IS NULL",[b.id]);} return res.json({member:r.rows[0],account_deactivated:b.status==='left'});
  }
  if(action==='add_group'){
   if(!ok(b.name))return res.status(400).json({error:'请填写小组名称'});
   const r=await db.query("INSERT INTO groups(name,description) VALUES($1,$2) RETURNING *",[b.name.trim(),b.description||'']); return res.json({group:r.rows[0]});
  }
  if(action==='assign_role'){
   if(!['leader','deputy','member'].includes(b.role))return res.status(400).json({error:'职务无效'});
   if(b.role!=='member') await db.query("DELETE FROM group_roles WHERE group_id=$1 AND role=$2 AND member_id<>$3",[b.group_id,b.role,b.member_id]);
   const r=await db.query("INSERT INTO group_roles(group_id,member_id,role) VALUES($1,$2,$3) ON CONFLICT(group_id,member_id) DO UPDATE SET role=EXCLUDED.role RETURNING *",[b.group_id,b.member_id,b.role]); return res.json({assignment:r.rows[0]});
  }
  if(action==='bulk_manage_group_members'){
   if(currentUser.role==='group_leader'&&b.group_id!==currentUser.group_id)return res.status(403).json({error:'不能管理其他小组'});
   if(!ok(b.group_id)||!Array.isArray(b.member_ids)||!b.member_ids.length)return res.status(400).json({error:'请选择小组和会员'});
   if(b.member_ids.length>500)return res.status(400).json({error:'单次最多管理500位会员'});
   if(!['add','remove'].includes(b.operation))return res.status(400).json({error:'操作类型无效'});
   let changed=0;
   for(const memberId of b.member_ids){
    if(b.operation==='add'){
     const r=await db.query("INSERT INTO group_roles(group_id,member_id,role) SELECT $1,m.id,'member' FROM members m WHERE m.id=$2 AND ($3='admin' OR (EXISTS(SELECT 1 FROM app_users au WHERE au.member_id=m.id AND au.active=true) AND NOT EXISTS(SELECT 1 FROM group_roles other WHERE other.member_id=m.id AND other.group_id<>$1))) ON CONFLICT(group_id,member_id) DO NOTHING RETURNING id",[b.group_id,memberId]);
     changed+=r.rowCount||0;
    }else{
     const r=await db.query("DELETE FROM group_roles WHERE group_id=$1 AND member_id=$2 AND ($3='admin' OR role='member') RETURNING id",[b.group_id,memberId,currentUser.role==='system_admin'?'admin':currentUser.role]);
     changed+=r.rowCount||0;
    }
   }
   return res.json({changed,operation:b.operation});
  }
  if(action==='record_dues'){
   if(currentUser.role==='group_leader'){const allowed=await db.query("SELECT 1 FROM group_roles WHERE group_id=$1 AND member_id=$2",[currentUser.group_id,b.member_id]);if(!allowed.rows.length)return res.status(403).json({error:'只能登记自己小组成员的会费'});}
   if(!ok(b.member_id)||!ok(b.period)||Number(b.amount)<0||Number(b.paid_amount)<0)return res.status(400).json({error:'会费资料不正确'});
   const r=await db.query("INSERT INTO dues(member_id,period,amount,paid_amount,paid_on,method,note) VALUES($1,$2,$3,$4,CASE WHEN $4::numeric>0 THEN COALESCE($5::date,CURRENT_DATE) ELSE NULL END,$6,$7) RETURNING *",[b.member_id,b.period,Number(b.amount),Number(b.paid_amount),b.paid_on||null,b.method||'',b.note||'']); return res.json({due:r.rows[0]});
  }
  if(action==='add_event'){
   if(!ok(b.title)||!ok(b.event_date))return res.status(400).json({error:'请填写活动名称和日期'});
   const r=await db.query("INSERT INTO events(title,event_date,location,note,event_type) VALUES($1,$2,$3,$4,$5) RETURNING *",[b.title,b.event_date,b.location||'',b.note||'',b.event_type||'match']); return res.json({event:r.rows[0]});
  }
  if(action==='mark_attendance'){
   if(currentUser.role==='group_leader'){const allowed=await db.query("SELECT 1 FROM group_roles WHERE group_id=$1 AND member_id=$2",[currentUser.group_id,b.member_id]);if(!allowed.rows.length)return res.status(403).json({error:'只能登记自己小组成员的考勤'});}
   if(!['present','absent','excused','not_registered','suspended'].includes(b.status))return res.status(400).json({error:'考勤状态无效'});
   const r=await db.query("INSERT INTO attendance(event_id,member_id,status,note) VALUES($1,$2,$3,$4) ON CONFLICT(event_id,member_id) DO UPDATE SET status=EXCLUDED.status,note=EXCLUDED.note,marked_at=now() RETURNING *",[b.event_id,b.member_id,b.status,b.note||'']); return res.json({attendance:r.rows[0]});
  }
  return res.status(400).json({error:'未知操作'});
 } catch(e){ return res.status(400).json({error:e.message||'操作失败'}); }
}