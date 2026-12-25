const allowedOrigin='https://marsel-studio.github.io';
const setupHash = 'REPLACE_WITH_SHA256_OF_RANDOM_SETUP_KEY';
const hex=b=>Array.from(new Uint8Array(b),v=>v.toString(16).padStart(2,'0')).join('');
async function hash(t){return hex(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(t)))}
function token(){return hex(crypto.getRandomValues(new Uint8Array(24)))}
function random(n){const a=new Uint32Array(1),limit=Math.floor(4294967296/n)*n;do{crypto.getRandomValues(a)}while(a[0]>=limit);return a[0]%n}
function shuffle(a){a=[...a];for(let i=a.length-1;i>0;i--){const j=random(i+1);[a[i],a[j]]=[a[j],a[i]]}return a}
function derange(ids){let out;do{out=shuffle(ids)}while(out.some((id,i)=>id===ids[i]));return out}
function reply(body,status=200){return new Response(JSON.stringify(body),{status,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','Access-Control-Allow-Origin':allowedOrigin,'Access-Control-Allow-Methods':'GET,POST,OPTIONS','Access-Control-Allow-Headers':'Content-Type','Vary':'Origin','X-Content-Type-Options':'nosniff'}})}
function err(msg,status=400){return reply({error:msg},status)}
function valid(s){return typeof s==='string'&&/^[a-f0-9]{48}$/.test(s)}
async function getEvent(db,id){return valid(id)?db.prepare('SELECT id,admin_hash FROM events WHERE id=?').bind(id).first():null}
async function rate(db,id,bucket,lim){const w=Math.floor(Date.now()/900000);const x=await db.prepare('INSERT INTO attempts(event_id,bucket,window,count) VALUES (?,?,?,1) ON CONFLICT(event_id,bucket,window) DO UPDATE SET count=count+1 RETURNING count').bind(id,bucket,w).first();return x.count<=lim}
async function checkParticipant(db,event,id,pin,ip){if(!valid(id)||typeof pin!=='string'||!/^\d{3}$/.test(pin))return null;if(!await rate(db,event,'ip:'+ip,100)||!await rate(db,event,'p:'+id,8))return 'limited';const p=await db.prepare('SELECT id,name,pin_hash,target_id,drawn_at FROM participants WHERE event_id=? AND id=?').bind(event,id).first();if(!p||p.pin_hash!==await hash(event+':'+id+':'+pin))return null;return p}
export default {async fetch(req,env){try{
 const url=new URL(req.url),path=url.pathname,db=env.DB;
 if(req.method==='OPTIONS')return new Response(null,{status:204,headers:{'Access-Control-Allow-Origin':allowedOrigin,'Access-Control-Allow-Methods':'GET,POST,OPTIONS','Access-Control-Allow-Headers':'Content-Type','Access-Control-Max-Age':'3600'}});
 if(path==='/'||path==='/health')return reply({ok:true,service:'secret-santa'});
 if(req.method!=='POST')return err('Не найдено',404);
 const body=await req.json();
 if(path==='/api/setup'){
  if(typeof body.key!=='string'||await hash(body.key)!==setupHash)return err('Нет доступа',403);
  const names=Array.isArray(body.names)?body.names.map(x=>typeof x==='string'?x.trim():''):[];
  if(names.length!==12||names.some(n=>!n||n.length>80)||new Set(names.map(n=>n.toLocaleLowerCase())).size!==12)return err('Нужно ровно 12 разных имён.');
  const event=token(),admin=token(),ids=names.map(()=>token()),targets=derange(ids),pins=shuffle(Array.from({length:1000},(_,i)=>String(i).padStart(3,'0'))).slice(0,12);
  const statements=[db.prepare('INSERT INTO events(id,admin_hash) VALUES (?,?)').bind(event,await hash(admin))];
  for(let i=0;i<names.length;i++)statements.push(db.prepare('INSERT INTO participants(event_id,id,name,pin_hash,target_id) VALUES (?,?,?,?,?)').bind(event,ids[i],names[i],await hash(event+':'+ids[i]+':'+pins[i]),targets[i]));
  await db.batch(statements);return reply({event,admin,participants:names.map((name,i)=>({name,id:ids[i],pin:pins[i]}))});
 }
 const e=await getEvent(db,body.event);if(!e)return err('Жеребьёвка не найдена. Проверьте ссылку.',404);
 if(path==='/api/list'){
  const p=await db.prepare('SELECT id,name FROM participants WHERE event_id=? ORDER BY name').bind(e.id).all();return reply({participants:p.results});
 }
 if(path==='/api/reset'){
  if(!valid(body.admin)||await hash(body.admin)!==e.admin_hash||body.confirm!=='RESET')return err('Нет доступа',403);
  const rows=(await db.prepare('SELECT id FROM participants WHERE event_id=? ORDER BY id').bind(e.id).all()).results;
  if(rows.length!==12)return err('Список участников не найден.',409);
  const ids=rows.map(x=>x.id),targets=derange(ids),q=[db.prepare("UPDATE participants SET target_id='reset-'||id,drawn_at=NULL WHERE event_id=?").bind(e.id)];
  for(let i=0;i<ids.length;i++)q.push(db.prepare('UPDATE participants SET target_id=? WHERE event_id=? AND id=?').bind(targets[i],e.id,ids[i]));
  await db.batch(q);await db.prepare('DELETE FROM attempts WHERE event_id=?').bind(e.id).run();return reply({ok:true,count:ids.length});
 }
 if(path==='/api/admin'){
  if(!valid(body.admin)||await hash(body.admin)!==e.admin_hash)return err('Нет доступа',403);
  const unlockAt='2026-12-31T10:00:00.000Z';
  const stats=await db.prepare('SELECT COUNT(*) AS total,COALESCE(SUM(CASE WHEN drawn_at IS NOT NULL THEN 1 ELSE 0 END),0) AS drawn FROM participants WHERE event_id=?').bind(e.id).first();
  if(Date.now()<Date.parse(unlockAt))return reply({locked:true,unlock_at:unlockAt,total:stats.total,drawn:stats.drawn});
  const r=await db.prepare('SELECT p.name AS giver,CASE WHEN p.drawn_at IS NOT NULL THEN t.name ELSE NULL END AS recipient,p.drawn_at AS drawn_at FROM participants p JOIN participants t ON p.event_id=t.event_id AND p.target_id=t.id WHERE p.event_id=? ORDER BY p.name').bind(e.id).all();return reply({locked:false,unlock_at:unlockAt,total:stats.total,drawn:stats.drawn,results:r.results});
 }
 if(path==='/api/login'||path==='/api/draw'){
  const p=await checkParticipant(db,e.id,body.id,body.pin,req.headers.get('CF-Connecting-IP')||'unknown');if(p==='limited')return err('Слишком много попыток. Попробуйте через 15 минут.',429);if(!p)return err('Неверное имя или код.',401);
  const draw=path==='/api/draw';let drawn=p.drawn_at,firstDraw=false;if(draw){const row=await db.prepare("UPDATE participants SET drawn_at=datetime('now') WHERE event_id=? AND id=? AND drawn_at IS NULL RETURNING drawn_at").bind(e.id,p.id).first();firstDraw=!!row;drawn=row?.drawn_at||(await db.prepare('SELECT drawn_at FROM participants WHERE event_id=? AND id=?').bind(e.id,p.id).first())?.drawn_at;}
  const recipient=drawn?await db.prepare('SELECT name FROM participants WHERE event_id=? AND id=?').bind(e.id,p.target_id).first():null;
  const eligible=await db.prepare('SELECT q.name FROM participants q WHERE q.event_id=? AND q.id<>? ORDER BY q.name').bind(e.id,p.id).all();
  return reply({name:p.name,drawn:!!drawn,first_draw:firstDraw,recipient:recipient?.name||null,options:eligible.results.map(x=>x.name)});
 }
 return err('Не найдено',404);
 }catch(e){console.error(e.message);return err('Сервис временно недоступен. Попробуйте позже.',500)}}};
