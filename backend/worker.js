const allowedOrigin='https://marsel-studio.github.io';
const setupHash='REPLACE_WITH_SHA256_OF_RANDOM_SETUP_KEY';
const hex=b=>Array.from(new Uint8Array(b),v=>v.toString(16).padStart(2,'0')).join('');
async function hash(t){return hex(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(t)))}
const enc=new TextEncoder(),dec=new TextDecoder();
function fromHex(s){if(typeof s!=='string'||!/^[a-f0-9]+$/.test(s)||s.length%2)throw Error('Invalid encrypted data');return Uint8Array.from(s.match(/../g),x=>parseInt(x,16))}
async function keys(env){const raw=env.SANTA_ENCRYPTION_KEY;if(typeof raw!=='string'||!/^([a-f0-9]{64})$/.test(raw))throw Error('Encryption key unavailable');const base=await crypto.subtle.importKey('raw',fromHex(raw),'HKDF',false,['deriveKey']);const salt=enc.encode('secret-santa-v1');return {aes:await crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt,info:enc.encode('pairs')},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt']),mac:await crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt,info:enc.encode('indexes')},base,{name:'HMAC',hash:'SHA-256',length:256},false,['sign'])}}
async function mac(k,v){return hex(await crypto.subtle.sign('HMAC',k.mac,enc.encode(v)))}
async function sealTarget(k,event,giver,target){if(!valid(target)||giver===target)throw Error('Invalid assignment');const iv=crypto.getRandomValues(new Uint8Array(12));const cipher=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode(event+':'+giver)},k.aes,enc.encode(target));return {tag:'v1:'+await mac(k,'target:'+event+':'+target),cipher:hex(iv)+':'+hex(cipher)}}
async function openTarget(k,event,giver,row){if(!row.target_cipher)throw Error('Assignment not sealed');const parts=row.target_cipher.split(':');const id=dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:fromHex(parts[0]),additionalData:enc.encode(event+':'+giver)},k.aes,fromHex(parts[1])));if(!valid(id)||giver===id||row.target_id!=='v1:'+await mac(k,'target:'+event+':'+id))throw Error('Invalid sealed assignment');return id}
async function sealPin(k,event,id,h){return h.startsWith('v1:')?h:'v1:'+await mac(k,'pin:'+event+':'+id+':'+h)}
async function sealEvent(db,k,event){
 const rows=(await db.prepare('SELECT id,target_id,target_cipher,pin_hash FROM participants WHERE event_id=? ORDER BY id').bind(event).all()).results;
 const q=[];for(const row of rows){if(row.target_cipher){if(!row.pin_hash.startsWith('v1:'))q.push(db.prepare('UPDATE participants SET pin_hash=? WHERE event_id=? AND id=? AND pin_hash=?').bind(await sealPin(k,event,row.id,row.pin_hash),event,row.id,row.pin_hash));continue}const sealed=await sealTarget(k,event,row.id,row.target_id);q.push(db.prepare('UPDATE participants SET target_id=?,target_cipher=?,pin_hash=? WHERE event_id=? AND id=? AND target_id=? AND target_cipher IS NULL').bind(sealed.tag,sealed.cipher,await sealPin(k,event,row.id,row.pin_hash),event,row.id,row.target_id))}
 if(q.length)await db.batch(q);return rows.length
}
function token(){return hex(crypto.getRandomValues(new Uint8Array(24)))}
function random(n){const a=new Uint32Array(1),limit=Math.floor(4294967296/n)*n;do{crypto.getRandomValues(a)}while(a[0]>=limit);return a[0]%n}
function shuffle(a){a=[...a];for(let i=a.length-1;i>0;i--){const j=random(i+1);[a[i],a[j]]=[a[j],a[i]]}return a}
function derange(ids){let out;do{out=shuffle(ids)}while(out.some((id,i)=>id===ids[i]));return out}
function reply(body,status=200){return new Response(JSON.stringify(body),{status,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','Access-Control-Allow-Origin':allowedOrigin,'Access-Control-Allow-Methods':'GET,POST,OPTIONS','Access-Control-Allow-Headers':'Content-Type','Vary':'Origin','X-Content-Type-Options':'nosniff'}})}
function err(msg,status=400){return reply({error:msg},status)}
function valid(s){return typeof s==='string'&&/^[a-f0-9]{48}$/.test(s)}
async function getEvent(db,id){return valid(id)?db.prepare('SELECT id,admin_hash FROM events WHERE id=?').bind(id).first():null}
async function rate(db,id,bucket,lim){const w=Math.floor(Date.now()/900000);const x=await db.prepare('INSERT INTO attempts(event_id,bucket,window,count) VALUES (?,?,?,1) ON CONFLICT(event_id,bucket,window) DO UPDATE SET count=count+1 RETURNING count').bind(id,bucket,w).first();return x.count<=lim}
async function checkParticipant(db,k,event,id,pin,ip){if(!valid(id)||typeof pin!=='string'||!/^\d{3}$/.test(pin))return null;if(!await rate(db,event,'ip:'+ip,100)||!await rate(db,event,'p:'+id,8))return 'limited';const p=await db.prepare('SELECT id,name,pin_hash,target_id,target_cipher,drawn_at FROM participants WHERE event_id=? AND id=?').bind(event,id).first();if(!p||p.pin_hash!==await sealPin(k,event,id,await hash(event+':'+id+':'+pin)))return null;return p}
export default {async fetch(req,env){try{
 const url=new URL(req.url),path=url.pathname,db=env.DB;
 if(req.method==='OPTIONS')return new Response(null,{status:204,headers:{'Access-Control-Allow-Origin':allowedOrigin,'Access-Control-Allow-Methods':'GET,POST,OPTIONS','Access-Control-Allow-Headers':'Content-Type','Access-Control-Max-Age':'3600'}});
 if(path==='/'||path==='/health')return reply({ok:true,service:'secret-santa'});
 if(req.method!=='POST')return err('Не найдено',404);
 const body=await req.json();
 const k=await keys(env);
 if(path==='/api/setup'){
  if(typeof body.key!=='string'||await hash(body.key)!==setupHash)return err('Нет доступа',403);
  const names=Array.isArray(body.names)?body.names.map(x=>typeof x==='string'?x.trim():''):[];
  if(names.length!==12||names.some(n=>!n||n.length>80)||new Set(names.map(n=>n.toLocaleLowerCase())).size!==12)return err('Нужно ровно 12 разных имён.');
  const event=token(),admin=token(),ids=names.map(()=>token()),targets=derange(ids),pins=shuffle(Array.from({length:1000},(_,i)=>String(i).padStart(3,'0'))).slice(0,12);
  const statements=[db.prepare('INSERT INTO events(id,admin_hash) VALUES (?,?)').bind(event,await hash(admin))];
  for(let i=0;i<names.length;i++){const sealed=await sealTarget(k,event,ids[i],targets[i]);statements.push(db.prepare('INSERT INTO participants(event_id,id,name,pin_hash,target_id,target_cipher) VALUES (?,?,?,?,?,?)').bind(event,ids[i],names[i],await sealPin(k,event,ids[i],await hash(event+':'+ids[i]+':'+pins[i])),sealed.tag,sealed.cipher))}
  await db.batch(statements);return reply({event,admin,participants:names.map((name,i)=>({name,id:ids[i],pin:pins[i]}))});
 }
 const e=await getEvent(db,body.event);if(!e)return err('Жеребьёвка не найдена. Проверьте ссылку.',404);
 if(path==='/api/list'){
  const p=await db.prepare('SELECT id,name FROM participants WHERE event_id=? ORDER BY name').bind(e.id).all();return reply({participants:p.results});
 }
 if(path==='/api/seal'){
  if(!valid(body.admin)||await hash(body.admin)!==e.admin_hash)return err('Нет доступа',403);
  await sealEvent(db,k,e.id);const r=await db.prepare("SELECT COUNT(*) AS total,SUM(CASE WHEN target_cipher IS NOT NULL AND target_id LIKE 'v1:%' AND pin_hash LIKE 'v1:%' THEN 1 ELSE 0 END) AS sealed, SUM(CASE WHEN drawn_at IS NOT NULL THEN 1 ELSE 0 END) AS drawn FROM participants WHERE event_id=?").bind(e.id).first();return reply({ok:r.total===r.sealed,total:r.total,sealed:r.sealed,drawn:r.drawn});
 }
 if(path==='/api/reset'){
  if(!valid(body.admin)||await hash(body.admin)!==e.admin_hash||body.confirm!=='RESET')return err('Нет доступа',403);
  const rows=(await db.prepare('SELECT id FROM participants WHERE event_id=? ORDER BY id').bind(e.id).all()).results;
  if(rows.length!==12)return err('Список участников не найден.',409);
  const ids=rows.map(x=>x.id),targets=derange(ids),q=[db.prepare("UPDATE participants SET target_id='reset-'||id,target_cipher=NULL,drawn_at=NULL WHERE event_id=?").bind(e.id)];
  await sealEvent(db,k,e.id);for(let i=0;i<ids.length;i++){const sealed=await sealTarget(k,e.id,ids[i],targets[i]);q.push(db.prepare('UPDATE participants SET target_id=?,target_cipher=? WHERE event_id=? AND id=?').bind(sealed.tag,sealed.cipher,e.id,ids[i]))}
  await db.batch(q);await db.prepare('DELETE FROM attempts WHERE event_id=?').bind(e.id).run();return reply({ok:true,count:ids.length});
 }
 if(path==='/api/admin'){
  if(!valid(body.admin)||await hash(body.admin)!==e.admin_hash)return err('Нет доступа',403);
  const unlockAt='2026-12-31T10:00:00.000Z';
  const stats=await db.prepare('SELECT COUNT(*) AS total,COALESCE(SUM(CASE WHEN drawn_at IS NOT NULL THEN 1 ELSE 0 END),0) AS drawn FROM participants WHERE event_id=?').bind(e.id).first();
  if(Date.now()<Date.parse(unlockAt))return reply({locked:true,unlock_at:unlockAt,total:stats.total,drawn:stats.drawn});
  await sealEvent(db,k,e.id);const rows=(await db.prepare('SELECT id,name,target_id,target_cipher,drawn_at FROM participants WHERE event_id=? ORDER BY name').bind(e.id).all()).results;const names=new Map(rows.map(r=>[r.id,r.name]));const results=[];for(const row of rows)results.push({giver:row.name,recipient:row.drawn_at?names.get(await openTarget(k,e.id,row.id,row)):null,drawn_at:row.drawn_at});return reply({locked:false,unlock_at:unlockAt,total:stats.total,drawn:stats.drawn,results});
 }
 if(path==='/api/login'||path==='/api/draw'){
  await sealEvent(db,k,e.id);const p=await checkParticipant(db,k,e.id,body.id,body.pin,req.headers.get('CF-Connecting-IP')||'unknown');if(p==='limited')return err('Слишком много попыток. Попробуйте через 15 минут.',429);if(!p)return err('Неверное имя или код.',401);
  const draw=path==='/api/draw';let drawn=p.drawn_at,firstDraw=false;if(draw){const row=await db.prepare("UPDATE participants SET drawn_at=datetime('now') WHERE event_id=? AND id=? AND drawn_at IS NULL RETURNING drawn_at").bind(e.id,p.id).first();firstDraw=!!row;drawn=row?.drawn_at||(await db.prepare('SELECT drawn_at FROM participants WHERE event_id=? AND id=?').bind(e.id,p.id).first())?.drawn_at;}
  const recipient=drawn?await db.prepare('SELECT name FROM participants WHERE event_id=? AND id=?').bind(e.id,await openTarget(k,e.id,p.id,p)).first():null;
  const eligible=await db.prepare('SELECT q.name FROM participants q WHERE q.event_id=? AND q.id<>? ORDER BY q.name').bind(e.id,p.id).all();
  return reply({name:p.name,drawn:!!drawn,first_draw:firstDraw,recipient:recipient?.name||null,options:eligible.results.map(x=>x.name)});
 }
 return err('Не найдено',404);
 }catch(e){console.error(e.message);return err('Сервис временно недоступен. Попробуйте позже.',500)}}};
