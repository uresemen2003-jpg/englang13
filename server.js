const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const ROOT = __dirname;
const PUBLIC = path.join(ROOT, 'public');
const DATA = path.join(ROOT, 'data');
const PORT = Number(process.env.PORT || 3000);
const ADMIN_USER = 'admin';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(48).toString('hex');
const sessions = new Map();
const attempts = new Map();

if (!ADMIN_PASSWORD || ADMIN_PASSWORD.length < 14) {
  console.error('Set ADMIN_PASSWORD to a unique password of at least 14 characters.');
  process.exit(1);
}
function read(name) {
  try { return JSON.parse(fs.readFileSync(path.join(DATA, name), 'utf8')); }
  catch { return name === 'site.json' ? {} : []; }
}
function write(name, value) {
  const target = path.join(DATA, name), temp = target + '.tmp';
  fs.writeFileSync(temp, JSON.stringify(value, null, 2), { mode: 0o600 });
  fs.renameSync(temp, target);
}
function send(res, status, body, type='application/json; charset=utf-8') {
  res.writeHead(status, {'Content-Type':type,'X-Content-Type-Options':'nosniff','Referrer-Policy':'strict-origin-when-cross-origin','X-Frame-Options':'DENY','Permissions-Policy':'camera=(), microphone=(), geolocation=()','Content-Security-Policy':"default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"});
  res.end(body);
}
function json(res,status,data){send(res,status,JSON.stringify(data));}
function parseCookies(req){return Object.fromEntries((req.headers.cookie||'').split(';').map(v=>v.trim()).filter(Boolean).map(v=>{const i=v.indexOf('=');return[v.slice(0,i),decodeURIComponent(v.slice(i+1))]}));}
function sign(value){return crypto.createHmac('sha256',SESSION_SECRET).update(value).digest('hex');}
function session(req){
  const token=parseCookies(req).skyra_session||'', [sid,sig]=token.split('.');
  if(!sid||!sig||!crypto.timingSafeEqual(Buffer.from(sig.padEnd(64,'0').slice(0,64)),Buffer.from(sign(sid))))return null;
  const item=sessions.get(sid);if(!item||item.expires<Date.now()){sessions.delete(sid);return null;}return item;
}
function body(req){return new Promise((resolve,reject)=>{let raw='';req.on('data',chunk=>{raw+=chunk;if(raw.length>100000)reject(new Error('too_large'))});req.on('end',()=>{try{resolve(JSON.parse(raw||'{}'))}catch{reject(new Error('bad_json'))}})});}
function safeText(v,max=5000){return String(v??'').trim().slice(0,max);}
function id(){return crypto.randomBytes(9).toString('hex');}
function requireAdmin(req,res){if(!session(req)){json(res,401,{error:'Требуется вход'});return false;}return true;}
function publicData(){return{site:read('site.json'),news:read('news.json').filter(x=>x.published),donations:read('donations.json').filter(x=>x.active),bans:read('bans.json')};}
const MIME={'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8','.png':'image/png','.svg':'image/svg+xml','.ico':'image/x-icon'};
const server=http.createServer(async(req,res)=>{
 const url=new URL(req.url,'http://localhost');
 if(req.method==='GET'&&url.pathname==='/api/public')return json(res,200,publicData());
 if(req.method==='GET'&&url.pathname==='/api/admin/state'){if(!requireAdmin(req,res))return;return json(res,200,{site:read('site.json'),news:read('news.json'),donations:read('donations.json'),bans:read('bans.json')});}
 if(req.method==='POST'&&url.pathname==='/api/login'){
  const ip=req.socket.remoteAddress||'unknown',a=attempts.get(ip)||{n:0,until:0};
  if(a.until>Date.now())return json(res,429,{error:'Слишком много попыток. Попробуйте позже.'});
  let b;try{b=await body(req)}catch{return json(res,400,{error:'Некорректный запрос'});}
  const user=safeText(b.username,80),pass=String(b.password||'');
  const valid=user===ADMIN_USER&&pass.length===ADMIN_PASSWORD.length&&crypto.timingSafeEqual(Buffer.from(pass),Buffer.from(ADMIN_PASSWORD));
  if(!valid){a.n++;if(a.n>=5){a.n=0;a.until=Date.now()+600000;}attempts.set(ip,a);return json(res,401,{error:'Неверный логин или пароль'});}
  attempts.delete(ip);const sid=crypto.randomBytes(32).toString('hex');sessions.set(sid,{expires:Date.now()+28800000});
  const forwardedProto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
  const isHttps = forwardedProto === 'https' || Boolean(req.socket.encrypted);
  res.setHeader('Set-Cookie',`skyra_session=${encodeURIComponent(sid+'.'+sign(sid))}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800${isHttps?'; Secure':''}`);
  return json(res,200,{ok:true});
 }
 if(req.method==='POST'&&url.pathname==='/api/logout'){const s=session(req);if(s){const token=parseCookies(req).skyra_session||'';sessions.delete(token.split('.')[0]);}res.setHeader('Set-Cookie','skyra_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');return json(res,200,{ok:true});}
 if(req.method==='POST'&&url.pathname.startsWith('/api/admin/')){
  if(!requireAdmin(req,res))return;let b;try{b=await body(req)}catch{return json(res,400,{error:'Некорректные данные'});}
  const type=url.pathname.split('/').pop();
  if(type==='site'){const current=read('site.json');for(const k of ['serverIp','discordUrl','telegramUrl','version','description'])current[k]=safeText(b[k],500);write('site.json',current);return json(res,200,{ok:true});}
  const fileMap={news:'news.json',donations:'donations.json',bans:'bans.json'};if(!fileMap[type])return json(res,404,{error:'Не найдено'});
  let items=read(fileMap[type]);if(b.action==='delete')items=items.filter(x=>x.id!==b.id);else{
   const item={id:safeText(b.id,80)||id()};
   if(type==='news')Object.assign(item,{title:safeText(b.title,180),date:safeText(b.date,40)||new Date().toLocaleDateString('ru-RU'),category:safeText(b.category,80),text:safeText(b.text,5000),published:!!b.published});
   if(type==='donations')Object.assign(item,{name:safeText(b.name,100),price:safeText(b.price,80),description:safeText(b.description,500),features:Array.isArray(b.features)?b.features.slice(0,12).map(x=>safeText(x,120)):[],active:!!b.active});
   if(type==='bans')Object.assign(item,{player:safeText(b.player,80),reason:safeText(b.reason,300),date:safeText(b.date,40),expires:safeText(b.expires,80),active:!!b.active});
   const index=items.findIndex(x=>x.id===item.id);if(index>=0)items[index]=item;else items.unshift(item);
  }
  write(fileMap[type],items);return json(res,200,{ok:true});
 }
 if(req.method==='GET'&&url.pathname.startsWith('/api/'))return json(res,404,{error:'Не найдено'});
 let pathname=decodeURIComponent(url.pathname);if(pathname==='/')pathname='/index.html';if(pathname==='/admin')pathname='/admin.html';
 const file=path.normalize(path.join(PUBLIC,pathname));if(!file.startsWith(PUBLIC))return send(res,403,'Forbidden','text/plain');
 fs.readFile(file,(err,data)=>{if(err)return send(res,404,'Not found','text/plain; charset=utf-8');send(res,200,data,MIME[path.extname(file)]||'application/octet-stream');});
});
server.listen(PORT,'0.0.0.0',()=>console.log(`SKYRA MC listening on ${PORT}`));
