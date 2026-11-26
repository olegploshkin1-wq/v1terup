const express = require('express');
const http = require('http');
const path = require('path');
const crypto = require('crypto');
const { Pool } = require('pg');
const { Server } = require('socket.io');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { serveClient:true, transports:['websocket','polling'], pingInterval:25000, pingTimeout:20000, maxHttpBufferSize:10000 });
const PORT = Number(process.env.PORT) || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const pool = process.env.DATABASE_URL ? new Pool({ connectionString:process.env.DATABASE_URL, ssl:process.env.DATABASE_SSL === 'false' ? false : { rejectUnauthorized:false }, max:10 }) : null;
const adminSessions = new Map(), bans = new Map(), queue = [], queued = new Set(), matches = new Map();
const authRate = new Map();
let maintenance = false, announcement = '';
const startedAt = Date.now();

app.disable('x-powered-by');
app.use(express.json({limit:'20kb'}));
app.use(express.static(path.join(__dirname,'public'), {extensions:['html'], maxAge:'1h'}));
app.get('/health', async (_req,res)=>{
  let db='not-configured';
  if(pool){ try{ await pool.query('SELECT 1'); db='ok'; }catch(_){ db='error'; } }
  res.status(db==='error'?503:200).json({ok:db==='ok',service:'v1terup-online',database:db});
});
app.get('/admin', (_req,res)=>res.sendFile(path.join(__dirname,'public','admin.html')));

function safeEqual(a,b){const x=Buffer.from(String(a)),y=Buffer.from(String(b));return x.length===y.length&&crypto.timingSafeEqual(x,y);}
function cleanName(v){return String(v||'Player').replace(/[<>"'`]/g,'').replace(/[^\p{L}\p{N}_ .-]/gu,'').trim().slice(0,16)||'Player';}
function hashToken(token){return crypto.createHash('sha256').update(token).digest('hex');}
function tokenFrom(req){return String(req.headers.authorization||'').replace(/^Bearer\s+/i,'').trim();}
async function getAccount(token){if(!pool||!token)return null;const q=await pool.query('SELECT u.id,u.username,u.created_at FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>NOW()',[hashToken(token)]);return q.rows[0]||null;}
async function requireUser(req,res,next){try{const account=await getAccount(tokenFrom(req));if(!account)return res.status(401).json({error:'Войди в аккаунт'});req.account=account;next();}catch(e){console.error(e);res.status(500).json({error:'Ошибка базы данных'});}}
function rateAllowed(ip){const now=Date.now(),a=(authRate.get(ip)||[]).filter(t=>now-t<10*60*1000);if(a.length>=12){authRate.set(ip,a);return false;}a.push(now);authRate.set(ip,a);return true;}
function passwordHash(password,salt){return new Promise((resolve,reject)=>crypto.scrypt(password,salt,64,(err,key)=>err?reject(err):resolve(key.toString('hex'))));}
async function issueSession(userId){const token=crypto.randomBytes(32).toString('hex');await pool.query("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,NOW()+INTERVAL '30 days')",[hashToken(token),userId]);return token;}
async function initDb(){if(!pool){console.warn('DATABASE_URL is not set; account features are disabled.');return;}await pool.query(`CREATE TABLE IF NOT EXISTS users(id BIGSERIAL PRIMARY KEY, username VARCHAR(16) NOT NULL, username_norm VARCHAR(16) NOT NULL UNIQUE, password_salt TEXT NOT NULL, password_hash TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), last_login_at TIMESTAMPTZ NOT NULL DEFAULT NOW()); CREATE TABLE IF NOT EXISTS sessions(token_hash CHAR(64) PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at TIMESTAMPTZ NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()); CREATE INDEX IF NOT EXISTS sessions_user_idx ON sessions(user_id); CREATE INDEX IF NOT EXISTS sessions_expiry_idx ON sessions(expires_at);`);await pool.query('DELETE FROM sessions WHERE expires_at<NOW()');console.log('PostgreSQL schema ready');}

app.post('/api/auth/register',async(req,res)=>{try{
  if(!pool)return res.status(503).json({error:'Серверная база не подключена. Настрой DATABASE_URL.'});
  const ip=req.ip;if(!rateAllowed(ip))return res.status(429).json({error:'Слишком много попыток. Попробуй позже.'});
  const username=String(req.body?.username||'').trim();const password=String(req.body?.password||'');
  if(!/^[\p{L}\p{N}_]{3,16}$/u.test(username))return res.status(400).json({error:'Ник: 3–16 символов, только буквы, цифры и _'});
  if(password.length<8||password.length>128)return res.status(400).json({error:'Пароль должен содержать от 8 до 128 символов'});
  const salt=crypto.randomBytes(16).toString('hex');const hash=await passwordHash(password,salt);
  const q=await pool.query('INSERT INTO users(username,username_norm,password_salt,password_hash) VALUES($1,$2,$3,$4) RETURNING id,username,created_at',[username,username.toLowerCase(),salt,hash]);
  const user=q.rows[0],token=await issueSession(user.id);res.status(201).json({token,user:{id:String(user.id),username:user.username,createdAt:user.created_at}});
 }catch(e){if(e.code==='23505')return res.status(409).json({error:'Такой ник уже занят'});console.error(e);res.status(500).json({error:'Не удалось создать аккаунт'});}});
app.post('/api/auth/login',async(req,res)=>{try{
  if(!pool)return res.status(503).json({error:'Серверная база не подключена. Настрой DATABASE_URL.'});
  if(!rateAllowed(req.ip))return res.status(429).json({error:'Слишком много попыток. Попробуй позже.'});
  const username=String(req.body?.username||'').trim().toLowerCase(),password=String(req.body?.password||'');
  const q=await pool.query('SELECT id,username,password_salt,password_hash,created_at FROM users WHERE username_norm=$1',[username]);
  const user=q.rows[0];if(!user)return res.status(401).json({error:'Неверный ник или пароль'});
  const candidate=await passwordHash(password,user.password_salt);if(!safeEqual(candidate,user.password_hash))return res.status(401).json({error:'Неверный ник или пароль'});
  await pool.query('UPDATE users SET last_login_at=NOW() WHERE id=$1',[user.id]);const token=await issueSession(user.id);
  res.json({token,user:{id:String(user.id),username:user.username,createdAt:user.created_at}});
 }catch(e){console.error(e);res.status(500).json({error:'Не удалось войти'});}});
app.get('/api/auth/me',requireUser,(req,res)=>res.json({user:{id:String(req.account.id),username:req.account.username,createdAt:req.account.created_at}}));
app.post('/api/auth/logout',async(req,res)=>{try{const token=tokenFrom(req);if(pool&&token)await pool.query('DELETE FROM sessions WHERE token_hash=$1',[hashToken(token)]);res.json({ok:true});}catch(e){console.error(e);res.status(500).json({error:'Не удалось выйти'});}});

function adminAuth(req,res,next){const token=tokenFrom(req),s=adminSessions.get(token);if(!s||s.expires<Date.now()){if(token)adminSessions.delete(token);return res.status(401).json({error:'Требуется вход администратора'});}next();}
function onlineCount(){return io.engine.clientsCount;}
function removeQueue(id){const i=queue.indexOf(id);if(i>=0)queue.splice(i,1);queued.delete(id);}
function emitPresence(){io.emit('presence',{online:onlineCount()});}
function adminSnapshot(){const players=[...io.sockets.sockets.values()].map(s=>({id:s.id,name:s.data.displayName||'Player',accountId:s.data.userId||null,connectedAt:s.data.connectedAt,queued:queued.has(s.id),inMatch:matches.has(s.id),ip:s.handshake.address}));return{online:players.length,queued:queue.length,matches:Math.floor(matches.size/2),uptime:Math.floor((Date.now()-startedAt)/1000),maintenance,announcement,players};}
function adminEvent(type,data){io.to('admins').emit('admin:event',{type,data,snapshot:adminSnapshot()});}
function removeMatch(id,reason){const m=matches.get(id);if(!m)return;const other=io.sockets.sockets.get(m.opponentId);matches.delete(id);if(matches.get(m.opponentId)?.matchId===m.matchId)matches.delete(m.opponentId);if(other)other.emit('match:opponent-left',{matchId:m.matchId,reason});}
function cancelQueue(socket){removeQueue(socket.id);socket.emit('queue:status',{state:'cancelled'});}
function makeMatch(aId,bId){const a=io.sockets.sockets.get(aId),b=io.sockets.sockets.get(bId);if(!a||!b||!a.connected||!b.connected)return;const matchId=crypto.randomUUID(),aWins=Math.random()<.5,aU=aWins?12+Math.random()*156:192+Math.random()*156,bU=aWins?192+Math.random()*156:12+Math.random()*156;matches.set(aId,{matchId,opponentId:bId});matches.set(bId,{matchId,opponentId:aId});a.emit('match:found',{matchId,opponentName:b.data.displayName,won:aWins,targetU:aU});b.emit('match:found',{matchId,opponentName:a.data.displayName,won:!aWins,targetU:bU});adminEvent('match',{matchId,players:[a.data.displayName,b.data.displayName]});setTimeout(()=>{if(matches.get(aId)?.matchId===matchId)matches.delete(aId);if(matches.get(bId)?.matchId===matchId)matches.delete(bId);},20000);}

app.post('/api/admin/login',(req,res)=>{if(!ADMIN_PASSWORD)return res.status(503).json({error:'Задай ADMIN_PASSWORD в переменных окружения сервера'});if(!safeEqual(req.body?.username||'',ADMIN_USER)||!safeEqual(req.body?.password||'',ADMIN_PASSWORD))return res.status(401).json({error:'Неверный логин или пароль'});const token=crypto.randomBytes(32).toString('hex');adminSessions.set(token,{expires:Date.now()+8*60*60*1000});res.json({token,expiresIn:28800});});
app.post('/api/admin/logout',adminAuth,(req,res)=>{adminSessions.delete(tokenFrom(req));res.json({ok:true});});
app.get('/api/admin/stats',adminAuth,(_req,res)=>res.json(adminSnapshot()));
app.post('/api/admin/maintenance',adminAuth,(req,res)=>{maintenance=!!req.body?.enabled;io.emit('server:notice',{type:'maintenance',enabled:maintenance});adminEvent('maintenance',{enabled:maintenance});res.json({ok:true,maintenance});});
app.post('/api/admin/announcement',adminAuth,(req,res)=>{announcement=String(req.body?.message||'').trim().slice(0,240);io.emit('server:notice',{type:'announcement',message:announcement});adminEvent('announcement',{message:announcement});res.json({ok:true,announcement});});
app.post('/api/admin/players/:id/kick',adminAuth,(req,res)=>{const s=io.sockets.sockets.get(req.params.id);if(!s)return res.status(404).json({error:'Игрок уже отключён'});removeQueue(s.id);removeMatch(s.id,'kick');s.emit('server:notice',{type:'kicked',message:'Тебя отключил администратор.'});s.disconnect(true);adminEvent('kick',{id:req.params.id});res.json({ok:true});});
app.post('/api/admin/players/:id/ban',adminAuth,(req,res)=>{const s=io.sockets.sockets.get(req.params.id);if(!s)return res.status(404).json({error:'Игрок уже отключён'});const duration=Math.min(Math.max(Number(req.body?.minutes)||60,1),10080),ip=s.handshake.address;bans.set(ip,Date.now()+duration*60000);removeQueue(s.id);removeMatch(s.id,'ban');s.emit('server:notice',{type:'banned',message:`Доступ ограничен на ${duration} мин.`});s.disconnect(true);adminEvent('ban',{id:s.id,minutes:duration});res.json({ok:true,minutes:duration});});
app.use((err,_req,res,_next)=>{console.error(err);res.status(400).json({error:'Некорректный запрос'});});

io.use(async(socket,next)=>{try{const adminToken=socket.handshake.auth?.adminToken,adminSession=adminSessions.get(adminToken);if(adminSession&&adminSession.expires>Date.now()){socket.data.isAdmin=true;return next();}const ip=socket.handshake.address,until=bans.get(ip);if(until&&until>Date.now())return next(new Error('Доступ временно ограничен'));if(until)bans.delete(ip);const token=socket.handshake.auth?.token;const account=await getAccount(token);if(!account)return next(new Error('Требуется авторизация'));socket.data.userId=String(account.id);socket.data.displayName=account.username;socket.data.account=account;next();}catch(e){next(new Error('Ошибка авторизации'));}});
io.on('connection',(socket)=>{
 if(socket.data.isAdmin){socket.join('admins');socket.emit('admin:ready',adminSnapshot());return;}
 socket.data.connectedAt=Date.now();socket.data.lastJoinAt=0;
 if(announcement)socket.emit('server:notice',{type:'announcement',message:announcement});
 socket.on('queue:join',(payload={})=>{if(maintenance){socket.emit('queue:error',{message:'Сервер временно на обслуживании.'});return;}const now=Date.now();if(now-socket.data.lastJoinAt<1000){socket.emit('queue:error',{message:'Подожди секунду перед повторным поиском.'});return;}socket.data.lastJoinAt=now;if(matches.has(socket.id)||queued.has(socket.id))return;socket.data.displayName=cleanName(socket.data.displayName);const opponent=queue.find(id=>{const s=io.sockets.sockets.get(id);return s&&s.connected&&id!==socket.id;});if(opponent){removeQueue(opponent);makeMatch(opponent,socket.id);}else{queued.add(socket.id);queue.push(socket.id);socket.emit('queue:status',{state:'waiting'});}adminEvent('queue',{player:socket.data.displayName});});
 socket.on('queue:cancel',()=>{cancelQueue(socket);adminEvent('queue-cancel',{id:socket.id});});
 socket.on('disconnect',()=>{removeQueue(socket.id);removeMatch(socket.id,'disconnect');emitPresence();adminEvent('disconnect',{id:socket.id});});emitPresence();
});
setInterval(()=>{for(const[t,s]of adminSessions)if(s.expires<Date.now())adminSessions.delete(t);},60000).unref();
(async()=>{try{await initDb();server.listen(PORT,'0.0.0.0',()=>console.log(`V1terUp Online on ${PORT}`));}catch(e){console.error('Database startup failed:',e);process.exit(1);}})();
