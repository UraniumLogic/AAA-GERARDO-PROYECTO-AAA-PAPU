'use strict';
const express=require('express'), http=require('http'), path=require('path'), crypto=require('crypto');
const {Pool}=require('pg'), {Server}=require('socket.io'), bcrypt=require('bcryptjs'), jwt=require('jsonwebtoken');
const {rateLimit}=require('express-rate-limit');
const {DATABASE_URL,JWT_SECRET,TEACHER_PASSWORD}=process.env;
if(!DATABASE_URL || !JWT_SECRET || JWT_SECRET.length<32 || !TEACHER_PASSWORD) throw Error('Configura DATABASE_URL, JWT_SECRET (32+ caracteres) y TEACHER_PASSWORD');
const pool=new Pool({connectionString:DATABASE_URL,max:10});
const app=express(), server=http.createServer(app), io=new Server(server,{transports:['websocket']});
app.set('trust proxy',1); app.disable('x-powered-by');
app.use(express.json({limit:'32kb'}));
app.use('/vendor',express.static(path.join(__dirname,'node_modules','chart.js','dist')));
app.use(express.static(path.join(__dirname,'public')));
const run=fn=>(req,res,next)=>Promise.resolve(fn(req,res,next)).catch(next);
const tokenFor=u=>jwt.sign({sub:u,role:'docente'},JWT_SECRET,{expiresIn:'8h',algorithm:'HS256'});
function verify(t){return jwt.verify(t,JWT_SECRET,{algorithms:['HS256']});}
function auth(req,res,next){try{req.user=verify((req.headers.authorization||'').replace(/^Bearer /i,''));next();}catch{res.status(401).json({error:'Autenticación requerida'});}}
io.use((socket,next)=>{try{socket.user=verify(socket.handshake.auth.token);next();}catch{next(new Error('No autorizado'));}});
app.get('/health',run(async(req,res)=>{await pool.query('SELECT 1');res.json({ok:true});}));
app.post('/api/login',rateLimit({windowMs:60000,limit:12,standardHeaders:true,legacyHeaders:false}),run(async(req,res)=>{
 const {usuario,password}=req.body||{}; if(typeof usuario!=='string'||typeof password!=='string'||password.length>200)return res.status(400).json({error:'Credenciales inválidas'});
 const {rows}=await pool.query('SELECT usuario, password_hash FROM cuentas WHERE usuario=$1 OR correo=$1',[usuario.trim().toLowerCase()]);
 if(!rows.length||!await bcrypt.compare(password,rows[0].password_hash))return res.status(401).json({error:'Credenciales incorrectas'});
 res.json({token:tokenFor(rows[0].usuario),usuario:rows[0].usuario});
}));
async function live(){
 const {rows:[r]}=await pool.query(`SELECT (SELECT COUNT(*)::int FROM usuarios) AS usuarios,
 (SELECT COUNT(*)::int FROM usuarios WHERE estatus='en_riesgo') AS riesgo,
 COUNT(*)::int AS interacciones, COALESCE(SUM(reacciones_recibidas),0)::int AS reacciones,
 COALESCE(ROUND(AVG(sentimiento),3),0)::float AS sentimiento FROM interacciones`);
 const {rows:tipos}=await pool.query('SELECT COALESCE(tipo,\'sin categoría\') AS nombre, COUNT(*)::int AS total FROM interacciones GROUP BY 1 ORDER BY 2 DESC,1');
 return {...r,tipos,actualizado:new Date().toISOString()};
}
let revision=0, queue=Promise.resolve();
function broadcast(){queue=queue.catch(()=>{}).then(async()=>{io.emit('metricas', {...await live(),revision:++revision});});return queue.catch(e=>console.error('Error de emisión',e.message));}
io.on('connection',socket=>{const expiry=setTimeout(()=>socket.disconnect(true),Math.max(0,socket.user.exp*1000-Date.now()));socket.on('disconnect',()=>clearTimeout(expiry));live().then(m=>socket.emit('metricas',{...m,revision})).catch(e=>console.error(e.message));});
app.get('/api/metricas/actuales',auth,run(async(req,res)=>res.json({...await live(),revision})));
app.get('/api/metricas/historicas',auth,run(async(req,res)=>{
 const [meses,temas,estatus,ciudades]=await Promise.all([
 pool.query(`SELECT TO_CHAR(DATE_TRUNC('month',"timestamp"),'YYYY-MM') AS nombre,COUNT(*)::int AS total FROM interacciones WHERE "timestamp" IS NOT NULL GROUP BY 1 ORDER BY 1`),
 pool.query(`SELECT COALESCE(tema,'sin tema') AS nombre, COUNT(*)::int AS total FROM interacciones GROUP BY 1 ORDER BY 2 DESC,1 LIMIT 8`),
 pool.query(`SELECT COALESCE(estatus,'sin estatus') AS nombre, COUNT(*)::int AS total FROM usuarios GROUP BY 1 ORDER BY 2 DESC`),
 pool.query(`SELECT ciudad||', '||COALESCE(estado,'') AS nombre, COUNT(*)::int AS total FROM usuarios WHERE consentimiento_datos IS TRUE AND ciudad IS NOT NULL GROUP BY 1 ORDER BY 2 DESC,1 LIMIT 8`)]);
 res.json({meses:meses.rows,temas:temas.rows,estatus:estatus.rows,ciudades:ciudades.rows});
}));
app.get('/api/usuarios',auth,run(async(req,res)=>{const {rows}=await pool.query('SELECT id_usuario,estatus FROM usuarios ORDER BY id_usuario LIMIT 20');res.json(rows);}));
app.get('/api/interacciones',auth,run(async(req,res)=>{const {rows}=await pool.query('SELECT id_interaccion,id_usuario,tipo,tema,sentimiento,reacciones_recibidas,"timestamp" FROM interacciones ORDER BY "timestamp" DESC NULLS LAST LIMIT 20');res.json(rows);}));
const tipos=new Set(['comentario','mensaje','reaccion','respuesta_encuesta','rsvp_evento']);
const allowed=['tipo','tema','sentimiento','reacciones_recibidas'];
function invalid(msg){const e=Error(msg);e.status=400;throw e;}
function data(body,create){
 if(!body||typeof body!=='object'||Array.isArray(body))invalid('Envía un objeto JSON');
 const keys=Object.keys(body); const accepted=create?['id_interaccion','id_usuario',...allowed]:allowed;
 if(keys.some(k=>!accepted.includes(k)))invalid('Campo no permitido; los datos geográficos no se aceptan por esta API');
 if(create&&(!/^U[A-Z0-9]{1,19}$/.test(body.id_usuario||'')||!tipos.has(body.tipo)))invalid('id_usuario y tipo válidos son obligatorios');
 if('id_interaccion'in body&&!/^[A-Za-z0-9_-]{1,20}$/.test(body.id_interaccion))invalid('ID inválido');
 if('tipo'in body&&!tipos.has(body.tipo))invalid('Tipo inválido');
 if('tema'in body&&(typeof body.tema!=='string'||!body.tema.trim()||body.tema.length>100))invalid('Tema inválido');
 if('sentimiento'in body&&(typeof body.sentimiento!=='number'||!Number.isFinite(body.sentimiento)||Math.abs(body.sentimiento)>1))invalid('Sentimiento debe estar entre -1 y 1');
 if('reacciones_recibidas'in body&&(!Number.isInteger(body.reacciones_recibidas)||body.reacciones_recibidas<0||body.reacciones_recibidas>1000000))invalid('Reacciones inválidas');
 return body;
}
app.post('/api/interacciones',auth,run(async(req,res)=>{
 const b=data(req.body,true);const id=b.id_interaccion||'D'+crypto.randomBytes(8).toString('hex');
 const {rows}=await pool.query(`INSERT INTO interacciones(id_interaccion,id_usuario,"timestamp",tipo,tema,sentimiento,reacciones_recibidas) VALUES($1,$2,NOW() AT TIME ZONE 'UTC',$3,$4,$5,$6) RETURNING id_interaccion,id_usuario,tipo,tema,sentimiento,reacciones_recibidas`,[id,b.id_usuario,b.tipo,b.tema?.trim().toLowerCase()||'prueba',b.sentimiento??0,b.reacciones_recibidas??0]);
 await broadcast();res.status(201).json(rows[0]);
}));
app.put('/api/interacciones/:id',auth,run(async(req,res)=>{
 const b=data(req.body,false), keys=Object.keys(b);if(!keys.length)invalid('Sin campos para actualizar');
 const {rows}=await pool.query(`UPDATE interacciones SET ${keys.map((k,i)=>`${k}=$${i+1}`).join(',')} WHERE id_interaccion=$${keys.length+1} RETURNING id_interaccion,tipo,tema,sentimiento,reacciones_recibidas`,[...keys.map(k=>k==='tema'?b[k].trim().toLowerCase():b[k]),req.params.id]);
 if(!rows.length)return res.status(404).json({error:'No existe la interacción'});await broadcast();res.json(rows[0]);
}));
app.delete('/api/interacciones/:id',auth,run(async(req,res)=>{
 const client=await pool.connect();let deleted;
 try{await client.query('BEGIN');await client.query('DELETE FROM interaccion_etiqueta WHERE id_interaccion=$1',[req.params.id]);deleted=await client.query('DELETE FROM interacciones WHERE id_interaccion=$1 RETURNING id_interaccion',[req.params.id]);await client.query('COMMIT');}catch(e){await client.query('ROLLBACK');throw e;}finally{client.release();}
 if(!deleted.rowCount)return res.status(404).json({error:'No existe la interacción'});await broadcast();res.json({eliminada:deleted.rows[0].id_interaccion});
}));
app.use((err,req,res,next)=>{console.error(err.message);if(err.code==='23503')return res.status(400).json({error:'El usuario no existe'});if(err.code==='23505')return res.status(409).json({error:'Identificador duplicado'});res.status(err.status||500).json({error:err.status===400?err.message:'Error del servidor. Revisa los registros y la carga ETL.'});});
async function start(){
 await pool.query(`CREATE TABLE IF NOT EXISTS cuentas(usuario VARCHAR(100) PRIMARY KEY,correo VARCHAR(200) UNIQUE NOT NULL,password_hash TEXT NOT NULL)`);
 const hash=await bcrypt.hash(TEACHER_PASSWORD,12);
 await pool.query(`INSERT INTO cuentas(usuario,correo,password_hash) VALUES($1,$2,$3) ON CONFLICT(usuario) DO UPDATE SET correo=EXCLUDED.correo,password_hash=EXCLUDED.password_hash`,['lizandro.reyes','lizandro.reyes@utmetropolitana.edu.mx',hash]);
 server.listen(Number(process.env.PORT)||3000,'0.0.0.0',()=>console.log('Community 360 iniciado'));
}
start().catch(e=>{console.error(e.message);process.exit(1);});
