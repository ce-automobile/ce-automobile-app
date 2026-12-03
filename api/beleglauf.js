import pg from 'pg';
const {Pool}=pg;
const live = process.env.CE_BELEGLAUF_MODE === 'live' || process.env.VERCEL_ENV === 'production';
const role = live ? 'ce_orgamax_cost_live' : 'ce_orgamax_cost_writer';
const projekt='https://jkktcngxmxloqqyyablr.supabase.co';
let pool;
export default async function beleglauf(req,res) {
  res.setHeader('Cache-Control','no-store');
  res.setHeader('X-Content-Type-Options','nosniff');
  const end=(n,body)=>res.status(n).json(body);
  if(req.method!=='POST') return end(405,{error:'Methode nicht erlaubt'});
  const header=req.headers.authorization;
  if(typeof header!=='string'||!/^Bearer [A-Za-z0-9._-]{20,8192}$/.test(header)) return end(401,{error:'Anmeldung erforderlich'});
  const {CE_BELEGLAUF_DB_URL: conn, CE_BELEGLAUF_USER_ID: uid, CE_SUPABASE_PUBLISHABLE_KEY: key}=process.env;
  if(!conn||(live&&!process.env.CE_BELEGLAUF_TLS_CA)||!key?.startsWith('sb_publishable_')||!uid||!/^[-a-f0-9]{36}$/.test(uid)) return end(503,{error:'Belegzugang nicht eingerichtet'});
  const input=req.body;
  if(!input||typeof input!=='object'||!['lesen','buchen'].includes(input.action)||
     typeof input.ref!=='string'||!/^[A-Za-z0-9_.:-]{1,120}$/.test(input.ref)) return end(400,{error:'Ungültige Referenz oder Aktion'});
  if(input.action==='buchen'&&(typeof input.nummer!=='string'||!/^\d{4}$/.test(input.nummer)||
     typeof input.datum!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(input.datum)||
     typeof input.kategorie!=='string'||!input.kategorie.trim()||input.kategorie.length>80||
     !Number.isSafeInteger(input.cent)||input.cent<=0||input.cent>1000000000)) return end(400,{error:'Ungültige Kostendaten'});
  let authUser;
  try {
    const auth=await fetch(projekt+'/auth/v1/user',{headers:{authorization:header,apikey:key},signal:AbortSignal.timeout(6000),redirect:'error'});
    if(auth.status===401||auth.status===403) return end(401,{error:'Anmeldung ungültig oder abgelaufen'});
    if(!auth.ok) return end(503,{error:'Anmeldung kann derzeit nicht geprüft werden'});
    authUser=await auth.json();
  } catch {return end(503,{error:'Anmeldung nicht erreichbar'});}
  if(authUser.id!==uid) return end(403,{error:'Kein Zugriff auf den Beleglauf'});
  let c;
  try {
    if(!pool) {
      const url=new URL(conn);
      if(!['postgresql:','postgres:'].includes(url.protocol)||[...url.searchParams.keys()].some(k=>k.toLowerCase().startsWith('ssl'))) throw Error('Verbindungsprofil nicht zugelassen');
      pool=new Pool({connectionString:conn,ssl:{rejectUnauthorized:true,...(process.env.CE_BELEGLAUF_TLS_CA?{ca:process.env.CE_BELEGLAUF_TLS_CA}:{})},max:2,connectionTimeoutMillis:5000,query_timeout:6000});
    }
    c=await pool.connect();
    const p=(await c.query(`SELECT session_user = current_user AND current_user=$1
      AND NOT r.rolbypassrls AND NOT r.rolsuper AND NOT r.rolcreaterole AND NOT r.rolcreatedb
      AND NOT pg_has_role(current_user,'authenticated','MEMBER')
      AND NOT has_any_column_privilege(current_user,'public.fahrzeuge','INSERT,UPDATE')
      AND NOT has_table_privilege(current_user,'public.kosten','DELETE,TRUNCATE')
      AND NOT has_any_column_privilege(current_user,'public.kosten','UPDATE') AS ok
      FROM pg_roles r WHERE r.rolname=current_user`,[role])).rows[0];
    if(!p?.ok) return end(503,{error:'Datenbankverbindung ist nicht auf den Beleglauf begrenzt'});
    if(input.action==='lesen') {
      const q=await c.query(`SELECT k.id AS kosten_id,f.nummer,k.datum::text,k.kategorie,k.betrag
        FROM public.kosten k JOIN public.fahrzeuge f ON f.id=k.fahrzeug_id
        WHERE k.beleg_ref=$1 ORDER BY k.id LIMIT 2`,['orgamax:'+input.ref]);
      if(q.rows.length>1) return end(409,{error:'Mehrere Kosteneinträge gefunden'});
      return end(200,{buchung:q.rows[0]??null});
    }
    const euros=(input.cent/100).toFixed(2);
    const q=await c.query('SELECT kosten_id,nummer,datum::text,kategorie,betrag,ergebnis FROM ce_beleglauf.buche_kosten($1,$2,$3,$4,$5)',[input.nummer,input.datum,input.kategorie.trim(),euros,input.ref]);
    if(q.rows.length!==1) return end(503,{error:'Ergebnis nicht bestätigt; zuerst zurücklesen'});
    return end(200,{buchung:q.rows[0]});
  } catch(e) {
    if(e.code==='P0001'||e.code==='23505') return end(409,{error:'Zuordnung oder mögliche Dublette muss geprüft werden'});
    return end(503,{error:'Kosten nicht bestätigt. Vor Wiederholung zuerst prüfen.'});
  } finally {c?.release();}
}
