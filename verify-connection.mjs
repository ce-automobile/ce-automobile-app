import pg from 'pg';
const live=process.env.CE_BELEGLAUF_MODE==='live'||process.env.VERCEL_ENV==='production';
if(!live) {
  console.log('CE_BELEGLAUF: Preview; production role check not required.');
} else {
  const { CE_BELEGLAUF_DB_URL: conn, CE_BELEGLAUF_TLS_CA: ca, CE_BELEGLAUF_USER_ID: uid, CE_SUPABASE_PUBLISHABLE_KEY: publishable }=process.env;
  const url=conn?new URL(conn):null;
  if(!url||!['postgresql:','postgres:'].includes(url.protocol)||[...url.searchParams.keys()].some(k=>k.toLowerCase().startsWith('ssl'))||
     !ca||!/^[a-f0-9-]{36}$/i.test(uid||'')||!publishable?.startsWith('sb_publishable_')) {
    console.error('CE_BELEGLAUF: Missing or invalid production configuration.');
    process.exit(1);
  }
  const client=new pg.Client({connectionString:conn,ssl:{rejectUnauthorized:true,ca},connectionTimeoutMillis:10000,query_timeout:6000});
  try {
    await client.connect();
    const {rows:[permissions]}=await client.query(`SELECT
      session_user=current_user AND current_user='ce_orgamax_cost_live' AS limited_identity,
      NOT r.rolbypassrls AND NOT r.rolsuper AND NOT r.rolcreaterole AND NOT r.rolcreatedb AS without_admin,
      NOT pg_has_role(current_user,'authenticated','MEMBER') AS isolated,
      has_function_privilege(current_user,'ce_beleglauf.buche_kosten(text,date,text,numeric,text)','EXECUTE') AS cost_function,
      NOT has_any_column_privilege(current_user,'public.fahrzeuge','INSERT,UPDATE') AS vehicles_protected,
      NOT has_any_column_privilege(current_user,'public.kosten','UPDATE') AND
      NOT has_table_privilege(current_user,'public.kosten','DELETE,TRUNCATE') AS costs_protected
      FROM pg_roles r WHERE rolname=current_user`);
    if(!permissions||Object.values(permissions).some(x=>x!==true)) throw Object.assign(Error(),{code:'SCOPE_ERROR'});
    await client.query(`SELECT k.id,f.nummer,k.datum,k.kategorie,k.betrag
      FROM public.kosten k JOIN public.fahrzeuge f ON f.id=k.fahrzeug_id WHERE k.beleg_ref=$1 LIMIT 0`,['orgamax:production-smoke-read']);
    console.log('CE_BELEGLAUF: PASS verified TLS, restricted production role and cost query. No writes.');
  } catch(e) {
    const code=e.code||'CONNECT_ERROR';
    console.error('CE_BELEGLAUF: FAIL', /^[A-Z0-9_]{3,48}$/.test(code)?code:'ERROR');
    process.exitCode=1;
  } finally { await client.end().catch(()=>{}); }
}
