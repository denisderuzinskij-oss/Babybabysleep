import {json, validateInitData, isAdmin} from "./auth.js";

async function read(env, table, query) {
  const rows = [];
  const key = env.SUPABASE_SECRET_KEY;
  for (let page = 0; page < 45; page++) {
    const url = new URL('/rest/v1/' + table, env.SUPABASE_URL);
    url.search = new URLSearchParams({...query, limit:1000, offset:rows.length});
    const res = await fetch(url, {headers:{apikey:key, Prefer:'count=exact'}});
    if (!res.ok) throw Error('Read failed');
    const batch = await res.json();
    rows.push(...batch);
    const count = Number(res.headers.get('content-range')?.split('/')[1]);
    if (rows.length >= count || (!Number.isFinite(count) && batch.length < 1000)) return rows;
    if (!batch.length) break;
  }
  throw Error('Incomplete response');
}

export async function onRequestPost({request,env}) {
  try {
    const {initData,period='7'} = await request.json().catch(()=>({})) || {};
    if (!env.BOT_TOKEN || !env.SUPABASE_SECRET_KEY?.startsWith("sb_secret_") || !env.SUPABASE_URL) return json({},500);
    if (typeof initData !== 'string' || !['7','30','90','all'].includes(period)) return json({},400);
    const user = await validateInitData(initData,env.BOT_TOKEN);
    if (!user?.id) return json({},401);
    if (!isAdmin(env,user.id)) return json({},403);
    const day = 86400000, shift = 10800000;
    const dateIndex = time => Math.floor((time+shift)/day);
    const now = Date.now(), today = dateIndex(now);
    let start = period==='all' ? null : today-Number(period)+1;
    const visits = await read(env,'app_visits',{
      select:'telegram_id,family_id,visited_at,app_version',order:'visited_at.desc,telegram_id,family_id,app_version',
      visited_at:'lte.'+new Date(now).toISOString(),
      ...(start===null ? {} : {and:'(visited_at.gte.'+new Date(start*day-shift).toISOString()+')'})
    });
    const [members,families] = visits.length ? await Promise.all([
      read(env,'family_members',{select:'telegram_id,display_name,family_id',order:'family_id,telegram_id'}),
      read(env,'families',{select:'id,name',order:'id'})
    ]) : [[],[]];
    const names = new Map(families.map(f=>[f.id,f.name]));
    const people = new Map(), sizes = new Map();
    for (const m of members) {
      people.set(m.family_id+':'+m.telegram_id,m.display_name);
      sizes.set(m.family_id,(sizes.get(m.family_id)||0)+1);
    }
    const users = new Map(), groups = new Map(), recent = [], counts = new Map();
    for (const v of visits) {
      const d = dateIndex(Date.parse(v.visited_at));
      if (!Number.isFinite(d)) throw Error('Bad date');
      counts.set(d,(counts.get(d)||0)+1);
      const family = names.get(v.family_id)||'—';
      const name = people.get(v.family_id+':'+v.telegram_id)||'Без имени';
      if (recent.length<30) recent.push({name,family,at:v.visited_at,version:v.app_version});
      if (v.telegram_id) {
        if (!users.has(v.telegram_id)) users.set(v.telegram_id,{name,family,at:v.visited_at,n:0});
        users.get(v.telegram_id).n++;
      }
      if (v.family_id) {
        if (!groups.has(v.family_id)) groups.set(v.family_id,{family,size:sizes.get(v.family_id)||0,n:0});
        groups.get(v.family_id).n++;
      }
    }
    if (start===null) start=counts.size?Math.min(...counts.keys()):today;
    if (today-start>40000) throw Error('Bad range');
    const days=[];
    for(let i=start;i<=today;i++) days.push({date:new Date(i*day).toISOString().slice(0,10),n:counts.get(i)||0});
    const rank = map=>[...map.values()].sort((a,b)=>b.n-a.n);
    return json({total:visits.length,users:users.size,families:groups.size,days,recent,top:rank(users).slice(0,20),groups:rank(groups)});
  } catch { return json({error:'Statistics unavailable'},500); }
}
