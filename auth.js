export async function onRequestPost({ request, env }) {
  try {
    const { initData, action="login", code="" } = await request.json().catch(() => ({})) || {};
    if (typeof initData !== "string" || !initData) return json({ error: "Missing initData" }, 400);
    if (!env.BOT_TOKEN || !env.AUTH_PASSWORD_SECRET || !env.SUPABASE_URL || !env.SUPABASE_ANON_KEY || !env.SUPABASE_SECRET_KEY) return json({ error: "Server misconfigured" }, 500);

    const tgUser = await validateInitData(initData, env.BOT_TOKEN);
    if (!Number.isSafeInteger(tgUser?.id) || tgUser.id <= 0) return json({ error: "Invalid initData" }, 401);

    const telegramId = tgUser.id;
    const email = `tg${telegramId}@telegram.local`;
    const password = await derivePassword(telegramId, env.AUTH_PASSWORD_SECRET);

    let session = await signIn(env, email, password);
    if (!session) {
      const created = await createUser(env, email, password, tgUser);
      if (!created.ok) return json({ error: "Account unavailable" }, 500);
      session = await signIn(env, email, password);
      if (!session) return json({ error: "signin after create failed" }, 500);
    }

    if (!["login","create","join","leave"].includes(action)) return json({},400);
    if (action==="join" && (typeof code!=="string" || !/^[A-F0-9]{16}$/.test(code))) return json({},400);
    const key=env.SUPABASE_SECRET_KEY;
    const response=await fetch(env.SUPABASE_URL+"/rest/v1/rpc/baby_access",{
      method:"POST",headers:{"Content-Type":"application/json",apikey:key},
      body:JSON.stringify({p_tg:telegramId,p_uid:session.user.id,p_action:action,p_code:action==="join"?code:"",
        p_name:[tgUser.first_name,tgUser.last_name].filter(Boolean).join(" ")||tgUser.username||"Родитель"})
    });
    if(!response.ok) return json({},action==="login"?503:409);
    const membership=await response.json();

    return json({
      membership,
      is_admin: isAdmin(env, telegramId),
      access_token: session.access_token,
      refresh_token: session.refresh_token,
      expires_at: session.expires_at,
      user: { id: session.user.id, telegram_id: telegramId, first_name: tgUser.first_name, last_name: tgUser.last_name, username: tgUser.username }
    });
  } catch (e) {
    return json({ error: "Authentication unavailable" }, 500);
  }
}

export function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" }
  });
}

export async function validateInitData(initData, botToken) {
  const params = new URLSearchParams(initData);
  if (new Set(params.keys()).size !== [...params.keys()].length) return null;
  const hash = params.get("hash");
  if (!hash) return null;
  params.delete("hash");

  const dataCheckString = [...params.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");

  const enc = new TextEncoder();
  const k1 = await crypto.subtle.importKey(
    "raw", enc.encode("WebAppData"),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const secret = await crypto.subtle.sign("HMAC", k1, enc.encode(botToken));

  const k2 = await crypto.subtle.importKey(
    "raw", secret,
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", k2, enc.encode(dataCheckString));
  const expected = [...new Uint8Array(sig)]
    .map(b => b.toString(16).padStart(2, "0")).join("");

  if (expected.length !== hash.length) return null;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) {
    diff |= expected.charCodeAt(i) ^ hash.charCodeAt(i);
  }
  if (diff !== 0) return null;

  const authDate = Number(params.get("auth_date"));
  if (!Number.isSafeInteger(authDate) || authDate > Date.now()/1000 + 60) return null;
  if (Date.now() / 1000 - authDate > 3600) return null;

  try {
    return JSON.parse(params.get("user") || "null");
  } catch {
    return null;
  }
}

async function derivePassword(telegramId, secret) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw", enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(`tg:${telegramId}`));
  return [...new Uint8Array(sig)]
    .map(b => b.toString(16).padStart(2, "0")).join("");
}

async function signIn(env, email, password) {
  const res = await fetch(`${env.SUPABASE_URL}/auth/v1/token?grant_type=password`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "apikey": env.SUPABASE_ANON_KEY
    },
    body: JSON.stringify({ email, password })
  });
  if (!res.ok) {
    if (res.status === 400 && (await res.json()).error_code === "invalid_credentials") return null;
    throw new Error("Sign-in failed");
  }
  const data = await res.json();
  return data.access_token ? data : null;
}

async function createUser(env, email, password, tgUser) {
  const res = await fetch(`${env.SUPABASE_URL}/auth/v1/admin/users`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "apikey": env.SUPABASE_SECRET_KEY
    },
    body: JSON.stringify({
      email,
      password,
      email_confirm: true,
      user_metadata: {
        telegram_id: tgUser.id,
        first_name: tgUser.first_name || null,
        last_name: tgUser.last_name || null,
        username: tgUser.username || null
      }
    })
  });
  if (!res.ok) return { ok: false, error: await res.text() };
  return { ok: true };
}

export function isAdmin(env, id) {
  return Number.isSafeInteger(id) && id > 0 &&
    (env.SUPER_ADMIN_TELEGRAM_IDS || "").split(",").some(item => item.trim() === String(id));
}
