const ORIGIN = "https://blacksuperpower.github.io";
const MAX_BALANCE = 100000000;
const SHOP = {
  gold_supporter: 250,
  midnight: 300,
  ocean: 500
};
const encoder = new TextEncoder();

function reply(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": ORIGIN,
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
      "Cache-Control": "no-store",
      "Vary": "Origin"
    }
  });
}

async function hmacKey(key) {
  return crypto.subtle.importKey(
    "raw", key, { name: "HMAC", hash: "SHA-256" },
    false, ["sign", "verify"]
  );
}

async function authenticate(initData, token) {
  if (typeof initData !== "string" || initData.length > 16000)
    return null;
  const params = new URLSearchParams(initData);
  const fields = [...params.entries()];
  if (new Set(fields.map(([k]) => k)).size !== fields.length)
    return null;
  const hash = params.get("hash") || "";
  if (!/^[0-9a-f]{64}$/i.test(hash)) return null;
  const time = Number(params.get("auth_date"));
  const now = Math.floor(Date.now() / 1000);
  if (!Number.isInteger(time) || time < now - 3600 || time > now + 60)
    return null;
  const data = fields.filter(([k]) => k !== "hash")
    .sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
    .map(([k, v]) => k + "=" + v).join("\n");
  const secret = await crypto.subtle.sign(
    "HMAC", await hmacKey(encoder.encode("WebAppData")),
    encoder.encode(token)
  );
  const valid = await crypto.subtle.verify(
    "HMAC", await hmacKey(secret),
    Uint8Array.from(hash.match(/../g), h => parseInt(h, 16)),
    encoder.encode(data)
  );
  if (!valid) return null;
  try {
    const user = JSON.parse(params.get("user"));
    return Number.isSafeInteger(user?.id) && user.id > 0
      ? { id: String(user.id), startParam: params.get("start_param") }
      : null;
  } catch {
    return null;
  }
}

async function register(db, id, startParam) {
  const find = () => db.prepare(
    "SELECT telegram_id FROM users WHERE telegram_id = ?"
  ).bind(id).first();
  if (await find()) return;
  const insert = db.prepare(
    "INSERT INTO users (telegram_id) VALUES (?)"
  ).bind(id);
  const match = typeof startParam === "string" &&
    /^ref_([0-9a-f]{24})$/.exec(startParam);
  try {
    if (match) {
      await db.batch([
        insert,
        db.prepare(
          "INSERT INTO referrals (referred_id, referrer_id) SELECT ?, telegram_id FROM referral_codes WHERE code = ? AND telegram_id <> ?"
        ).bind(id, match[1], id)
      ]);
    } else {
      await insert.run();
    }
  } catch (e) {
    if (!(await find())) throw e;
  }
}

async function referralCode(db, id) {
  const find = () => db.prepare(
    "SELECT code FROM referral_codes WHERE telegram_id = ?"
  ).bind(id).first();
  for (let i = 0; i < 3; i++) {
    const row = await find();
    if (row) return row.code;
    const code = Array.from(crypto.getRandomValues(new Uint8Array(12)),
      b => b.toString(16).padStart(2, "0")).join("");
    await db.prepare(
      "INSERT OR IGNORE INTO referral_codes (code, telegram_id) VALUES (?, ?)"
    ).bind(code, id).run();
  }
  const row = await find();
  if (!row) throw new Error("referral_code_unavailable");
  return row.code;
}

async function buy(db, id, itemId, env) {
  if (typeof itemId !== "string" || !Object.hasOwn(SHOP, itemId))
    return reply({ ok: false, error: "invalid_item" }, 400);
  const cost = SHOP[itemId];
  const existing = () => db.prepare(
    "SELECT cost FROM demo_unlocks WHERE telegram_id = ? AND item_id = ?"
  ).bind(id, itemId).first();
  if (!(await existing())) {
    try {
      await db.batch([
        db.prepare(
          "UPDATE users SET demo_balance = demo_balance - ? WHERE telegram_id = ?"
        ).bind(cost, id),
        db.prepare(
          "INSERT INTO demo_unlocks (telegram_id, item_id, cost) VALUES (?, ?, ?)"
        ).bind(id, itemId, cost)
      ]);
    } catch (e) {
      if (!(await existing())) {
        const user = await db.prepare(
          "SELECT demo_balance FROM users WHERE telegram_id = ?"
        ).bind(id).first();
        if (user.demo_balance < cost)
          return reply({ ok: false, error: "insufficient_demo_balance" }, 409);
        throw e;
      }
    }
  }
  return reply(await wallet(db, id, env));
}

async function wallet(db, id, env) {
  const user = await db.prepare(
    "SELECT demo_balance, created_at FROM users WHERE telegram_id = ?"
  ).bind(id).first();
  const { results } = await db.prepare(
    "SELECT amount, created_at FROM demo_transactions WHERE telegram_id = ? ORDER BY created_at DESC, rowid DESC LIMIT 25"
  ).bind(id).all();
  const code = await referralCode(db, id);
  const count = await db.prepare(
    "SELECT COUNT(*) AS n FROM referrals WHERE referrer_id = ?"
  ).bind(id).first();
  const purchases = await db.prepare(
    "SELECT item_id, cost, created_at FROM demo_unlocks WHERE telegram_id = ? ORDER BY created_at DESC, item_id"
  ).bind(id).all();
  const schemaReady = await starsSchema(db);
  const paid = schemaReady ? await db.prepare(
    "SELECT balance FROM paid_wallets WHERE telegram_id=?"
  ).bind(id).first() : null;
  return { ok: true, account_id:id, admin_allowed:isAdmin(env,id), support: await supportState(db,id), paid_balance: schemaReady ? (paid?.balance ?? 0) : null,
    stars_available: STARS_ACTIVE && schemaReady, star_packs: PACKS,
    demo_balance: user.demo_balance,
    created_at: user.created_at, history: results,
    referral_link: "https://t.me/unitycommunitypal_bot?startapp=ref_" + code,
    referral_count: count.n, shop_items: SHOP,
    purchases: purchases.results };
}

// Payment circuit is deliberately locked in this release.
// No environment variable or request can enable live Stars.
const STARS_ACTIVE = false;
const PACKS = {
  starter: { stars: 100, coins: 100 },
  standard: { stars: 250, coins: 250 },
  large: { stars: 500, coins: 500 }
};
const ORDER_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const STAR_TABLES = "'star_orders','paid_wallets','star_precheckouts','star_receipts'";

async function starsSchema(db) {
  const row = await db.prepare(
    "SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table' AND name IN (" + STAR_TABLES + ")"
  ).first();
  return row.n === 4;
}

async function telegram(env, method, payload) {
  const response = await fetch("https://api.telegram.org/bot" + env.BOT_TOKEN + "/" + method, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(6500)
  });
  const result = await response.json();
  if (!response.ok || result.ok !== true) throw new Error("telegram_api_error");
  return result.result;
}

async function createInvoice(db, userId, packId, api) {
  if (typeof packId !== "string" || !Object.hasOwn(PACKS, packId)) return null;
  const pack = PACKS[packId];
  const id = crypto.randomUUID();
  await db.prepare(
    "INSERT INTO star_orders (id,telegram_id,pack_id,stars,coins,status) VALUES (?,?,?,?,?,'pending')"
  ).bind(id, userId, packId, pack.stars, pack.coins).run();
  const link = await api("createInvoiceLink", {
    title: pack.coins + " UNITY COIN",
    description: "Internal digital credits for UNITY cosmetics. No cash value or withdrawal. Not a donation.",
    payload: id, currency: "XTR", provider_token: "",
    prices: [{ label: "UNITY COIN", amount: pack.stars }]
  });
  if (typeof link !== "string" || !link.startsWith("https://t.me/"))
    throw new Error("invalid_invoice_link");
  return { order_id: id, invoice_link: link };
}

function paymentMatches(order, payment, user) {
  return !!order && Number.isSafeInteger(user?.id) && user.id > 0 &&
    order.telegram_id === String(user.id) &&
    payment.currency === "XTR" &&
    Number.isSafeInteger(payment.total_amount) && payment.total_amount === order.stars &&
    payment.invoice_payload === order.id;
}

async function orderById(db, id) {
  if (typeof id !== "string" || !ORDER_ID.test(id)) return null;
  return db.prepare("SELECT * FROM star_orders WHERE id=?").bind(id).first();
}

async function reserveCheckout(db, query) {
  if (!query || typeof query.id !== "string" || !query.id || query.id.length > 256)
    return false;
  const order = await orderById(db, query.invoice_payload);
  if (!paymentMatches(order, query, query.from)) return false;
  const reservation = () => db.prepare(
    "SELECT p.query_id, o.status FROM star_precheckouts p JOIN star_orders o ON o.id=p.order_id WHERE p.order_id=?"
  ).bind(order.id).first();
  if (order.status === "pending") {
    try {
      await db.batch([
        db.prepare(
          "INSERT INTO star_precheckouts (order_id,query_id) SELECT id,? FROM star_orders WHERE id=? AND status='pending'"
        ).bind(query.id, order.id),
        db.prepare(
          "UPDATE star_orders SET status='prechecked' WHERE id=? AND status='pending' AND EXISTS(SELECT 1 FROM star_precheckouts WHERE order_id=? AND query_id=?)"
        ).bind(order.id, order.id, query.id)
      ]);
    } catch (error) {
      const row = await reservation();
      if (!row) throw error;
    }
  }
  const row = await reservation();
  return row?.query_id === query.id && row.status === "prechecked";
}

async function settlePayment(db, message) {
  const payment = message?.successful_payment;
  if (!payment) return false;
  const charge = payment.telegram_payment_charge_id;
  if (typeof charge !== "string" || !charge || charge.length > 256) return false;
  const order = await orderById(db, payment.invoice_payload);
  if (!paymentMatches(order, payment, message.from)) return false;
  const receipt = () => db.prepare(
    "SELECT r.*,o.status,o.telegram_charge_id FROM star_receipts r JOIN star_orders o ON o.id=r.order_id WHERE r.charge_id=? OR r.order_id=?"
  ).bind(charge, order.id).all();
  const matches = async () => {
    const { results } = await receipt();
    return results.length === 1 && results[0].charge_id === charge &&
      results[0].order_id === order.id && results[0].telegram_id === order.telegram_id &&
      results[0].stars === order.stars && results[0].coins === order.coins &&
      results[0].status === "paid" && results[0].telegram_charge_id === charge;
  };
  if (order.status === "paid") return matches();
  if (order.status !== "prechecked") return false;
  const reserved = await db.prepare(
    "SELECT order_id FROM star_precheckouts WHERE order_id=?"
  ).bind(order.id).first();
  if (!reserved) return false;
  try {
    // A duplicate receipt fails the entire atomic batch: no extra credit.
    await db.batch([
      db.prepare(
        "INSERT INTO star_receipts (charge_id,order_id,telegram_id,stars,coins) VALUES (?,?,?,?,?)"
      ).bind(charge, order.id, order.telegram_id, order.stars, order.coins),
      db.prepare(
        "INSERT INTO paid_wallets (telegram_id,balance) VALUES (?,?) ON CONFLICT(telegram_id) DO UPDATE SET balance=balance+excluded.balance"
      ).bind(order.telegram_id, order.coins),
      db.prepare(
        "UPDATE star_orders SET status='paid',telegram_charge_id=?,paid_at=CURRENT_TIMESTAMP WHERE id=?"
      ).bind(charge,order.id)
    ]);
  } catch (error) {
    if (await matches()) return true;
    const { results } = await receipt();
    if (results.length) return false;
    throw error;
  }
  return matches();
}

async function validWebhookSecret(request, secret) {
  const given = request.headers.get("X-Telegram-Bot-Api-Secret-Token") || "";
  if (typeof secret !== "string" || !/^[A-Za-z0-9_-]{32,256}$/.test(secret) ||
      !given || given.length > 256) return false;
  const a = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(secret)));
  const b = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(given)));
  let diff = 0;
  for (let i=0; i<a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function handleWebhook(db, update, api) {
  if (update?.pre_checkout_query) {
    const q = update.pre_checkout_query;
    const ok = await reserveCheckout(db, q);
    await api("answerPreCheckoutQuery", {
      pre_checkout_query_id: q.id, ok,
      ...(!ok ? { error_message: "Order is unavailable or does not match. Please request a new invoice." } : {})
    });
  }
  if (update?.message?.successful_payment) {
    if (!await settlePayment(db, update.message)) {
      // Do not acknowledge an inconsistent payment as processed.
      return reply({ ok: false, error: "payment_needs_review" }, 409);
    }
  }
  return reply({ ok: true });
}

async function webhook(request, env) {
  if (!await validWebhookSecret(request, env.WEBHOOK_SECRET))
    return reply({ ok: false, error: "unauthorized" }, 401);
  if (!STARS_ACTIVE)
    return reply({ ok: false, error: "payments_disabled" }, 503);
  const raw = await request.text();
  if (raw.length > 65536) return reply({ ok: false, error: "body_too_large" }, 413);
  return handleWebhook(env.DB, JSON.parse(raw), (method, payload) => telegram(env, method, payload));
}


// Charity receipts are never produced by demo credits or Stars purchases.
// Humanitarian fundraising remains closed. Only verified, non-reversed partner
// receipts may count, and opting in reveals only a pseudonym and badge level.
const SUPPORT_LEVELS = [1,5,10,15,25,35,50,75,100,150,200,300,500,750,1000,1500,2000,2500,3500,5000,7500,10000,15000,25000,50000].map(x=>x*100);

function supportLevel(cents) {
  return SUPPORT_LEVELS.filter(x=>cents>=x).length;
}

async function supportSchema(db) {
  const row = await db.prepare("SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table' AND name IN ('support_contributions','support_profiles')").first();
  return row.n===2;
}

async function nicknameDisplaySchema(db){
  return !!await db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='support_nicknames'").first();
}
function displayNickname(alias,name){
  return typeof name==="string"&&normalizeNickname(name)===alias?name:null;
}
async function supportState(db,id) {
  const ready=await supportSchema(db);
  const base={ready, fundraising_open:false, thresholds:SUPPORT_LEVELS,
    total_cents:null, level:0, alias:null, visible:false, leaders:[]};
  if(!ready)return base;
  const total=await db.prepare("SELECT COALESCE(SUM(amount_usd_cents),0) AS total FROM support_contributions WHERE telegram_id=? AND status='verified'").bind(id).first();
  const displayReady=await nicknameDisplaySchema(db);
  const pref=await db.prepare(displayReady?
    "SELECT p.alias,p.visible,n.display_name FROM support_profiles p LEFT JOIN support_nicknames n ON n.telegram_id=p.telegram_id WHERE p.telegram_id=?":
    "SELECT alias,visible FROM support_profiles WHERE telegram_id=?").bind(id).first();
  const {results}=await db.prepare(displayReady?
    "SELECT p.alias,n.display_name,SUM(c.amount_usd_cents) AS total FROM support_profiles p JOIN support_contributions c ON c.telegram_id=p.telegram_id LEFT JOIN support_nicknames n ON n.telegram_id=p.telegram_id WHERE p.visible=1 AND c.status='verified' GROUP BY p.telegram_id,p.alias,n.display_name HAVING SUM(c.amount_usd_cents)>=? ORDER BY total DESC,p.alias ASC LIMIT 25":
    "SELECT p.alias,SUM(c.amount_usd_cents) AS total FROM support_profiles p JOIN support_contributions c ON c.telegram_id=p.telegram_id WHERE p.visible=1 AND c.status='verified' GROUP BY p.telegram_id,p.alias HAVING SUM(c.amount_usd_cents)>=? ORDER BY total DESC,p.alias ASC LIMIT 25"
  ).bind(SUPPORT_LEVELS[0]).all();
  return {...base,total_cents:total.total,level:supportLevel(total.total),alias:pref?.alias??null,
    ...(displayNickname(pref?.alias,pref?.display_name)?{display_name:pref.display_name}:{}),
    visible:pref?.visible===1,leaders:results.map((r,i)=>({rank:i+1,alias:r.alias,level:supportLevel(r.total),
      ...(displayNickname(r.alias,r.display_name)?{display_name:r.display_name}:{})}))};
}

// Keep normalized uniqueness in the existing alias column; store original casing separately.
function normalizeNickname(value) {
  if(typeof value!=="string" || value.length>100)return null;
  const display=value.trim().normalize("NFC");
  if(!/^(?:[A-Za-z0-9_]{3,24}|[А-Яа-яЁё0-9_]{3,24})$/u.test(display))return null;
  const nickname=display.toLowerCase();
  if(!/^(?:[a-z0-9_]{3,24}|[а-яё0-9_]{3,24})$/u.test(nickname) ||
    !/[a-zа-яё]/u.test(nickname) ||
    /^(?:unity|admin|moderator|support|official|админ|модератор|поддержка)/u.test(nickname))return null;
  return nickname;
}
async function setNickname(db,id,value) {
  const nickname=normalizeNickname(value);
  if(!nickname)return reply({ok:false,error:"invalid_nickname"},400);
  if(!await supportSchema(db))return reply({ok:false,error:"support_not_configured"},503);
  const display=value.trim().normalize("NFC");
  // Create the additive table only once, when a verified account saves a nickname.
  if(!await nicknameDisplaySchema(db)){
    await db.prepare("CREATE TABLE IF NOT EXISTS support_nicknames (telegram_id TEXT PRIMARY KEY REFERENCES support_profiles(telegram_id), display_name TEXT NOT NULL CHECK(length(display_name) BETWEEN 3 AND 24))").run();
  }
  try {
    await db.batch([
      db.prepare("INSERT INTO support_profiles (telegram_id,alias,visible) VALUES (?,?,0) ON CONFLICT(telegram_id) DO UPDATE SET alias=excluded.alias").bind(id,nickname),
      db.prepare("INSERT INTO support_nicknames (telegram_id,display_name) VALUES (?,?) ON CONFLICT(telegram_id) DO UPDATE SET display_name=excluded.display_name").bind(id,display)
    ]);
  } catch(error) {
    const owner=await db.prepare("SELECT telegram_id FROM support_profiles WHERE alias=?").bind(nickname).first();
    if(owner && owner.telegram_id!==id)return reply({ok:false,error:"nickname_taken"},409);
    throw error;
  }
  return reply({ok:true,support:await supportState(db,id)});
}

async function setSupportVisibility(db,id,visible) {
  if(typeof visible!=="boolean")return reply({ok:false,error:"invalid_visibility"},400);
  if(!await supportSchema(db))return reply({ok:false,error:"support_not_configured"},503);
  if(!visible) {
    await db.prepare("UPDATE support_profiles SET visible=0 WHERE telegram_id=?").bind(id).run();
  } else {
    const existing=await db.prepare("SELECT alias FROM support_profiles WHERE telegram_id=?").bind(id).first();
    if(!existing){
      for(let i=0;i<3;i++){
        const alias="UNITY-"+Array.from(crypto.getRandomValues(new Uint8Array(6)),x=>x.toString(16).padStart(2,"0")).join("").toUpperCase();
        await db.prepare("INSERT OR IGNORE INTO support_profiles (telegram_id,alias,visible) VALUES (?,?,0)").bind(id,alias).run();
        if(await db.prepare("SELECT alias FROM support_profiles WHERE telegram_id=?").bind(id).first())break;
      }
      if(!await db.prepare("SELECT alias FROM support_profiles WHERE telegram_id=?").bind(id).first())throw new Error("support_alias_unavailable");
    }
    await db.prepare("UPDATE support_profiles SET visible=1 WHERE telegram_id=?").bind(id).run();
  }
  return reply({ok:true,support:await supportState(db,id)});
}


// Administrator permission comes only from the server environment and the
// Telegram-signed identity; never from a nickname or client-supplied flag.
function adminId(env){
  const value=typeof env?.ADMIN_TELEGRAM_ID==="string"?env.ADMIN_TELEGRAM_ID.trim():"";
  return /^[1-9][0-9]{0,15}$/.test(value)&&Number.isSafeInteger(Number(value))?value:null;
}
function isAdmin(env,id){return adminId(env)===id;}
async function adminStats(db){
  const overview=await db.prepare(`SELECT
    (SELECT COUNT(*) FROM users) AS users,
    (SELECT COUNT(*) FROM users WHERE created_at>=datetime('now','-1 day')) AS new_24h,
    (SELECT COUNT(*) FROM users WHERE created_at>=datetime('now','-7 days')) AS new_7d,
    (SELECT COUNT(*) FROM (SELECT telegram_id FROM users WHERE created_at>=datetime('now','-7 days')
      UNION SELECT telegram_id FROM demo_transactions WHERE created_at>=datetime('now','-7 days')
      UNION SELECT telegram_id FROM demo_unlocks WHERE created_at>=datetime('now','-7 days'))) AS active_7d,
    (SELECT COUNT(*) FROM referrals) AS referrals,
    (SELECT COUNT(*) FROM demo_transactions) AS demo_credits,
    (SELECT COALESCE(SUM(amount),0) FROM demo_transactions) AS demo_issued,
    (SELECT COALESCE(SUM(demo_balance),0) FROM users) AS demo_balance,
    (SELECT COUNT(*) FROM demo_unlocks) AS demo_purchases,
    (SELECT COALESCE(SUM(cost),0) FROM demo_unlocks) AS demo_spent
  `).first();
  const items=(await db.prepare("SELECT item_id, COUNT(*) AS purchases FROM demo_unlocks GROUP BY item_id ORDER BY purchases DESC,item_id").all()).results;
  const starsReady=await starsSchema(db);
  const supportReady=await supportSchema(db);
  const stars=starsReady?await db.prepare(`SELECT COUNT(*) AS payments,COALESCE(SUM(r.stars),0) AS gross_stars,COALESCE(SUM(r.coins),0) AS issued_coins
    FROM star_receipts r JOIN star_orders o ON r.order_id=o.id
    WHERE o.status='paid' AND r.telegram_id=o.telegram_id AND r.charge_id=o.telegram_charge_id AND r.stars=o.stars AND r.coins=o.coins`).first():null;
  const aid=supportReady?await db.prepare(`SELECT
    COUNT(CASE WHEN status='verified' THEN 1 END) AS verified_receipts,
    COUNT(DISTINCT CASE WHEN status='verified' THEN telegram_id END) AS supporters,
    COALESCE(SUM(CASE WHEN status='verified' THEN amount_usd_cents ELSE 0 END),0) AS verified_usd_cents,
    COUNT(CASE WHEN status='reversed' THEN 1 END) AS reversed_receipts
    FROM support_contributions`).first():null;
  return {ok:true,overview,items,stars,aid,stars_enabled:STARS_ACTIVE&&starsReady,
    fundraising_open:false,net_income:null,as_of:new Date().toISOString()};
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const origin = request.headers.get("Origin");
    if (origin && origin !== ORIGIN)
      return reply({ ok: false, error: "origin_denied" }, 403);
    if (request.method === "OPTIONS")
      return reply(null);

    try {
      if (request.method === "POST" && path === "/telegram/webhook")
        return await webhook(request, env);
      if (request.method === "GET" && ["/", "/health"].includes(path)) {
        const tables = await env.DB.prepare(
          "SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'table' AND name IN ('users', 'demo_transactions', 'referral_codes', 'referrals', 'demo_unlocks')"
        ).first();
        const ready = Boolean(env.BOT_TOKEN) && tables.n === 5;
        const schema = await starsSchema(env.DB);
        return reply({ ok: ready, service: "UNITY API", mode: "demo", release: "admin-preview-1",
          referrals: ready, shop: ready, stars_schema: schema,
          stars: STARS_ACTIVE && schema ? "enabled" : "disabled",
          webhook_secret_set: Boolean(env.WEBHOOK_SECRET), admin_configured: Boolean(adminId(env)), support_schema: await supportSchema(env.DB), fundraising: "closed" },
          ready ? 200 : 503);
      }

      if (request.method !== "POST" ||
          !["/me", "/demo/credit", "/demo/buy", "/stars/invoice", "/support/visibility", "/profile/nickname", "/admin/stats"].includes(path))
        return reply({ ok: false, error: "not_found" }, 404);
      if (!env.BOT_TOKEN || !env.DB)
        return reply({ ok: false, error: "not_configured" }, 503);

      let body;
      try {
        if (Number(request.headers.get("Content-Length")) > 20000)
          return reply({ ok: false, error: "body_too_large" }, 413);
        const raw = await request.text();
        if (raw.length > 20000)
          return reply({ ok: false, error: "body_too_large" }, 413);
        body = JSON.parse(raw);
      } catch {
        return reply({ ok: false, error: "bad_json" }, 400);
      }

      const account = await authenticate(body?.initData, env.BOT_TOKEN);
      if (!account) return reply({ ok: false, error: "unauthorized" }, 401);

      const db = env.DB;
      const id = account.id;
      if(path==="/admin/stats"){
        if(!isAdmin(env,id))return reply({ok:false,error:"admin_denied"},403);
        return reply(await adminStats(db));
      }
      await register(db, id, account.startParam);

      if (path === "/support/visibility")return await setSupportVisibility(db,id,body.visible);
      if (path === "/profile/nickname")return await setNickname(db,id,body.nickname);

      if (path === "/stars/invoice") {
        if (!STARS_ACTIVE || !await starsSchema(db))
          return reply({ ok: false, error: "payments_disabled" }, 503);
        const invoice = await createInvoice(db, id, body.packId,
          (method, payload) => telegram(env, method, payload));
        return invoice ? reply({ ok: true, ...invoice })
          : reply({ ok: false, error: "invalid_pack" }, 400);
      }

      if (path === "/demo/buy")
        return await buy(db, id, body.itemId, env);

      if (path === "/demo/credit") {
        const amount = body.amount;
        const requestId = body.requestId;
        if (![100, 500, 1000].includes(amount) ||
            typeof requestId !== "string" ||
            !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(requestId))
          return reply({ ok: false, error: "invalid_credit" }, 400);

        const tx = id + ":" + requestId.toLowerCase();
        const existing = () => db.prepare(
          "SELECT amount FROM demo_transactions WHERE id = ? AND telegram_id = ?"
        ).bind(tx, id).first();

        let previous = await existing();
        if (!previous) {
          try {
            await db.batch([
              db.prepare(
                "UPDATE users SET demo_balance = CASE WHEN demo_balance <= ? THEN demo_balance + ? ELSE -1 END WHERE telegram_id = ?"
              ).bind(MAX_BALANCE - amount, amount, id),
              db.prepare(
                "INSERT INTO demo_transactions (id, telegram_id, amount) VALUES (?, ?, ?)"
              ).bind(tx, id, amount)
            ]);
          } catch (e) {
            previous = await existing();
            if (!previous) {
              const row = await db.prepare(
                "SELECT demo_balance FROM users WHERE telegram_id = ?"
              ).bind(id).first();
              if (row.demo_balance > MAX_BALANCE - amount)
                return reply({ ok: false, error: "demo_limit" }, 409);
              throw e;
            }
          }
        }
        if (previous && previous.amount !== amount)
          return reply({ ok: false, error: "request_id_conflict" }, 409);
      }

      return reply(await wallet(db, id, env));
    } catch {
      return reply({ ok: false, error: "server_error" }, 500);
    }
  }
};
