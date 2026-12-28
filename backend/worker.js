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
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
      "X-Frame-Options": "DENY",
      "Vary": "Origin"
    }
  });
}

// Enforce a byte (not character) limit before parsing JSON. Do not retain oversized bodies.
async function readJsonObject(request, limit) {
  const size = request.headers.get("Content-Length");
  if (size !== null && Number(size) > limit) return {error:"body_too_large",status:413};
  if (!/^application\/json(?:\s*;|$)/i.test(request.headers.get("Content-Type") || ""))
    return {error:"unsupported_media_type",status:415};
  if (!request.body) return {error:"bad_json",status:400};
  const reader = request.body.getReader();
  const decoder = new TextDecoder("utf-8", {fatal:true});
  let bytes=0, raw="";
  try {
    while (true) {
      const {done,value}=await reader.read();
      if(done)break;
      bytes+=value.byteLength;
      if(bytes>limit){
        try {await reader.cancel()} catch {}
        return {error:"body_too_large",status:413};
      }
      raw+=decoder.decode(value,{stream:true});
    }
    raw+=decoder.decode();
    const data=JSON.parse(raw);
    if(!data || typeof data!=="object" || Array.isArray(data))return {error:"bad_json",status:400};
    return {data};
  } catch {
    try {await reader.cancel()} catch {}
    return {error:"bad_json",status:400};
  } finally {reader.releaseLock()}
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
  if (await find()) return false;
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
      return true;
    } else {
      await insert.run();
    }
  } catch (e) {
    if (!(await find())) throw e;
  }
  return false;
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
    referral_count: count.n, activity: await safeActivityState(db,id,count.n), shop_items: SHOP,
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
  if (!response.ok || result.ok !== true) {const error=new Error("telegram_api_error");error.telegramCode=Number.isSafeInteger(result.error_code)?result.error_code:response.status;throw error;}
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

// Private command replies and the payment circuit have separate gates.
const BOT_APP = "https://blacksuperpower.github.io/unity-mini-app/unity-v7.html?rev=29";
const BOT_WEBHOOK = "https://unity-api.egazhev23.workers.dev/telegram/webhook";
const BOT_TEXT = {
  en:{
    open:"Open UNITY",welcome:"Welcome to UNITY! 🌿\n\nOne community. One purpose. Explore your demo wallet, profile, badges and the support leaderboard.\n\nThis is a demo: no real payments or fundraising are open.",
    help:"UNITY help\n\n/start — welcome and open the app\n/help — this guide\n/about — about the project\n/paysupport — payment information\n\nChoose your language in the app profile. Real payments and fundraising are not open. Do not send passwords, tokens or payment details in this chat.",
    about:"UNITY is a digital community with a planned humanitarian initiative for Palestinian civilians. The demo coins have no monetary value. The fundraising campaign is not open; a verified partner and transparent reporting are required first.",
    paysupport:"Real purchases are disabled in UNITY. No money or Stars should be sent to this bot for purchases or donations. A staffed payment support channel will be announced before payments are enabled. Never send passwords or payment credentials.",
    paymentOff:"UNITY payments are currently disabled.",
    commands:["Open UNITY","Help and commands","About UNITY","Payment support"]
  },
  ru:{
    open:"Открыть UNITY",welcome:"Добро пожаловать в UNITY! 🌿\n\nОдно сообщество. Одна цель. Открой свой демо-кошелёк, профиль, значки и рейтинг поддержки.\n\nСейчас это демо: реальные платежи и благотворительный сбор закрыты.",
    help:"Помощь UNITY\n\n/start — приветствие и запуск приложения\n/help — список команд\n/about — о проекте\n/paysupport — информация о платежах\n\nЯзык приложения можно выбрать в профиле. Реальные платежи и сбор средств закрыты. Не отправляй пароли, токены или платёжные данные в этот чат.",
    about:"UNITY — цифровое сообщество с планируемой гуманитарной инициативой для мирных жителей Палестины. Тестовые коины не имеют денежной стоимости. Сбор средств ещё не открыт: сначала нужен проверенный партнёр и прозрачная отчётность.",
    paysupport:"Реальные покупки в UNITY отключены. Не отправляй этому боту деньги или Stars за покупки и пожертвования. Канал поддержки по платежам с оператором будет объявлен до их запуска. Никогда не отправляй пароли и платёжные реквизиты.",
    paymentOff:"Платежи UNITY сейчас отключены.",
    commands:["Открыть UNITY","Помощь и команды","О проекте","Поддержка по платежам"]
  },
  ar:{
    open:"فتح UNITY",welcome:"مرحباً بك في UNITY! 🌿\n\nمجتمع واحد. هدف واحد. استكشف محفظتك التجريبية وملفك الشخصي والشارات وقائمة الدعم.\n\nهذه نسخة تجريبية: المدفوعات الحقيقية وجمع التبرعات غير متاحين حالياً.",
    help:"مساعدة UNITY\n\n/start — الترحيب وفتح التطبيق\n/help — دليل الأوامر\n/about — عن المشروع\n/paysupport — معلومات المدفوعات\n\nيمكنك اختيار لغة التطبيق في الملف الشخصي. المدفوعات الحقيقية وجمع التبرعات مغلقان. لا ترسل كلمات المرور أو الرموز السرية أو بيانات الدفع في هذه المحادثة.",
    about:"UNITY مجتمع رقمي يخطط لمبادرة إنسانية لمساعدة المدنيين في فلسطين. العملات التجريبية بلا قيمة مالية. لم يبدأ جمع التبرعات؛ يلزم أولاً التحقق من شريك مناسب وتوفير تقارير شفافة.",
    paysupport:"المشتريات الحقيقية معطلة في UNITY. لا ترسل المال أو نجوم تيليجرام إلى هذا البوت مقابل المشتريات أو التبرعات. سيُعلن عن قناة دعم يشرف عليها موظف قبل تفعيل المدفوعات. لا ترسل كلمات المرور أو بيانات الدفع.",
    paymentOff:"مدفوعات UNITY معطلة حالياً.",
    commands:["فتح UNITY","المساعدة والأوامر","عن UNITY","دعم المدفوعات"]
  }
};
const BOT_COMMANDS=["start","help","about","paysupport","subscribe","unsubscribe","news","alerts_on","alerts_off","alerts"];
// Personal alerts have a separate, revocable opt-in from news broadcasts.
const ALERT_SQL=[
 "CREATE TABLE IF NOT EXISTS alert_subscriptions (telegram_id TEXT PRIMARY KEY, lang TEXT NOT NULL CHECK(lang IN ('en','ru','ar')), active INTEGER NOT NULL CHECK(active IN (0,1)), consent_key TEXT NOT NULL, event_date INTEGER NOT NULL, message_id INTEGER NOT NULL, badge_highwater INTEGER NOT NULL DEFAULT 0 CHECK(badge_highwater BETWEEN 0 AND 25))",
 "CREATE TABLE IF NOT EXISTS alert_events (event_key TEXT PRIMARY KEY, telegram_id TEXT NOT NULL, consent_key TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('referral','badge')), status TEXT NOT NULL CHECK(status IN ('sending','sent','failed','skipped','unknown')), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)",
 "CREATE INDEX IF NOT EXISTS alert_events_user_time ON alert_events(telegram_id,created_at)"
];
const ALERT_COPY={
 en:{on:"Personal alerts enabled: new registered referrals and higher verified support badges. Disable at any time with /alerts_off.",off:"Personal alerts disabled. News subscription is unchanged.",active:"Personal alerts are enabled. /alerts_off to disable.",inactive:"Personal alerts are disabled. /alerts_on to enable.",referral:"A new participant registered via your UNITY invitation! Open Friends to see your referral count.",badge:"Your verified support badge reached level",badgeEnd:". Thank you for your support.",footer:"Personal alerts · /alerts_off to stop",commands:["Enable personal alerts","Disable personal alerts","Personal alerts status"]},
 ru:{on:"Личные уведомления включены: новые регистрации по твоей ссылке и повышение подтверждённого уровня поддержки. Отключить — /alerts_off.",off:"Личные уведомления отключены. Подписка на новости не изменилась.",active:"Личные уведомления включены. Отключить — /alerts_off.",inactive:"Личные уведомления отключены. Включить — /alerts_on.",referral:"По твоей пригласительной ссылке UNITY зарегистрировался новый участник! Счётчик приглашённых можно посмотреть в разделе «Друзья».",badge:"Твой подтверждённый уровень поддержки повысился до",badgeEnd:". Спасибо за твою помощь.",footer:"Личные уведомления · Отключить: /alerts_off",commands:["Включить личные уведомления","Отключить личные уведомления","Статус личных уведомлений"]},
 ar:{on:"تم تفعيل الإشعارات الشخصية: التسجيلات الجديدة عبر دعوتك وارتفاع مستوى شارة الدعم الموثق. لإيقافها أرسل /alerts_off.",off:"تم إيقاف الإشعارات الشخصية. لم يتغير اشتراك الأخبار.",active:"الإشعارات الشخصية مفعلة. لإيقافها أرسل /alerts_off.",inactive:"الإشعارات الشخصية معطلة. لتفعيلها أرسل /alerts_on.",referral:"سجّل مشارك جديد عبر رابط دعوتك إلى UNITY! افتح قسم الأصدقاء لعرض عدد الدعوات.",badge:"ارتفع مستوى شارة دعمك الموثق إلى",badgeEnd:". شكراً لدعمك.",footer:"الإشعارات الشخصية · لإيقافها: /alerts_off",commands:["تفعيل الإشعارات الشخصية","إيقاف الإشعارات الشخصية","حالة الإشعارات الشخصية"]}
};
async function alertsReady(db){
 const row=await db.prepare("SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table' AND name IN ('alert_subscriptions','alert_events')").first();
 return row?.n===2;
}
async function ensureAlerts(db){if(!await alertsReady(db))await db.batch(ALERT_SQL.map(q=>db.prepare(q)))}
async function verifiedSupportLevel(db,id){
 if(!await supportSchema(db))return 0;
 const row=await db.prepare("SELECT COALESCE(SUM(amount_usd_cents),0) AS total FROM support_contributions WHERE telegram_id=? AND status='verified'").bind(id).first();
 return supportLevel(row?.total??0);
}
async function alertCommand(db,message,command){
 await ensureAlerts(db);
 const id=String(message.from.id),lang=botLocale(message.from.language_code),copy=ALERT_COPY[lang];
 if(command!=="alerts"){
  const baseline=command==="alerts_on"?await verifiedSupportLevel(db,id):0;
  await db.prepare(`INSERT INTO alert_subscriptions(telegram_id,lang,active,consent_key,event_date,message_id,badge_highwater)
    VALUES(?,?,?,?,?,?,?) ON CONFLICT(telegram_id) DO UPDATE SET lang=excluded.lang,active=excluded.active,
    consent_key=excluded.consent_key,event_date=excluded.event_date,message_id=excluded.message_id,
    badge_highwater=MAX(alert_subscriptions.badge_highwater,excluded.badge_highwater)
    WHERE excluded.event_date>alert_subscriptions.event_date OR (excluded.event_date=alert_subscriptions.event_date AND excluded.message_id>alert_subscriptions.message_id)`)
    .bind(id,lang,command==="alerts_on"?1:0,crypto.randomUUID(),message.date,message.message_id,baseline).run();
 }
 const sub=await db.prepare("SELECT active FROM alert_subscriptions WHERE telegram_id=?").bind(id).first();
 return sub?.active===1?(command==="alerts_on"?copy.on:copy.active):(command==="alerts_off"?copy.off:copy.inactive);
}
async function deliverAlert(db,env,id,key,consent,kind,level){
 // One permanent attempt per real event; no blind resend on timeout.
 const row=await db.prepare(`INSERT OR IGNORE INTO alert_events(event_key,telegram_id,consent_key,kind,status)
    VALUES(?,?,?,?,'sending') RETURNING event_key`).bind(key,id,consent,kind).first();
 if(!row)return;
 let state="unknown";
 try{
  const sub=await db.prepare("SELECT active,lang,consent_key FROM alert_subscriptions WHERE telegram_id=?").bind(id).first();
  if(sub?.active!==1||sub.consent_key!==consent){state="skipped";return}
  // Limit automated notifications to one per chat per second and 20 per hour.
  const rate=await db.prepare("SELECT COUNT(*) AS n,MAX(created_at) AS latest FROM alert_events WHERE telegram_id=? AND event_key<>? AND status IN ('sending','sent','unknown') AND created_at>=datetime('now','-1 hour')").bind(id,key).first();
  if(rate?.n>=20 || (rate?.latest && Date.now()-Date.parse(rate.latest.replace(' ','T')+'Z')<1000)){state="skipped";return}
  const copy=ALERT_COPY[sub.lang];
  const text=(kind==="referral"?copy.referral:copy.badge+" "+level+copy.badgeEnd)+"\n\n"+copy.footer;
  try{
   await telegram(env,"sendMessage",{chat_id:Number(id),text,allow_paid_broadcast:false});state="sent";
  }catch(e){
   if([400,403,429].includes(e?.telegramCode))state="failed";
   if(e?.telegramCode===403)await db.prepare("UPDATE alert_subscriptions SET active=0 WHERE telegram_id=? AND consent_key=?").bind(id,consent).run();
  }
 }finally{
  await db.prepare("UPDATE alert_events SET status=? WHERE event_key=? AND status='sending'").bind(state,key).run();
 }
}
async function referralAlert(db,env,referredId,signupAt){
 if(!await alertsReady(db))return;
 const sub=await db.prepare(`SELECT s.telegram_id,s.consent_key,s.event_date FROM referrals r JOIN alert_subscriptions s ON s.telegram_id=r.referrer_id
   WHERE r.referred_id=? AND r.referrer_id<>r.referred_id AND s.active=1`).bind(referredId).first();
 if(!sub||sub.event_date>signupAt)return;
 await deliverAlert(db,env,sub.telegram_id,"ref:"+referredId,sub.consent_key,"referral",null);
}
async function badgeAlert(db,env,id,support){
 if(support?.ready!==true||!Number.isInteger(support.level)||support.level<1||support.level>25||!await alertsReady(db))return;
 // Advance the high-water mark atomically from the server-verified support state.
 const sub=await db.prepare(`UPDATE alert_subscriptions SET badge_highwater=?
   WHERE telegram_id=? AND active=1 AND badge_highwater<? RETURNING consent_key`).bind(support.level,id,support.level).first();
 if(!sub)return;
 await deliverAlert(db,env,id,"badge:"+id+":"+support.level,sub.consent_key,"badge",support.level);
}
async function runAlert(ctx,job){
 const task=Promise.resolve().then(job).catch(()=>{});
 if(ctx?.waitUntil)ctx.waitUntil(task);
 else await task;
}

// News consent and one-time delivery records are independent of wallets and Stars.
const NEWS_BATCH=5;
const NEWS_SQL=[
  "CREATE TABLE IF NOT EXISTS news_subscribers (telegram_id TEXT PRIMARY KEY, lang TEXT NOT NULL CHECK(lang IN ('en','ru','ar')), active INTEGER NOT NULL CHECK(active IN (0,1)), consent_key TEXT NOT NULL, event_date INTEGER NOT NULL, message_id INTEGER NOT NULL)",
  "CREATE TABLE IF NOT EXISTS news_campaigns (id TEXT PRIMARY KEY, audience TEXT NOT NULL CHECK(audience IN ('all','en','ru','ar')), body TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('active','complete')), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)",
  "CREATE UNIQUE INDEX IF NOT EXISTS news_one_active ON news_campaigns(state) WHERE state='active'",
  "CREATE TABLE IF NOT EXISTS news_deliveries (campaign_id TEXT NOT NULL REFERENCES news_campaigns(id), telegram_id TEXT NOT NULL, consent_key TEXT NOT NULL, status TEXT NOT NULL CHECK(status IN ('queued','sending','sent','failed','skipped','unknown')), attempt_id TEXT, attempted_at TEXT, PRIMARY KEY(campaign_id,telegram_id))",
  "CREATE INDEX IF NOT EXISTS news_delivery_queue ON news_deliveries(campaign_id,status,telegram_id)"
];
async function ensureNews(db){await db.batch(NEWS_SQL.map(q=>db.prepare(q)))}
const NEWS_COPY={
 en:{subscribe:"Subscribed to UNITY news. You can unsubscribe any time with /unsubscribe.",unsubscribe:"Unsubscribed from UNITY news. You can subscribe again with /subscribe.",active:"You're subscribed to UNITY news. /unsubscribe to stop.",inactive:"You're not subscribed. /subscribe to receive UNITY news.",footer:"UNITY news · /unsubscribe to stop",commands:["Subscribe to news","Unsubscribe from news","News subscription status"]},
 ru:{subscribe:"Ты подписался на новости UNITY. Отписаться можно в любое время командой /unsubscribe.",unsubscribe:"Ты отписался от новостей UNITY. Подписаться снова можно командой /subscribe.",active:"Ты подписан на новости UNITY. Для отписки — /unsubscribe.",inactive:"Ты не подписан. Для подписки на новости UNITY — /subscribe.",footer:"Новости UNITY · Отписаться: /unsubscribe",commands:["Подписаться на новости","Отписаться от новостей","Статус подписки"]},
 ar:{subscribe:"تم اشتراكك في أخبار UNITY. يمكنك إلغاء الاشتراك في أي وقت باستخدام /unsubscribe.",unsubscribe:"تم إلغاء اشتراكك في أخبار UNITY. يمكنك الاشتراك مجدداً باستخدام /subscribe.",active:"أنت مشترك في أخبار UNITY. لإلغاء الاشتراك أرسل /unsubscribe.",inactive:"أنت غير مشترك. اشترك في أخبار UNITY باستخدام /subscribe.",footer:"أخبار UNITY · لإلغاء الاشتراك: /unsubscribe",commands:["الاشتراك في الأخبار","إلغاء الاشتراك في الأخبار","حالة الاشتراك"]}
};
async function newsCommand(db,message,command){
  await ensureNews(db);
  const id=String(message.from.id),lang=botLocale(message.from.language_code),copy=NEWS_COPY[lang];
  if(command!=="news"){
    if(!Number.isSafeInteger(message.message_id)||message.message_id<=0)return null;
    // Ignore replayed/stale commands; a new subscription never inherits old deliveries.
    await db.prepare(`INSERT INTO news_subscribers(telegram_id,lang,active,consent_key,event_date,message_id) VALUES(?,?,?,?,?,?)
      ON CONFLICT(telegram_id) DO UPDATE SET lang=excluded.lang, active=excluded.active, consent_key=excluded.consent_key,event_date=excluded.event_date,message_id=excluded.message_id
      WHERE excluded.event_date>news_subscribers.event_date OR (excluded.event_date=news_subscribers.event_date AND excluded.message_id>news_subscribers.message_id)`)
      .bind(id,lang,command==="subscribe"?1:0,crypto.randomUUID(),message.date,message.message_id).run();
  }
  const row=await db.prepare("SELECT active FROM news_subscribers WHERE telegram_id=?").bind(id).first();
  return row?.active===1?(command==="subscribe"?copy.subscribe:copy.active):(command==="unsubscribe"?copy.unsubscribe:copy.inactive);
}
async function newsFinish(db,id){
  // If a worker disappeared during an external send, the outcome is unknown;
  // never resend automatically (Telegram sendMessage has no idempotency key).
  await db.batch([
    db.prepare("UPDATE news_deliveries SET status='unknown' WHERE campaign_id=? AND status='sending' AND attempted_at<datetime('now','-2 minutes')").bind(id),
    db.prepare("UPDATE news_campaigns SET state='complete' WHERE id=? AND state='active' AND NOT EXISTS(SELECT 1 FROM news_deliveries WHERE campaign_id=? AND status IN ('queued','sending'))").bind(id,id)
  ]);
}
async function newsSummary(db,id){
  if(typeof id!=="string"||!ORDER_ID.test(id))return null;
  await newsFinish(db,id);
  const row=await db.prepare("SELECT id,audience,body,state,created_at FROM news_campaigns WHERE id=?").bind(id).first();
  if(!row)return null;
  const counts={queued:0,sending:0,sent:0,failed:0,skipped:0,unknown:0};
  const {results}=await db.prepare("SELECT status,COUNT(*) AS n FROM news_deliveries WHERE campaign_id=? GROUP BY status").bind(id).all();
  for(const x of results)if(Object.hasOwn(counts,x.status))counts[x.status]=x.n;
  return {...row,counts,total:Object.values(counts).reduce((a,b)=>a+b,0)};
}
async function newsOverview(db){
  await ensureNews(db);
  const subscribers={en:0,ru:0,ar:0,all:0};
  const {results}=await db.prepare("SELECT lang,COUNT(*) AS n FROM news_subscribers WHERE active=1 GROUP BY lang").all();
  for(const x of results)if(["en","ru","ar"].includes(x.lang)){subscribers[x.lang]=x.n;subscribers.all+=x.n}
  const active=await db.prepare("SELECT id FROM news_campaigns WHERE state='active' LIMIT 1").first();
  const recent=await db.prepare("SELECT id FROM news_campaigns ORDER BY created_at DESC,rowid DESC LIMIT 1").first();
  const personal_alerts=await alertsReady(db)?(await db.prepare("SELECT COUNT(*) AS n FROM alert_subscriptions WHERE active=1").first()).n:0;
  return {ok:true,subscribers,personal_alerts,campaign:await newsSummary(db,active?.id||recent?.id)};
}
async function newsCreate(db,input){
  await ensureNews(db);
  const id=typeof input.campaignId==="string"?input.campaignId.toLowerCase():"";
  const audience=input.audience,body=typeof input.text==="string"?input.text.trim():"";
  if(!ORDER_ID.test(id)||!["all","en","ru","ar"].includes(audience)||!body||body.length>1000)
    return reply({ok:false,error:"invalid_campaign"},400);
  const existing=()=>db.prepare("SELECT audience,body FROM news_campaigns WHERE id=?").bind(id).first();
  try{
    await db.batch([
      db.prepare("INSERT INTO news_campaigns(id,audience,body,state) VALUES(?,?,?,'active')").bind(id,audience,body),
      db.prepare("INSERT INTO news_deliveries(campaign_id,telegram_id,consent_key,status) SELECT ?,telegram_id,consent_key,'queued' FROM news_subscribers WHERE active=1 AND (?='all' OR lang=?)").bind(id,audience,audience)
    ]);
  }catch(e){
    const row=await existing();
    if(!row)return reply({ok:false,error:"campaign_active"},409);
    if(row.audience!==audience||row.body!==body)return reply({ok:false,error:"campaign_conflict"},409);
  }
  return reply({ok:true,campaign:await newsSummary(db,id)});
}
async function newsSend(db,id,api){
  if(typeof id!=="string"||!ORDER_ID.test(id))return reply({ok:false,error:"invalid_campaign"},400);
  await ensureNews(db);
  const camp=await newsSummary(db,id);
  if(!camp)return reply({ok:false,error:"campaign_missing"},404);
  if(camp.state!=="active")return reply({ok:true,campaign:camp});
  const attempt=crypto.randomUUID();
  // One outstanding batch per campaign. Claim atomically before making any send.
  const {results:rows}=await db.prepare(`WITH candidates AS MATERIALIZED (
    SELECT telegram_id FROM news_deliveries WHERE campaign_id=? AND status='queued'
    AND NOT EXISTS(SELECT 1 FROM news_deliveries WHERE campaign_id=? AND status='sending')
    ORDER BY telegram_id LIMIT ?
  ) UPDATE news_deliveries SET status='sending',attempt_id=?,attempted_at=CURRENT_TIMESTAMP
    WHERE campaign_id=? AND status='queued' AND telegram_id IN(SELECT telegram_id FROM candidates)
    RETURNING telegram_id,consent_key`).bind(id,id,NEWS_BATCH,attempt,id).all();
  await Promise.all(rows.map(async row=>{
    let status="unknown";
    try{
      const sub=await db.prepare("SELECT active,lang,consent_key FROM news_subscribers WHERE telegram_id=?").bind(row.telegram_id).first();
      if(!sub||sub.active!==1||sub.consent_key!==row.consent_key)status="skipped";
      else{
        try{
          await api("sendMessage",{chat_id:row.telegram_id,text:camp.body+"\n\n"+NEWS_COPY[sub.lang].footer,allow_paid_broadcast:false});
          status="sent";
        }catch(e){
          if([400,403,429].includes(e?.telegramCode))status="failed";
          if(e?.telegramCode===403)await db.prepare("UPDATE news_subscribers SET active=0 WHERE telegram_id=? AND consent_key=?").bind(row.telegram_id,row.consent_key).run();
        }
      }
    }finally{
      await db.prepare("UPDATE news_deliveries SET status=? WHERE campaign_id=? AND telegram_id=? AND status='sending' AND attempt_id=?").bind(status,id,row.telegram_id,attempt).run();
    }
  }));
  return reply({ok:true,campaign:await newsSummary(db,id)});
}
async function newsCancel(db,id){
  if(typeof id!=="string"||!ORDER_ID.test(id))return reply({ok:false,error:"invalid_campaign"},400);
  await ensureNews(db);
  await db.prepare("UPDATE news_deliveries SET status='skipped' WHERE campaign_id=? AND status='queued'").bind(id).run();
  const camp=await newsSummary(db,id);
  return camp?reply({ok:true,campaign:camp}):reply({ok:false,error:"campaign_missing"},404);
}

function botLocale(code){
  const key=typeof code==="string"?code.toLowerCase().split(/[-_]/)[0]:"";
  return Object.hasOwn(BOT_TEXT,key)?key:"en";
}
async function handlePrivateCommand(db,message,api){
  if(message?.chat?.type!=="private"||message?.from?.is_bot===true||
      !Number.isSafeInteger(message?.from?.id)||message.from.id<=0||message.chat.id!==message.from.id||
      typeof message?.text!=="string"||message.text.length>256)return;
  // Do not reply to stale commands that were queued before onboarding.
  const now=Math.floor(Date.now()/1000);
  if(!Number.isSafeInteger(message.date)||message.date<now-900||message.date>now+60)return;
  const match=/^\/(start|help|about|paysupport|subscribe|unsubscribe|news|alerts_on|alerts_off|alerts)(?:@[A-Za-z0-9_]{5,32})?(?:\s|$)/i.exec(message.text.trim());
  if(!match)return;
  const copy=BOT_TEXT[botLocale(message.from.language_code)];
  const command=match[1].toLowerCase();
  if(["subscribe","unsubscribe","news","alerts_on","alerts_off","alerts"].includes(command)&&(!Number.isSafeInteger(message.message_id)||message.message_id<=0))return;
  await api("sendMessage",{
    chat_id:message.chat.id,
    text:command==="start"?copy.welcome+"\n\n/subscribe · /unsubscribe · /news\n/alerts_on · /alerts_off · /alerts":
      ["subscribe","unsubscribe","news"].includes(command)?await newsCommand(db,message,command):["alerts_on","alerts_off","alerts"].includes(command)?await alertCommand(db,message,command):copy[command]+(command==="help"?"\n\n/subscribe · /unsubscribe · /news\n/alerts_on · /alerts_off · /alerts":""),
    reply_markup:{inline_keyboard:[[{text:copy.open,web_app:{url:BOT_APP}}]]}
  });
}
async function handleWebhook(db, update, api) {
  if (update?.pre_checkout_query) {
    const q = update.pre_checkout_query;
    if(typeof q.id!=="string"||!q.id||q.id.length>256)return reply({ok:false,error:"invalid_checkout"},400);
    // Always decline checkout when disabled, even with a valid order.
    const ok = STARS_ACTIVE && await reserveCheckout(db, q);
    await api("answerPreCheckoutQuery", {
      pre_checkout_query_id: q.id, ok,
      ...(!ok ? { error_message:STARS_ACTIVE?"Order is unavailable or does not match. Please request a new invoice.":BOT_TEXT[botLocale(q.from?.language_code)].paymentOff } : {})
    });
    return reply({ok:true});
  }
  if (update?.message?.successful_payment) {
    // Unexpected paid events stay unacknowledged for manual review when disabled.
    if (!STARS_ACTIVE) return reply({ok:false,error:"payments_disabled"},503);
    if (!await settlePayment(db, update.message)) {
      return reply({ ok: false, error: "payment_needs_review" }, 409);
    }
    return reply({ok:true});
  }
  await handlePrivateCommand(db,update?.message,api);
  return reply({ ok: true });
}

async function webhook(request, env) {
  if (!await validWebhookSecret(request, env.WEBHOOK_SECRET))
    return reply({ ok: false, error: "unauthorized" }, 401);
  if(!env.BOT_TOKEN)return reply({ok:false,error:"not_configured"},503);
  if(!env.DB)return reply({ok:false,error:"not_configured"},503);
  const parsed=await readJsonObject(request,65536);
  if(parsed.error)return reply({ok:false,error:parsed.error},parsed.status);
  return handleWebhook(env.DB,parsed.data,(method,payload)=>telegram(env,method,payload));
}

// Only a Telegram-authenticated owner can inspect or explicitly activate the bot.
// No arbitrary URL, chat ID, token, or outbound message can be supplied by the client.
async function botStatus(env){
  if(typeof env.WEBHOOK_SECRET!=="string"||!(/^[A-Za-z0-9_-]{32,256}$/).test(env.WEBHOOK_SECRET))
    return reply({ok:true,configured:false,secret_ready:false,conflict:false,pending_updates:null});
  const info=await telegram(env,"getWebhookInfo",{});
  if(typeof info?.url!=="string")throw new Error("invalid_webhook_info");
  return reply({ok:true,configured:info.url===BOT_WEBHOOK,secret_ready:true,conflict:!!info.url&&info.url!==BOT_WEBHOOK,
    pending_updates:Number.isSafeInteger(info.pending_update_count)?info.pending_update_count:null});
}
async function setupBot(env){
  if(typeof env.WEBHOOK_SECRET!=="string"||!(/^[A-Za-z0-9_-]{32,256}$/).test(env.WEBHOOK_SECRET))
    return reply({ok:false,error:"webhook_secret_invalid"},409);
  const previous=await telegram(env,"getWebhookInfo",{});
  if(typeof previous?.url!=="string")throw new Error("invalid_webhook_info");
  if(previous.url && previous.url!==BOT_WEBHOOK)
    return reply({ok:false,error:"webhook_conflict"},409);
  const configured=await telegram(env,"setWebhook",{url:BOT_WEBHOOK,secret_token:env.WEBHOOK_SECRET,
    allowed_updates:["message","pre_checkout_query"],drop_pending_updates:false});
  if(configured!==true)throw new Error("webhook_setup_failed");
  const results=await Promise.all(["","en","ru","ar"].map(lang=>telegram(env,"setMyCommands",{
    ...(lang?{language_code:lang}:{}),
    commands:BOT_COMMANDS.map((command,i)=>({command,description:[...BOT_TEXT[lang||"en"].commands,...NEWS_COPY[lang||"en"].commands,...ALERT_COPY[lang||"en"].commands][i]}))
  })));
  if(!results.every(x=>x===true))throw new Error("bot_commands_failed");
  return reply({ok:true,configured:true,commands_configured:true,secret_ready:true,conflict:false});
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
/* Public, read-only reporting. No payment, publication or donation-creation route. */
const REPORT_SQL=`CREATE TABLE IF NOT EXISTS public_transfer_reports (
  id TEXT PRIMARY KEY,
  partner_name TEXT NOT NULL CHECK(length(partner_name) BETWEEN 1 AND 120),
  amount_usd_cents INTEGER NOT NULL CHECK(typeof(amount_usd_cents)='integer' AND amount_usd_cents BETWEEN 1 AND 1000000000),
  transfer_date TEXT NOT NULL,
  evidence_url TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'draft' CHECK(status IN ('draft','published','withdrawn'))
)`;
async function reportSchema(db){
  return !!await db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name='public_transfer_reports'").first();
}
async function ensureReportSchema(db){
  if(!await reportSchema(db))await db.prepare(REPORT_SQL).run();
}
function publicEvidence(raw){
  if(typeof raw!=="string"||raw.length>1500)return null;
  try{
    const url=new URL(raw);
    if(url.protocol!=="https:"||!url.hostname.includes(".")||url.username||url.password||url.search||url.hash||url.port)return null;
    return url.href;
  }catch{return null}
}
function validReportDate(value){
  if(typeof value!=="string"||!/^\d{4}-\d{2}-\d{2}$/.test(value))return false;
  const time=Date.parse(value+"T00:00:00Z");
  return Number.isFinite(time)&&new Date(time).toISOString().slice(0,10)===value&&value<=new Date().toISOString().slice(0,10);
}
// Directory of independent organizations contacted by UNITY on 2026-12-28.
// Inclusion is not a partnership, endorsement, or permission to fundraise.
const PUBLIC_ORGANIZATIONS=Object.freeze([
  {id:"pcrf",name:"Palestine Children's Relief Fund (PCRF)",site:"https://www.pcrf.net/",source:"https://www.pcrf.net/about-us"},
  {id:"heal",name:"HEAL Palestine",site:"https://www.healpalestine.org/",source:"https://www.healpalestine.org/donate/"},
  {id:"save",name:"Save the Children",site:"https://www.savethechildren.org/",source:"https://www.savethechildren.org/us/ways-to-help/ways-to-give/ways-to-help/cryptocurrency-donation"},
  {id:"mercy",name:"Mercy Corps",site:"https://www.mercycorps.org/",source:"https://www.mercycorps.org/"},
  {id:"anera",name:"Anera",site:"https://www.anera.org/",source:"https://www.anera.org/faq-emergency-response-gaza-west-bank/"}
]);
function publicOrganizations(){
  // No partner identifiers, wallets or receipt mappings are authorized yet.
  // Never claim a zero balance or support total for an unlinked organization.
  return {ok:true,catalog_version:1,fundraising_open:false,organizations:PUBLIC_ORGANIZATIONS.map(org=>({
    ...org,status:"proposal_sent",integration_ready:false,selection_enabled:false,
    verified_usd_cents:null,verified_supporters:null,verified_receipts:null
  })),as_of:new Date().toISOString()};
}

async function publicReport(db) {
  const overview=await db.prepare("SELECT COUNT(*) AS registered_accounts FROM users").first();
  const ready=await supportSchema(db);
  const receipts=ready?await db.prepare(`SELECT COUNT(*) AS receipts,COUNT(DISTINCT telegram_id) AS supporters,
    COALESCE(SUM(amount_usd_cents),0) AS total FROM support_contributions WHERE status='verified'`).first():null;
  // Avoid exposing a single user's amount via a small cohort; zero stays an exact zero.
  const suppressed=!!receipts&&receipts.supporters>0&&receipts.supporters<5;
  const reportsReady=await reportSchema(db);
  const rows=reportsReady?(await db.prepare(`SELECT partner_name,amount_usd_cents,transfer_date,evidence_url
    FROM public_transfer_reports WHERE status='published' ORDER BY transfer_date DESC,id DESC LIMIT 50`).all()).results:[];
  const reports=rows.flatMap(row=>{
    const url=publicEvidence(row.evidence_url);
    return url&&validReportDate(row.transfer_date)&&typeof row.partner_name==="string"&&row.partner_name.trim()&&row.partner_name.length<=120&&
      Number.isSafeInteger(row.amount_usd_cents)&&row.amount_usd_cents>0?
      [{partner:row.partner_name,amount_usd_cents:row.amount_usd_cents,date:row.transfer_date,evidence_url:url}]:[];
  });
  return {ok:true,report_version:1,fundraising_open:false,partner_status:"pending",
    registered_accounts:overview.registered_accounts,
    support_ready:ready,verified_supporters:receipts?.supporters??null,
    verified_receipts:receipts?.receipts??null,verified_usd_cents:suppressed?null:receipts?.total??null,small_cohort:suppressed,
    reports_ready:reportsReady,reports,as_of:new Date().toISOString()};
}

// Owner-only read-only reconciliation. Aggregate counts, never account IDs.
async function releaseReadiness(db,env,starsReady,supportReady){
  const checks=await db.prepare(`WITH credits AS (
     SELECT telegram_id,SUM(amount) AS total FROM demo_transactions GROUP BY telegram_id
   ), spending AS (
     SELECT telegram_id,SUM(cost) AS total FROM demo_unlocks GROUP BY telegram_id
   )
   SELECT
     (SELECT COUNT(*) FROM users u LEFT JOIN credits c ON c.telegram_id=u.telegram_id
      LEFT JOIN spending s ON s.telegram_id=u.telegram_id
      WHERE u.demo_balance<>COALESCE(c.total,0)-COALESCE(s.total,0)
         OR u.demo_balance<0 OR u.demo_balance>?) AS wallet_mismatches,
     (SELECT COUNT(*) FROM demo_transactions t LEFT JOIN users u ON u.telegram_id=t.telegram_id WHERE u.telegram_id IS NULL)
     + (SELECT COUNT(*) FROM demo_unlocks t LEFT JOIN users u ON u.telegram_id=t.telegram_id WHERE u.telegram_id IS NULL) AS orphan_entries
   `).bind(MAX_BALANCE).first();
  return {version:1,wallet_mismatches:checks.wallet_mismatches,orphan_entries:checks.orphan_entries,
    activity_schema:await activitySchema(db),stars_schema:starsReady,support_schema:supportReady,
    webhook_secret_valid:typeof env.WEBHOOK_SECRET==="string"&&/^[A-Za-z0-9_-]{32,256}$/.test(env.WEBHOOK_SECRET),
    payments_locked:!STARS_ACTIVE,fundraising_locked:true};
}
async function adminStats(db,env){
  await ensureReportSchema(db);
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
    fundraising_open:false,net_income:null,readiness:await releaseReadiness(db,env,starsReady,supportReady),as_of:new Date().toISOString()};
}

// Fixed destination; never accept chat IDs or API methods from clients.
const UNITY_CHANNEL="@unityhumanity";
const CHANNEL_SCHEMA=[
  `CREATE TABLE IF NOT EXISTS channel_settings(id INTEGER PRIMARY KEY CHECK(id=1),chat_id TEXT,weekly_enabled INTEGER NOT NULL DEFAULT 0 CHECK(weekly_enabled IN (0,1)))`,
  `CREATE TABLE IF NOT EXISTS channel_posts(id TEXT PRIMARY KEY,kind TEXT NOT NULL CHECK(kind IN ('manual','weekly')),body TEXT NOT NULL CHECK(length(body) BETWEEN 1 AND 3500),due_at INTEGER NOT NULL,created_at INTEGER NOT NULL,status TEXT NOT NULL DEFAULT 'queued' CHECK(status IN ('queued','sending','sent','failed','unknown','canceled','expired')),claimed_at INTEGER,message_id INTEGER)`,
  "CREATE INDEX IF NOT EXISTS channel_due ON channel_posts(status,due_at)",
  "INSERT OR IGNORE INTO channel_settings(id) VALUES(1)"
];
async function ensureChannel(db){await db.batch(CHANNEL_SCHEMA.map(q=>db.prepare(q)))}
async function channelSettings(db){return db.prepare("SELECT chat_id,weekly_enabled FROM channel_settings WHERE id=1").first()}
async function channelInfo(env,allowConnect=false){
  const db=env.DB,settings=await channelSettings(db);
  if(!adminId(env)||!settings||(!settings.chat_id&&!allowConnect))return {ready:false,subscriber_count:null,reason:"not_connected"};
  try{
    const [chat,bot]=await Promise.all([telegram(env,"getChat",{chat_id:settings.chat_id?Number(settings.chat_id):UNITY_CHANNEL}),telegram(env,"getMe",{})]);
    if(chat?.type!=="channel"||typeof chat.username!=="string"||"@"+chat.username.toLowerCase()!==UNITY_CHANNEL||!Number.isSafeInteger(chat.id)||chat.id>=0||!Number.isSafeInteger(bot?.id)||!bot.is_bot)return {ready:false,subscriber_count:null,reason:"wrong_channel"};
    if(settings.chat_id&&settings.chat_id!==String(chat.id))return {ready:false,subscriber_count:null,reason:"wrong_channel"};
    const [member,owner,count]=await Promise.all([
      telegram(env,"getChatMember",{chat_id:chat.id,user_id:bot.id}),
      telegram(env,"getChatMember",{chat_id:chat.id,user_id:Number(adminId(env))}),
      telegram(env,"getChatMemberCount",{chat_id:chat.id}).catch(()=>null)
    ]);
    if(member?.status!=="administrator"||member.can_post_messages!==true||!(owner?.status==="creator"||(owner?.status==="administrator"&&owner.can_post_messages===true)))return {ready:false,subscriber_count:null,reason:"missing_permission"};
    if(!settings.chat_id){
      await db.prepare("UPDATE channel_settings SET chat_id=? WHERE id=1 AND chat_id IS NULL").bind(String(chat.id)).run();
      if((await channelSettings(db)).chat_id!==String(chat.id))return {ready:false,subscriber_count:null,reason:"wrong_channel"};
    }
    return {ready:true,chat_id:chat.id,subscriber_count:Number.isSafeInteger(count)&&count>=0?count:null,reason:null};
  }catch{return {ready:false,subscriber_count:null,reason:"unavailable"}}
}
async function channelCleanup(db,now){
  await db.batch([
    db.prepare("UPDATE channel_posts SET status='unknown' WHERE status='sending' AND claimed_at<=?").bind(now-300000),
    db.prepare("UPDATE channel_posts SET status='expired' WHERE status='queued' AND due_at<?").bind(now-86400000)
  ]);
}
async function channelSnapshot(db,info){
  const s=await channelSettings(db);
  const posts=(await db.prepare("SELECT id,kind,body,due_at,status,message_id,created_at FROM channel_posts ORDER BY CASE WHEN status IN ('queued','sending') THEN 0 ELSE 1 END,created_at DESC,id DESC LIMIT 25").all()).results;
  return {ok:true,channel:{ready:info.ready,subscriber_count:info.subscriber_count,reason:info.reason},weekly_enabled:s.weekly_enabled===1,posts};
}
async function channelDispatch(env,id,info,now){
  if(!info.ready)return;
  // Atomic claim: even overlapping cron and HTTP can only send a post once.
  const db=env.DB;
  const post=await db.prepare(`UPDATE channel_posts SET status='sending',claimed_at=?
    WHERE id=? AND status='queued' AND due_at<=? AND due_at>=?
    AND (kind='manual' OR (SELECT weekly_enabled FROM channel_settings WHERE id=1)=1)
    RETURNING body`).bind(now,id,now,now-86400000).first();
  if(!post)return;
  let status="unknown",messageId=null;
  try{
    const sent=await telegram(env,"sendMessage",{chat_id:info.chat_id,text:post.body,link_preview_options:{is_disabled:true}});
    if(Number.isSafeInteger(sent?.message_id)&&sent.message_id>0){messageId=sent.message_id;status="sent"}
  }catch(e){if([400,401,403,429].includes(e?.telegramCode))status="failed"}
  // No automatic retries of failed or ambiguous deliveries; owner must inspect channel.
  await db.prepare("UPDATE channel_posts SET status=?,message_id=? WHERE id=? AND status='sending'").bind(status,messageId,id).run();
}
async function channelAdmin(env,action,body){
  const db=env.DB,now=Date.now();await ensureChannel(db);await channelCleanup(db,now);
  if(action==="status")return reply(await channelSnapshot(db,await channelInfo(env,true)));
  if(action==="cancel"){
    if(typeof body.postId!=="string"||body.postId.length>80)return reply({ok:false,error:"invalid_post"},400);
    await db.prepare("UPDATE channel_posts SET status='canceled' WHERE id=? AND status='queued'").bind(body.postId).run();
    return reply(await channelSnapshot(db,await channelInfo(env)));
  }
  if(action==="weekly"){
    if(typeof body.enabled!=="boolean"||body.confirmed!==true)return reply({ok:false,error:"invalid_post"},400);
    const info=await channelInfo(env);
    if(body.enabled&&!info.ready)return reply({ok:false,error:"channel_not_ready"},409);
    await db.prepare("UPDATE channel_settings SET weekly_enabled=? WHERE id=1").bind(body.enabled?1:0).run();
    if(!body.enabled)await db.prepare("UPDATE channel_posts SET status='canceled' WHERE kind='weekly' AND status='queued'").run();
    return reply(await channelSnapshot(db,info));
  }
  if(action!=="create")return reply({ok:false,error:"not_found"},404);
  const text=typeof body.text==="string"?body.text.trim():"";
  const postId=typeof body.postId==="string"?body.postId.toLowerCase():"";
  const schedule=body.scheduleAt;
  if(!/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(postId)||
     !text||text.length>3500||body.confirmed!==true||!(schedule===null||Number.isSafeInteger(schedule)))return reply({ok:false,error:"invalid_post"},400);
  const existing=await db.prepare("SELECT body,due_at,kind FROM channel_posts WHERE id=?").bind(postId).first();
  if(existing){
    if(existing.kind!=="manual"||existing.body!==text||(schedule!==null&&existing.due_at!==schedule))return reply({ok:false,error:"request_id_conflict"},409);
    return reply(await channelSnapshot(db,await channelInfo(env)));
  }
  if(schedule!==null&&(schedule<now+30000||schedule>now+90*86400000))return reply({ok:false,error:"invalid_schedule"},400);
  const info=await channelInfo(env);
  if(!info.ready)return reply({ok:false,error:"channel_not_ready"},409);
  const queued=await db.prepare("SELECT COUNT(*) AS n FROM channel_posts WHERE status='queued'").first();
  if(queued.n>=25)return reply({ok:false,error:"queue_full"},409);
  await db.prepare("INSERT OR IGNORE INTO channel_posts(id,kind,body,due_at,created_at) VALUES(?,'manual',?,?,?)").bind(postId,text,schedule??now,now).run();
  const saved=await db.prepare("SELECT body,due_at,kind FROM channel_posts WHERE id=?").bind(postId).first();
  if(saved.body!==text||saved.kind!=="manual"||(schedule!==null&&saved.due_at!==schedule))return reply({ok:false,error:"request_id_conflict"},409);
  if(schedule===null)await channelDispatch(env,postId,info,now);
  return reply(await channelSnapshot(db,info));
}
function weeklyDay(now){
  const moscow=new Date(now+3*3600000);
  return moscow.getUTCDay()===1&&moscow.getUTCHours()===12?moscow.toISOString().slice(0,10):null;
}
async function weeklyText(db,day){
  const r=await publicReport(db),n=r.registered_accounts,c=r.verified_usd_cents;
  const amount=Number.isSafeInteger(c)&&c>=0?"USD "+(c/100).toFixed(2):null;
  // Use only public aggregate metrics; no individual receipts or identifying data.
  return `UNITY · ${day}\nЕженедельный статус (всего с начала проекта) / Weekly status (cumulative) / التقرير الأسبوعي (الإجمالي)\n\nАккаунты / Accounts / الحسابات: ${n}\nПодтверждённая гуманитарная помощь / Verified humanitarian aid / المساعدات الإنسانية المؤكدة: ${amount??"—"}\n\nСбор средств закрыт. Партнёр ещё не утверждён. Тестовые UC не являются деньгами.\nFundraising closed. No approved partner yet. Demo UC have no monetary value.\nجمع التبرعات مغلق. لم يتم اعتماد شريك بعد. النقاط التجريبية ليست أموالاً.\n\nhttps://t.me/unitycommunitypal_bot`;
}
async function channelTick(env,now=Date.now()){
  if(!env.DB||!env.BOT_TOKEN||!adminId(env))return;
  const db=env.DB;await ensureChannel(db);await channelCleanup(db,now);
  const settings=await channelSettings(db);if(!settings.chat_id)return;
  const day=settings.weekly_enabled===1?weeklyDay(now):null;
  const weekId=day?"weekly-"+day:null;
  const needWeekly=weekId&&!await db.prepare("SELECT id FROM channel_posts WHERE id=?").bind(weekId).first();
  const due=(await db.prepare("SELECT id FROM channel_posts WHERE status='queued' AND due_at<=? AND (kind='manual' OR ?=1) ORDER BY due_at,id LIMIT 3").bind(now,settings.weekly_enabled).all()).results;
  if(!needWeekly&&!due.length)return;
  const info=await channelInfo(env);if(!info.ready)return;
  if(needWeekly){
    const text=await weeklyText(db,day);
    await db.prepare("INSERT OR IGNORE INTO channel_posts(id,kind,body,due_at,created_at) SELECT ?,'weekly',?,?,? WHERE (SELECT weekly_enabled FROM channel_settings WHERE id=1)=1").bind(weekId,text,now,now).run();
    await channelDispatch(env,weekId,info,now);
  }
  for(const post of due)await channelDispatch(env,post.id,info,now);
}

// Activity awards are permanently separate from paid wallets and humanitarian receipts.
const ACTIVITY_SCHEMA=[
 `CREATE TABLE IF NOT EXISTS activity_founders (
    number INTEGER PRIMARY KEY CHECK(number BETWEEN 1 AND 1000),
    telegram_id TEXT NOT NULL UNIQUE
 )`,
 `INSERT OR IGNORE INTO activity_founders(number,telegram_id)
    SELECT ROW_NUMBER() OVER(ORDER BY created_at,rowid),telegram_id
    FROM users ORDER BY created_at,rowid LIMIT 1000`,
 `CREATE TRIGGER IF NOT EXISTS activity_founder_on_signup AFTER INSERT ON users
   WHEN (SELECT COALESCE(MAX(number),0) FROM activity_founders)<1000
   BEGIN
     INSERT OR IGNORE INTO activity_founders(number,telegram_id)
       SELECT COALESCE(MAX(number),0)+1,NEW.telegram_id FROM activity_founders;
   END`,
 "CREATE INDEX IF NOT EXISTS activity_demo_user_tx ON demo_transactions(telegram_id,id)"
];
async function activitySchema(db){
 const schema=await db.prepare("SELECT COUNT(*) AS n FROM sqlite_master WHERE (type='table' AND name='activity_founders') OR (type='trigger' AND name='activity_founder_on_signup')").first();
 return schema.n===2;
}
async function ensureActivity(db){
 try{if(!await activitySchema(db))await db.batch(ACTIVITY_SCHEMA.map(q=>db.prepare(q)));return true}
 catch{return false}
}
async function safeActivityState(db,id,referrals){
 try{return await activityState(db,id,referrals)}catch{return null}
}
const ACTIVITY_INVITES=Object.freeze([{id:"invite_1",count:1,amount:100},{id:"invite_3",count:3,amount:500},{id:"invite_10",count:10,amount:500},{id:"invite_25",count:25,amount:1000}]);
function activityDay(now=Date.now()){return new Date(now+3*3600000).toISOString().slice(0,10)}
function activityTx(id,name){return "activity:"+id+":"+name}
async function activityState(db,id,referrals,now=Date.now()){
 const day=activityDay(now);
 const {results}=await db.prepare("SELECT id FROM demo_transactions WHERE telegram_id=? AND id LIKE ?").bind(id,activityTx(id,"%")).all();
 const claimed=new Set(results.map(r=>r.id));
 const dailyCount=results.filter(x=>x.id.startsWith(activityTx(id,"daily:"))).length;
 const founder=await db.prepare("SELECT number FROM activity_founders WHERE telegram_id=?").bind(id).first();
 const founders=await db.prepare("SELECT COUNT(*) AS n FROM activity_founders").first();
 return {version:1,day,day_reset_at:new Date(Date.parse(day+"T00:00:00Z")+21*3600000).toISOString(),
   daily:{amount:100,done:claimed.has(activityTx(id,"daily:"+day)),days:dailyCount},
   channel:{amount:100,done:claimed.has(activityTx(id,"channel"))},
   referrals,milestones:ACTIVITY_INVITES.map(m=>({...m,done:claimed.has(activityTx(id,m.id))})),
   founder_number:founder?.number??null,founders_count:founders.n};
}
async function activityMembership(env,id){
 try{
   await ensureChannel(env.DB);
   const s=await channelSettings(env.DB);
   if(!s?.chat_id)return {ready:false,member:false};
   const chatId=Number(s.chat_id);
   if(!Number.isSafeInteger(chatId)||chatId>=0)return {ready:false,member:false};
   const [chat,result]=await Promise.all([
     telegram(env,"getChat",{chat_id:chatId}),
     telegram(env,"getChatMember",{chat_id:chatId,user_id:Number(id)})
   ]);
   if(chat?.id!==chatId||chat?.type!=="channel"||typeof chat.username!=="string"||"@"+chat.username.toLowerCase()!==UNITY_CHANNEL||result?.user?.id!==Number(id))return {ready:false,member:false};
   return {ready:true,member:["member","administrator","creator"].includes(result.status)||(result.status==="restricted"&&result.is_member===true)};
 }catch{return {ready:false,member:false}}
}
async function claimActivity(db,env,id,task){
 const day=activityDay();
 const milestone=ACTIVITY_INVITES.find(m=>m.id===task);
 if(task!=="daily"&&task!=="channel"&&!milestone)return reply({ok:false,error:"invalid_activity"},400);
 const name=task==="daily"?"daily:"+day:task;
 const reward=milestone?.amount??100,tx=activityTx(id,name);
 const existing=()=>db.prepare("SELECT amount FROM demo_transactions WHERE id=? AND telegram_id=?").bind(tx,id).first();
 const previously=await existing();
 if(previously)return reply({...await wallet(db,id,env),activity_claim:{added:0,already:true}});
 if(task==="channel"){
   const membership=await activityMembership(env,id);
   if(!membership.ready)return reply({ok:false,error:"activity_channel_unavailable"},503);
   if(!membership.member)return reply({ok:false,error:"activity_not_member"},409);
 }
 if(milestone){
   const count=await db.prepare("SELECT COUNT(*) AS n FROM referrals WHERE referrer_id=?").bind(id).first();
   if(count.n<milestone.count)return reply({ok:false,error:"activity_referrals_required"},409);
 }
 // Atomic balance and unique ledger entry: retries/concurrent requests cannot earn twice.
 let added=reward;
 try{
   await db.batch([
     db.prepare("UPDATE users SET demo_balance=CASE WHEN demo_balance<=? THEN demo_balance+? ELSE -1 END WHERE telegram_id=?").bind(MAX_BALANCE-reward,reward,id),
     db.prepare("INSERT INTO demo_transactions(id,telegram_id,amount) VALUES(?,?,?)").bind(tx,id,reward)
   ]);
 }catch(e){
   if(await existing())added=0;
   else {
     const u=await db.prepare("SELECT demo_balance FROM users WHERE telegram_id=?").bind(id).first();
     if(u?.demo_balance>MAX_BALANCE-reward)return reply({ok:false,error:"demo_limit"},409);
     throw e;
   }
 }
 return reply({...await wallet(db,id,env),activity_claim:{added,already:added===0}});
}

// Private community features. No payment or fundraising code is changed.
const HISTORY_PAGE=40;
const ACTIVITY_LEDGER_KIND=`CASE
 WHEN substr(id,1,length('activity:'||telegram_id||':daily:'))='activity:'||telegram_id||':daily:' THEN 'daily'
 WHEN id='activity:'||telegram_id||':channel' THEN 'channel'
 WHEN id='activity:'||telegram_id||':invite_1' THEN 'invite_1'
 WHEN id='activity:'||telegram_id||':invite_3' THEN 'invite_3'
 WHEN id='activity:'||telegram_id||':invite_10' THEN 'invite_10'
 WHEN id='activity:'||telegram_id||':invite_25' THEN 'invite_25'
 ELSE 'credit' END`;
function pageOffset(value){return value===undefined?0:Number.isSafeInteger(value)&&value>=0&&value<=1000000?value:null}
async function accountHistory(db,id,body){
 const offset=pageOffset(body.offset);if(offset===null)return reply({ok:false,error:'invalid_page'},400);
 const rows=(await db.prepare(`SELECT kind,amount,item_id,created_at FROM (
 SELECT ${ACTIVITY_LEDGER_KIND} AS kind,amount,NULL AS item_id,created_at,'tx:'||id AS sort_key FROM demo_transactions WHERE telegram_id=?
 UNION ALL
 SELECT 'purchase',-cost,item_id,created_at,'buy:'||item_id FROM demo_unlocks WHERE telegram_id=?
 ) ORDER BY created_at DESC,sort_key DESC LIMIT ? OFFSET ?`).bind(id,id,HISTORY_PAGE+1,offset).all()).results;
 return reply({ok:true,history_version:1,entries:rows.slice(0,HISTORY_PAGE),next_offset:rows.length>HISTORY_PAGE?offset+HISTORY_PAGE:null});
}
const FEEDBACK_LIMIT=3;
async function ensureFeedback(db){
 await db.batch([
  db.prepare(`CREATE TABLE IF NOT EXISTS community_feedback(
   id TEXT PRIMARY KEY, telegram_id TEXT NOT NULL REFERENCES users(telegram_id),
   category TEXT NOT NULL CHECK(category IN ('bug','idea','other')), message TEXT NOT NULL CHECK(length(message) BETWEEN 5 AND 1000),
   created_at INTEGER NOT NULL, read_at INTEGER)`),
  db.prepare('CREATE INDEX IF NOT EXISTS community_feedback_user_time ON community_feedback(telegram_id,created_at)'),
  db.prepare('CREATE INDEX IF NOT EXISTS community_feedback_time ON community_feedback(created_at DESC,id)')
 ]);
}
async function submitFeedback(db,id,body){
 const requestId=typeof body.requestId==='string'?body.requestId.toLowerCase():'';
 const category=body.category;
 const message=typeof body.message==='string'?body.message.trim():'';
 if(!ORDER_ID.test(requestId)||!['bug','idea','other'].includes(category)||message.length<5||message.length>1000||body.confirmed!==true||/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(message))
  return reply({ok:false,error:'invalid_feedback'},400);
 await ensureFeedback(db);
 const key=id+':'+requestId, now=Date.now();
 const previous=()=>db.prepare('SELECT category,message FROM community_feedback WHERE id=? AND telegram_id=?').bind(key,id).first();
 const same=(row)=>row.category===category&&row.message===message;
 let existing=await previous();
 if(existing)return same(existing)?reply({ok:true,accepted:true}):reply({ok:false,error:'feedback_conflict'},409);
 const inserted=await db.prepare(`INSERT OR IGNORE INTO community_feedback(id,telegram_id,category,message,created_at)
  SELECT ?,?,?,?,? WHERE (SELECT COUNT(*) FROM community_feedback WHERE telegram_id=? AND created_at>=?) < ?
  RETURNING id`).bind(key,id,category,message,now,id,now-86400000,FEEDBACK_LIMIT).first();
 if(inserted)return reply({ok:true,accepted:true});
 existing=await previous();
 if(existing)return same(existing)?reply({ok:true,accepted:true}):reply({ok:false,error:'feedback_conflict'},409);
 return reply({ok:false,error:'feedback_limit'},429);
}
async function feedbackInbox(db,body,read=false){
 const offset=pageOffset(body.offset);if(offset===null)return reply({ok:false,error:'invalid_page'},400);
 await ensureFeedback(db);
 if(read){
   if(typeof body.feedbackId!=='string'||!/^\d{1,16}:[0-9a-f-]{36}$/.test(body.feedbackId))return reply({ok:false,error:'invalid_feedback'},400);
   await db.prepare('UPDATE community_feedback SET read_at=COALESCE(read_at,?) WHERE id=?').bind(Date.now(),body.feedbackId).run();
 }
 const rows=(await db.prepare('SELECT id,telegram_id,category,message,created_at,read_at FROM community_feedback ORDER BY created_at DESC,id DESC LIMIT ? OFFSET ?').bind(HISTORY_PAGE+1,offset).all()).results;
 const unread=await db.prepare('SELECT COUNT(*) AS n FROM community_feedback WHERE read_at IS NULL').first();
 return reply({ok:true,feedback_version:1,entries:rows.slice(0,HISTORY_PAGE),unread:unread.n,next_offset:rows.length>HISTORY_PAGE?offset+HISTORY_PAGE:null});
}

export default {
  async scheduled(controller,env,ctx){await channelTick(env,Date.now())},
  async fetch(request, env, ctx) {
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
      if (request.method === "GET" && path === "/public/organizations")return reply(publicOrganizations());
      if (request.method === "GET" && path === "/public/report") {
        if(!env.DB)return reply({ok:false,error:"not_configured"},503);
        return reply(await publicReport(env.DB));
      }
      if (request.method === "GET" && ["/", "/health"].includes(path)) {
        if(!env.DB)return reply({ok:false,error:"not_configured"},503);
        const tables = await env.DB.prepare(
          "SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'table' AND name IN ('users', 'demo_transactions', 'referral_codes', 'referrals', 'demo_unlocks')"
        ).first();
        const ready = Boolean(env.BOT_TOKEN) && tables.n === 5;
        const schema = await starsSchema(env.DB);
        return reply({ ok: ready, service: "UNITY API", mode: "demo", release: "readiness-1", readiness_checks:true, activity_tasks:true, personal_history:true, feedback:true, activity_schema:await activitySchema(env.DB), channel_admin:true, public_reporting:true, public_organizations:true, bot_commands:true, news_subscriptions:true, personal_alerts:true,
          referrals: ready, shop: ready, stars_schema: schema,
          stars: STARS_ACTIVE && schema ? "enabled" : "disabled",
          webhook_secret_set: Boolean(env.WEBHOOK_SECRET), admin_configured: Boolean(adminId(env)), support_schema: await supportSchema(env.DB), fundraising: "closed" },
          ready ? 200 : 503);
      }

      if (request.method !== "POST" ||
          !["/me", "/activity/claim", "/activity/history", "/feedback/submit", "/admin/feedback/list", "/admin/feedback/read", "/demo/credit", "/demo/buy", "/stars/invoice", "/support/visibility", "/profile/nickname", "/admin/stats", "/admin/bot/status", "/admin/bot/setup", "/admin/news/status", "/admin/news/create", "/admin/news/send", "/admin/news/cancel", "/admin/channel/status", "/admin/channel/create", "/admin/channel/cancel", "/admin/channel/weekly"].includes(path))
        return reply({ ok: false, error: "not_found" }, 404);
      if (!env.BOT_TOKEN || !env.DB)
        return reply({ ok: false, error: "not_configured" }, 503);

      const parsed = await readJsonObject(request,20000);
      if(parsed.error)return reply({ok:false,error:parsed.error},parsed.status);
      const body=parsed.data;

      const account = await authenticate(body?.initData, env.BOT_TOKEN);
      if (!account) return reply({ ok: false, error: "unauthorized" }, 401);

      const db = env.DB;
      const id = account.id;
      if(["/admin/feedback/list","/admin/feedback/read","/admin/stats","/admin/bot/status","/admin/bot/setup","/admin/news/status","/admin/news/create","/admin/news/send","/admin/news/cancel", "/admin/channel/status", "/admin/channel/create", "/admin/channel/cancel", "/admin/channel/weekly"].includes(path)){
        if(!isAdmin(env,id))return reply({ok:false,error:"admin_denied"},403);
        if(path.startsWith("/admin/feedback/"))return await feedbackInbox(db,body,path.endsWith("/read"));
        if(path.startsWith("/admin/channel/"))return await channelAdmin(env,path.split("/").pop(),body);
        if(path==="/admin/bot/status")return await botStatus(env);
        if(path==="/admin/bot/setup")return await setupBot(env);
        if(path==="/admin/news/status")return reply(await newsOverview(db));
        if(path==="/admin/news/create")return await newsCreate(db,body);
        if(path==="/admin/news/send")return await newsSend(db,body.campaignId,(method,payload)=>telegram(env,method,payload));
        if(path==="/admin/news/cancel")return await newsCancel(db,body.campaignId);
        return reply(await adminStats(db,env));
      }
      const activityReady=await ensureActivity(db);
      if(path==="/activity/claim"&&!activityReady)return reply({ok:false,error:"activity_unavailable"},503);
      const signupAt=Math.floor(Date.now()/1000);
      const newReferralCandidate=await register(db, id, account.startParam);
      if(newReferralCandidate)await runAlert(ctx,()=>referralAlert(db,env,id,signupAt));

      if (path === "/activity/history")return await accountHistory(db,id,body);
      if (path === "/feedback/submit")return await submitFeedback(db,id,body);
      if (path === "/activity/claim")return await claimActivity(db,env,id,body.task);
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

      const result=await wallet(db,id,env);
      if(path==="/me"&&result.support?.level>0)await runAlert(ctx,()=>badgeAlert(db,env,id,result.support));
      return reply(result);
    } catch {
      return reply({ ok: false, error: "server_error" }, 500);
    }
  }
};
