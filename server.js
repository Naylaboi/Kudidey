require("dotenv").config();
const crypto = require("crypto");
const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const db = require("./db");

const app = express();
const PORT = process.env.PORT || 4000;
const JWT_SECRET = process.env.JWT_SECRET;
const PAYSTACK_SECRET = process.env.PAYSTACK_SECRET_KEY;

if (!JWT_SECRET) {
  throw new Error("Missing JWT_SECRET in environment.");
}

const PLAN_CONFIG = {
  starter: { amountKobo: 3500 * 100, markupPercent: 20, code: process.env.PAYSTACK_PLAN_STARTER_CODE },
  pro: { amountKobo: 5500 * 100, markupPercent: 25, code: process.env.PAYSTACK_PLAN_PRO_CODE }
};

const MIN_ACCOUNT_MARGIN = 2000;

// CORS
const allowedOrigins = (process.env.FRONTEND_URL || "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

app.use(
  cors({
    origin(origin, cb) {
      if (!origin || !allowedOrigins.length || allowedOrigins.includes(origin)) {
        return cb(null, true);
      }
      return cb(new Error("Not allowed by CORS"));
    }
  })
);

// Preserve raw body for Paystack HMAC signature verification
app.use(
  express.json({
    verify(req, _res, buf) {
      if (req.originalUrl === "/webhook/paystack") {
        req.rawBody = buf;
      }
    }
  })
);

// Helpers
const normalizeUsername = (u = "") => u.trim().replace(/^@/, "").toLowerCase();
const hashCode = (code) => crypto.createHash("sha256").update(String(code)).digest("hex");
const generateOtp = () => String(crypto.randomInt(100000, 999999));

async function sendOtpEmail(email, purpose, code) {
  // Plug in SendGrid/Resend/Nodemailer here before production launch.
  if (process.env.NODE_ENV !== "production") {
    console.log(`[OTP ${purpose}] -> ${email}: ${code}`);
  }
}

function signToken(user) {
  return jwt.sign(
    { sub: user.id, role: user.role, username: user.username },
    JWT_SECRET,
    { expiresIn: "7d" }
  );
}

function requireAuth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: "Missing auth token" });

  try {
    req.auth = jwt.verify(token, JWT_SECRET);
    return next();
  } catch {
    return res.status(401).json({ error: "Invalid or expired token" });
  }
}

function requireAdmin(req, res, next) {
  if (req.auth?.role !== "admin") {
    return res.status(403).json({ error: "Admin access required" });
  }
  return next();
}

async function verifyAndConsumeOtp(email, purpose, code) {
  const { rows } = await db.query(
    `select id, code_hash, expires_at
     from public.otp_codes
     where lower(email) = $1 and purpose = $2 and used = false
     order by created_at desc
     limit 1`,
    [email.toLowerCase(), purpose]
  );

  if (!rows.length) return false;
  const record = rows[0];
  if (new Date(record.expires_at).getTime() < Date.now()) return false;
  if (record.code_hash !== hashCode(code)) return false;

  await db.query(`update public.otp_codes set used = true where id = $1`, [record.id]);
  return true;
}

// Health
app.get("/health", (_req, res) => res.json({ ok: true, service: "kudidey-api" }));

// Waitlist
app.post("/api/waitlist", async (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  if (!email) return res.status(400).json({ error: "Email is required" });

  try {
    await db.query(
      `insert into public.waitlist (email) values ($1) on conflict (email) do nothing`,
      [email]
    );
    return res.json({ ok: true, message: "Joined waitlist" });
  } catch {
    return res.status(500).json({ error: "Could not save waitlist entry" });
  }
});

// Auth: Signup -> Send Email OTP
app.post("/api/auth/signup", async (req, res) => {
  const { name, email, phone, username, password } = req.body || {};
  const cleanUser = normalizeUsername(username);
  const cleanEmail = String(email || "").trim().toLowerCase();

  if (!name || !cleanEmail || !cleanUser || !password || String(password).length < 6) {
    return res.status(400).json({ error: "Name, email, username, and password (6+ chars) are required" });
  }

  try {
    const existing = await db.query(
      `select id from public.users where lower(username) = $1 or lower(email) = $2 limit 1`,
      [cleanUser, cleanEmail]
    );

    if (existing.rows.length) {
      return res.status(409).json({ error: "Username or email is already registered" });
    }

    const passwordHash = await bcrypt.hash(password, 12);
    const { rows } = await db.query(
      `insert into public.users (name, email, phone, username, password_hash, subscription_status)
       values ($1, $2, $3, $4, $5, 'paused')
       returning id, email, username`,
      [String(name).trim(), cleanEmail, phone ? String(phone).trim() : null, cleanUser, passwordHash]
    );

    const user = rows[0];
    const otp = generateOtp();
    await db.query(
      `insert into public.otp_codes (user_id, email, purpose, code_hash, expires_at)
       values ($1, $2, 'signup', $3, $4)`,
      [user.id, cleanEmail, hashCode(otp), new Date(Date.now() + 10 * 60 * 1000).toISOString()]
    );

    await sendOtpEmail(cleanEmail, "signup", otp);
    return res.status(201).json({ ok: true, message: "Verification OTP sent to email" });
  } catch {
    return res.status(500).json({ error: "Failed to create seller account" });
  }
});

// Auth: Verify Signup OTP -> Issue Token for Plan Checkout
app.post("/api/auth/verify-signup-otp", async (req, res) => {
  const cleanEmail = String(req.body?.email || "").trim().toLowerCase();
  const code = String(req.body?.otp || "").trim();

  const valid = await verifyAndConsumeOtp(cleanEmail, "signup", code);
  if (!valid) return res.status(400).json({ error: "Invalid or expired OTP" });

  const { rows } = await db.query(
    `select id, email, username, role, plan, markup_percent, subscription_status, store_link
     from public.users
     where lower(email) = $1
     limit 1`,
    [cleanEmail]
  );

  if (!rows.length) return res.status(404).json({ error: "Account not found" });
  const user = rows[0];

  return res.json({ ok: true, token: signToken(user), user });
});

// Auth: Login Step 1 (Username or Email + Password -> Send OTP to Owner Email)
app.post("/api/auth/login", async (req, res) => {
  const identifier = normalizeUsername(req.body?.identifier || "");
  const password = String(req.body?.password || "");

  if (!identifier || !password) {
    return res.status(400).json({ error: "Username/email and password are required" });
  }

  const { rows } = await db.query(
    `select id, email, username, password_hash, subscription_status
     from public.users
     where lower(username) = $1 or lower(email) = $1
     limit 1`,
    [identifier]
  );

  if (!rows.length || rows[0].subscription_status === "banned") {
    return res.status(401).json({ error: "Invalid credentials" });
  }

  const user = rows[0];
  const hash = user.password_hash || "";
  const ok = hash.startsWith("$2") ? await bcrypt.compare(password, hash) : false;
  if (!ok) return res.status(401).json({ error: "Invalid credentials" });

  const otp = generateOtp();
  await db.query(
    `insert into public.otp_codes (user_id, email, purpose, code_hash, expires_at)
     values ($1, $2, 'login', $3, $4)`,
    [user.id, user.email, hashCode(otp), new Date(Date.now() + 10 * 60 * 1000).toISOString()]
  );

  await sendOtpEmail(user.email, "login", otp);
  return res.json({ ok: true, message: "Login OTP sent to registered email" });
});

// Auth: Login Step 2 (Verify OTP -> Session JWT)
app.post("/api/auth/verify-login-otp", async (req, res) => {
  const identifier = normalizeUsername(req.body?.identifier || "");
  const code = String(req.body?.otp || "").trim();

  const { rows } = await db.query(
    `select id, name, email, username, role, plan, markup_percent, subscription_status, store_link, balance, total_profit
     from public.users
     where lower(username) = $1 or lower(email) = $1
     limit 1`,
    [identifier]
  );

  if (!rows.length) return res.status(404).json({ error: "User not found" });
  const user = rows[0];

  const valid = await verifyAndConsumeOtp(user.email, "login", code);
  if (!valid) return res.status(400).json({ error: "Invalid or expired OTP" });

  return res.json({ ok: true, token: signToken(user), user });
});

// Seller Profile
app.get("/api/me", requireAuth, async (req, res) => {
  const { rows: userRows } = await db.query(
    `select id, name, email, phone, username, role, plan, markup_percent, subscription_status, store_link, balance, total_profit, created_at
     from public.users
     where id = $1
     limit 1`,
    [req.auth.sub]
  );

  if (!userRows.length) return res.status(404).json({ error: "Seller not found" });
  const user = userRows[0];

  const [{ rows: orders }, { rows: payouts }] = await Promise.all([
    db.query(
      `select id, buyer_email, amount_paid, seller_profit, status, created_at
       from public.orders
       where seller_id = $1
       order by created_at desc
       limit 25`,
      [user.id]
    ),
    db.query(
      `select id, amount, status, created_at
       from public.payouts
       where seller_id = $1
       order by created_at desc
       limit 25`,
      [user.id]
    )
  ]);

  return res.json({ user, orders, payouts });
});

// Catalog (never returns supplier_price)
app.get("/api/products", async (req, res) => {
  const type = req.query.type;
  if (type && ["otp", "smm", "accounts"].includes(type)) {
    const { rows } = await db.query(
      `select * from public.catalog_products where type = $1 order by created_at desc`,
      [type]
    );
    return res.json({ products: rows });
  }

  const { rows } = await db.query(
    `select * from public.catalog_products order by created_at desc`
  );
  return res.json({ products: rows });
});

// Public Storefront by @username (enforces active subscription)
app.get("/api/store/:username", async (req, res) => {
  const cleanUser = normalizeUsername(req.params.username);
  const { rows: sellerRows } = await db.query(
    `select id, name, username, plan, markup_percent, subscription_status, store_link
     from public.users
     where lower(username) = $1
     limit 1`,
    [cleanUser]
  );

  if (!sellerRows.length) return res.status(404).json({ error: "Store not found" });
  const seller = sellerRows[0];

  if (seller.subscription_status !== "active") {
    return res.status(403).json({
      store: { username: seller.username, store_link: seller.store_link, active: false },
      message: "This store is currently paused."
    });
  }

  const { rows: products } = await db.query(`select * from public.catalog_products`);
  const markupFactor = 1 + Number(seller.markup_percent) / 100;

  const storefrontProducts = products.map((p) => ({
    id: p.id,
    type: p.type,
    name: p.name,
    country_code: p.country_code,
    description: p.description,
    stock: p.stock,
    price: Math.round(Number(p.kudidey_base_price) * markupFactor)
  }));

  return res.json({
    store: { username: seller.username, name: seller.name, store_link: seller.store_link, active: true },
    products: storefrontProducts
  });
});

// Subscribe to Starter or Pro via Paystack
app.post("/api/subscribe", requireAuth, async (req, res) => {
  const plan = req.body?.plan === "pro" ? "pro" : "starter";
  const cfg = PLAN_CONFIG[plan];

  const { rows } = await db.query(
    `select id, email, username from public.users where id = $1 limit 1`,
    [req.auth.sub]
  );
  if (!rows.length) return res.status(404).json({ error: "User not found" });
  const user = rows[0];

  if (!PAYSTACK_SECRET) {
    return res.status(500).json({ error: "PAYSTACK_SECRET_KEY not configured" });
  }

  const reference = `KD_SUB_${user.id.slice(0, 8)}_${Date.now()}`;
  const payload = {
    email: user.email,
    amount: cfg.amountKobo,
    reference,
    callback_url: `${process.env.FRONTEND_URL || ""}/app.html`,
    metadata: { kind: "subscription", user_id: user.id, plan }
  };
  if (cfg.code) payload.plan = cfg.code;

  const response = await fetch("https://api.paystack.co/transaction/initialize", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${PAYSTACK_SECRET}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify(payload)
  });

  const data = await response.json();
  if (!response.ok || !data.status) {
    return res.status(502).json({ error: "Paystack initialization failed" });
  }

  return res.json({ authorization_url: data.data.authorization_url, reference });
});

// Guest Buyer Checkout -> Paystack Initialize
app.post("/api/buy", async (req, res) => {
  const sellerUsername = normalizeUsername(req.body?.seller_username || "");
  const productId = req.body?.product_id;
  const buyerEmail = String(req.body?.buyer_email || "").trim().toLowerCase();
  const targetLink = req.body?.target_link ? String(req.body.target_link).trim() : null;

  if (!sellerUsername || !productId || !buyerEmail) {
    return res.status(400).json({ error: "seller_username, product_id, and buyer_email are required" });
  }

  const { rows: sellerRows } = await db.query(
    `select id, username, markup_percent, subscription_status
     from public.users
     where lower(username) = $1
     limit 1`,
    [sellerUsername]
  );

  if (!sellerRows.length || sellerRows[0].subscription_status !== "active") {
    return res.status(400).json({ error: "Store is unavailable or paused" });
  }
  const seller = sellerRows[0];

  const { rows: productRows } = await db.query(
    `select id, type, kudidey_base_price, stock, active
     from public.products
     where id = $1
     limit 1`,
    [productId]
  );

  if (!productRows.length || !productRows[0].active || productRows[0].stock <= 0) {
    return res.status(404).json({ error: "Product out of stock" });
  }
  const product = productRows[0];

  const amountNaira = Math.round(Number(product.kudidey_base_price) * (1 + Number(seller.markup_percent) / 100));
  const reference = `KD_ORD_${Date.now()}_${crypto.randomBytes(3).toString("hex")}`;

  const response = await fetch("https://api.paystack.co/transaction/initialize", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${PAYSTACK_SECRET}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      email: buyerEmail,
      amount: amountNaira * 100,
      reference,
      metadata: {
        kind: "order",
        seller_id: seller.id,
        product_id: product.id,
        buyer_email: buyerEmail,
        target_link: targetLink
      }
    })
  });

  const data = await response.json();
  if (!response.ok || !data.status) {
    return res.status(502).json({ error: "Could not start Paystack checkout" });
  }

  return res.json({ authorization_url: data.data.authorization_url, reference, amount: amountNaira });
});

// Paystack Webhook (HMAC signature verified — source of truth)
app.post("/webhook/paystack", async (req, res) => {
  const signature = req.headers["x-paystack-signature"];
  if (!PAYSTACK_SECRET || !signature || !req.rawBody) {
    return res.status(401).send("Invalid signature");
  }

  const expected = crypto
    .createHmac("sha512", PAYSTACK_SECRET)
    .update(req.rawBody)
    .digest("hex");

  if (signature !== expected) {
    return res.status(401).send("Signature mismatch");
  }

  const event = req.body;
  const meta = event?.data?.metadata || {};
  const reference = event?.data?.reference;

  if (event.event === "charge.success" && reference) {
    if (meta.kind === "subscription" && meta.user_id && meta.plan) {
      const plan = meta.plan === "pro" ? "pro" : "starter";
      const markupPercent = PLAN_CONFIG[plan].markupPercent;
      const nextRenewal = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();

      await db.query(
        `insert into public.subscriptions (user_id, plan, paystack_reference, status, next_renewal)
         values ($1, $2, $3, 'active', $4)
         on conflict (paystack_reference) do nothing`,
        [meta.user_id, plan, reference, nextRenewal]
      );

      await db.query(
        `update public.users
         set plan = $1, markup_percent = $2, subscription_status = 'active'
         where id = $3`,
        [plan, markupPercent, meta.user_id]
      );
    }

    if (meta.kind === "order" && meta.seller_id && meta.product_id) {
      const amountPaid = Number(event.data.amount || 0) / 100;
      const { rows: productRows } = await db.query(
        `select id, type, supplier_price, kudidey_base_price
         from public.products
         where id = $1
         limit 1`,
        [meta.product_id]
      );

      if (productRows.length) {
        const product = productRows[0];
        const supplierCost = Number(product.supplier_price);
        const basePrice = Number(product.kudidey_base_price);
        const kudideyProfit = Math.max(basePrice - supplierCost, 0);
        const sellerProfit = Math.max(amountPaid - basePrice, 0);

        await db.query(
          `select public.record_order_and_credit_seller($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
          [
            meta.seller_id,
            product.id,
            meta.buyer_email || event.data.customer?.email || "",
            meta.target_link || null,
            reference,
            amountPaid,
            supplierCost,
            kudideyProfit,
            sellerProfit,
            "Fulfilled via KudiDey supplier queue",
            "delivered"
          ]
        );
      }
    }
  }

  return res.sendStatus(200);
});

// Seller Withdrawal Request (atomic balance lock)
app.post("/api/withdraw", requireAuth, async (req, res) => {
  const amount = Number(req.body?.amount || 0);
  if (!Number.isFinite(amount) || amount < 1000) {
    return res.status(400).json({ error: "Minimum withdrawal is ₦1,000" });
  }

  try {
    const { rows } = await db.query(
      `select * from public.request_payout($1, $2)`,
      [req.auth.sub, amount]
    );
    return res.status(201).json({ payout: rows[0] });
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }
});

// Admin Stats
app.get("/api/admin/stats", requireAuth, requireAdmin, async (_req, res) => {
  const [sellersRes, ordersRes, payoutsRes] = await Promise.all([
    db.query(`select count(*)::int as count from public.users where role = 'seller'`),
    db.query(`select kudidey_profit, amount_paid from public.orders`),
    db.query(`select amount, status from public.payouts`)
  ]);

  const kudideyProfit = ordersRes.rows.reduce((sum, o) => sum + Number(o.kudidey_profit || 0), 0);
  const pendingPayouts = payoutsRes.rows
    .filter((p) => p.status === "pending")
    .reduce((sum, p) => sum + Number(p.amount || 0), 0);

  return res.json({
    sellers: sellersRes.rows[0]?.count || 0,
    orders_count: ordersRes.rows.length,
    kudidey_profit: kudideyProfit,
    pending_payouts: pendingPayouts
  });
});

// Admin Product Pricing Guard (enforces ₦2,000 min margin on accounts)
app.post("/api/admin/products", requireAuth, requireAdmin, async (req, res) => {
  const { type, name, country_code, supplier_price, kudidey_base_price, description, stock } = req.body || {};
  const supplier = Number(supplier_price);
  const base = Number(kudidey_base_price);

  if (!["otp", "smm", "accounts"].includes(type) || !name) {
    return res.status(400).json({ error: "Valid type and name are required" });
  }
  if (type === "accounts" && base - supplier < MIN_ACCOUNT_MARGIN) {
    return res.status(400).json({ error: "Accounts require at least ₦2,000 KudiDey margin" });
  }

  try {
    const { rows } = await db.query(
      `insert into public.products (type, name, country_code, supplier_price, kudidey_base_price, description, stock)
       values ($1, $2, $3, $4, $5, $6, $7)
       returning id, type, name, kudidey_base_price, stock`,
      [type, String(name).trim(), country_code || null, supplier, base, description || null, Number(stock || 0)]
    );
    return res.status(201).json({ product: rows[0] });
  } catch {
    return res.status(500).json({ error: "Could not save product" });
  }
});

app.listen(PORT, () => {
  console.log(`KudiDey API listening on port ${PORT}`);
});
