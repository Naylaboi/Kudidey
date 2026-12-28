require("dotenv").config();
const crypto = require("crypto");
const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const nodemailer = require("nodemailer");
const { Pool } = require("pg");

const app = express();
const PORT = process.env.PORT || 4000;
const JWT_SECRET = process.env.JWT_SECRET || "change-me-in-env";
const PAYSTACK_SECRET = process.env.PAYSTACK_SECRET_KEY || "";
const FRONTEND_URL = process.env.FRONTEND_URL || "http://localhost:3000";

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL ? { rejectUnauthorized: false } : false
});

const mailer = process.env.SMTP_HOST
  ? nodemailer.createTransport({
      host: process.env.SMTP_HOST,
      port: Number(process.env.SMTP_PORT || 587),
      secure: process.env.SMTP_SECURE === "true",
      auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
    })
  : null;

async function sendEmail(to, subject, text) {
  if (!mailer) {
    console.log(`[MAIL DEV] To: ${to} | Subject: ${subject}\n${text}`);
    return;
  }
  await mailer.sendMail({
    from: process.env.MAIL_FROM || "KudiDey <no-reply@kudidey.com>",
    to,
    subject,
    text
  });
}

// Paystack webhook needs raw body for HMAC verification
app.post("/api/webhooks/paystack", express.raw({ type: "application/json" }), async (req, res) => {
  if (!PAYSTACK_SECRET) return res.status(500).send("Webhook secret not configured");

  const sig = req.headers["x-paystack-signature"];
  const hash = crypto.createHmac("sha512", PAYSTACK_SECRET).update(req.body).digest("hex");
  if (!sig || hash !== sig) return res.status(401).send("Invalid signature");

  let event;
  try {
    event = JSON.parse(req.body.toString("utf8"));
  } catch {
    return res.status(400).send("Invalid JSON");
  }

  if (event.event !== "charge.success") return res.status(200).send("Ignored");

  const data = event.data || {};
  const reference = data.reference;
  const meta = data.metadata || {};
  const paidNaira = Number(data.amount || 0) / 100;

  const client = await pool.connect();
  try {
    await client.query("BEGIN");

    if (meta.kind === "subscription") {
      const plan = meta.plan === "pro" ? "pro" : "starter";
      const markup = plan === "pro" ? 25 : 20;
      await client.query(
        `UPDATE users
         SET plan = $1,
             markup_percent = $2,
             subscription_status = 'active',
             subscription_expires_at = NOW() + INTERVAL '30 days'
         WHERE id = $3`,
        [plan, markup, meta.seller_id]
      );
      await client.query("COMMIT");
      return res.status(200).send("Subscription activated");
    }

    if (meta.kind === "order") {
      const existing = await client.query("SELECT id, status FROM orders WHERE reference = $1", [reference]);
      if (existing.rows.length && existing.rows[0].status === "delivered") {
        await client.query("COMMIT");
        return res.status(200).send("Already delivered");
      }

      const prodRes = await client.query("SELECT * FROM products WHERE id = $1", [meta.product_id]);
      const sellerRes = await client.query("SELECT * FROM users WHERE id = $1", [meta.seller_id]);
      if (!prodRes.rows.length || !sellerRes.rows.length) {
        await client.query("ROLLBACK");
        return res.status(200).send("Missing product/seller");
      }

      const product = prodRes.rows[0];
      const seller = sellerRes.rows[0];
      const basePrice = Number(product.kudidey_base_price);
      const supplierPrice = Number(product.supplier_price || 0);
      const kudideyProfit = Math.max(0, basePrice - supplierPrice);
      const sellerProfit = Math.max(0, paidNaira - basePrice);

      let claimedInventoryId = null;
      let payloadText = `Order ${reference} confirmed for ${product.name}.`;
      let status = "delivered";

      if (product.type === "accounts") {
        const invRes = await client.query(
          `UPDATE account_inventory
           SET status = 'sold'
           WHERE id = (
             SELECT id FROM account_inventory
             WHERE product_id = $1 AND status = 'available'
             ORDER BY created_at ASC
             FOR UPDATE SKIP LOCKED
             LIMIT 1
           )
           RETURNING id, credential`,
          [product.id]
        );

        if (!invRes.rows.length) {
          status = "failed";
          payloadText = "Out of stock at fulfillment time. Contact support for refund.";
        } else {
          claimedInventoryId = invRes.rows[0].id;
          payloadText = invRes.rows[0].credential;
        }
      } else if (product.type === "smm") {
        payloadText = `SMM boost queued for: ${meta.target_link || "provided link"}`;
      } else {
        payloadText = `OTP order ${reference} active. Check your KudiDey receipt/dashboard for SMS code.`;
      }

      const orderRes = await client.query(
        `INSERT INTO orders
          (reference, seller_id, product_id, buyer_email, target_link, amount_paid, kudidey_profit, seller_profit, status, delivered_payload)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
         ON CONFLICT (reference) DO UPDATE
           SET status = EXCLUDED.status, delivered_payload = EXCLUDED.delivered_payload
         RETURNING id`,
        [
          reference,
          seller.id,
          product.id,
          meta.buyer_email,
          meta.target_link || null,
          paidNaira,
          kudideyProfit,
          sellerProfit,
          status,
          payloadText
        ]
      );

      if (claimedInventoryId && orderRes.rows.length) {
        await client.query(
          "UPDATE account_inventory SET sold_order_id = $1 WHERE id = $2",
          [orderRes.rows[0].id, claimedInventoryId]
        );
      }

      if (status === "delivered") {
        await client.query(
          `UPDATE users
           SET balance = balance + $1, total_profit = total_profit + $2
           WHERE id = $3`,
          [sellerProfit, sellerProfit, seller.id]
        );
        await client.query(
          `UPDATE platform_stats
           SET orders_count = orders_count + 1, kudidey_profit = kudidey_profit + $1
           WHERE id = 1`,
          [kudideyProfit]
        );
      }

      await client.query("COMMIT");

      await sendEmail(
        meta.buyer_email,
        `KudiDey Order ${reference} — ${product.name}`,
        `Thank you for your order from @${seller.username}.\n\nProduct: ${product.name}\nStatus: ${status}\nDelivery:\n${payloadText}`
      );

      return res.status(200).send("Order processed");
    }

    await client.query("COMMIT");
    return res.status(200).send("OK");
  } catch (err) {
    await client.query("ROLLBACK");
    console.error("Webhook error:", err);
    return res.status(500).send("Error");
  } finally {
    client.release();
  }
});

app.use(cors());
app.use(express.json());

function authRequired(req, res, next) {
  const hdr = req.headers.authorization || "";
  const token = hdr.startsWith("Bearer ") ? hdr.slice(7) : "";
  if (!token) return res.status(401).json({ error: "Missing token" });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: "Invalid token" });
  }
}

function adminRequired(req, res, next) {
  if (req.user?.role !== "admin") return res.status(403).json({ error: "Admin only" });
  next();
}

const hashOtp = (otp) => crypto.createHash("sha256").update(String(otp)).digest("hex");
const genOtp = () => String(Math.floor(100000 + Math.random() * 900000));

async function paystackInit({ email, amountNaira, reference, callbackUrl, metadata }) {
  const res = await fetch("https://api.paystack.co/transaction/initialize", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${PAYSTACK_SECRET}`,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      email,
      amount: Math.round(Number(amountNaira) * 100),
      reference,
      callback_url: callbackUrl,
      metadata
    })
  });
  const json = await res.json();
  if (!res.ok || !json.status) throw new Error(json.message || "Paystack init failed");
  return json.data;
}

// --- Auth & OTP ---
app.post("/api/auth/signup", async (req, res) => {
  try {
    const name = String(req.body.name || "").trim();
    const username = String(req.body.username || "").trim().replace(/^@/, "").toLowerCase();
    const email = String(req.body.email || "").trim().toLowerCase();
    const phone = String(req.body.phone || "").trim();
    const password = String(req.body.password || "");

    if (!name || !username || !email || password.length < 6) {
      return res.status(400).json({ error: "Invalid signup details" });
    }

    const exists = await pool.query(
      "SELECT id FROM users WHERE username = $1 OR email = $2",
      [username, email]
    );
    if (exists.rows.length) return res.status(409).json({ error: "Username or email already exists" });

    const passwordHash = await bcrypt.hash(password, 10);
    await pool.query(
      `INSERT INTO users (name, username, email, phone, password_hash, subscription_status)
       VALUES ($1,$2,$3,$4,$5,'paused')`,
      [name, username, email, phone, passwordHash]
    );

    const otp = genOtp();
    await pool.query(
      `INSERT INTO otp_codes (email, purpose, code_hash, expires_at)
       VALUES ($1, 'signup', $2, NOW() + INTERVAL '10 minutes')`,
      [email, hashOtp(otp)]
    );

    await sendEmail(email, "Verify your KudiDey account", `Your 6-digit OTP is: ${otp} (expires in 10 minutes).`);
    res.json({ ok: true, message: "OTP sent" });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post("/api/auth/verify-signup-otp", async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const otp = String(req.body.otp || "").trim();

    const row = await pool.query(
      `SELECT * FROM otp_codes
       WHERE email = $1 AND purpose = 'signup' AND used = FALSE AND expires_at > NOW()
       ORDER BY created_at DESC LIMIT 1`,
      [email]
    );
    if (!row.rows.length || row.rows[0].code_hash !== hashOtp(otp)) {
      return res.status(400).json({ error: "Invalid or expired OTP" });
    }

    await pool.query("UPDATE otp_codes SET used = TRUE WHERE id = $1", [row.rows[0].id]);
    const uRes = await pool.query(
      "UPDATE users SET email_verified = TRUE WHERE email = $1 RETURNING id, username, role",
      [email]
    );
    const user = uRes.rows[0];
    const token = jwt.sign({ sub: user.id, username: user.username, role: user.role }, JWT_SECRET, { expiresIn: "7d" });
    res.json({ ok: true, token });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post("/api/auth/login", async (req, res) => {
  try {
    const identifier = String(req.body.identifier || "").trim().replace(/^@/, "").toLowerCase();
    const password = String(req.body.password || "");

    const uRes = await pool.query(
      "SELECT * FROM users WHERE username = $1 OR email = $1 LIMIT 1",
      [identifier]
    );
    const user = uRes.rows[0];
    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({ error: "Invalid credentials" });
    }

    const otp = genOtp();
    await pool.query(
      `INSERT INTO otp_codes (email, purpose, code_hash, expires_at)
       VALUES ($1, 'login', $2, NOW() + INTERVAL '10 minutes')`,
      [user.email, hashOtp(otp)]
    );

    await sendEmail(user.email, "Your KudiDey login OTP", `Your 6-digit login code is: ${otp}`);
    res.json({ ok: true, message: "Login OTP sent" });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post("/api/auth/verify-login-otp", async (req, res) => {
  try {
    const identifier = String(req.body.identifier || "").trim().replace(/^@/, "").toLowerCase();
    const otp = String(req.body.otp || "").trim();

    const uRes = await pool.query("SELECT * FROM users WHERE username = $1 OR email = $1 LIMIT 1", [identifier]);
    const user = uRes.rows[0];
    if (!user) return res.status(400).json({ error: "Invalid user" });

    const row = await pool.query(
      `SELECT * FROM otp_codes
       WHERE email = $1 AND purpose = 'login' AND used = FALSE AND expires_at > NOW()
       ORDER BY created_at DESC LIMIT 1`,
      [user.email]
    );
    if (!row.rows.length || row.rows[0].code_hash !== hashOtp(otp)) {
      return res.status(400).json({ error: "Invalid or expired OTP" });
    }

    await pool.query("UPDATE otp_codes SET used = TRUE WHERE id = $1", [row.rows[0].id]);
    const token = jwt.sign({ sub: user.id, username: user.username, role: user.role }, JWT_SECRET, { expiresIn: "7d" });
    res.json({ ok: true, token });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- Seller Routes ---
app.get("/api/me", authRequired, async (req, res) => {
  const uRes = await pool.query(
    `SELECT id, name, username, email, role, plan, markup_percent, subscription_status, balance, total_profit
     FROM users WHERE id = $1`,
    [req.user.sub]
  );
  if (!uRes.rows.length) return res.status(404).json({ error: "Not found" });

  const [orders, payouts] = await Promise.all([
    pool.query("SELECT id, reference, buyer_email, amount_paid, seller_profit, status, created_at FROM orders WHERE seller_id = $1 ORDER BY created_at DESC LIMIT 50", [req.user.sub]),
    pool.query("SELECT id, amount, status, created_at FROM payouts WHERE seller_id = $1 ORDER BY created_at DESC LIMIT 50", [req.user.sub])
  ]);
  res.json({ user: uRes.rows[0], orders: orders.rows, payouts: payouts.rows });
});

app.post("/api/subscribe", authRequired, async (req, res) => {
  try {
    const plan = req.body.plan === "pro" ? "pro" : "starter";
    const amountNaira = plan === "pro" ? 5500 : 3500;
    const uRes = await pool.query("SELECT id, email, username FROM users WHERE id = $1", [req.user.sub]);
    const user = uRes.rows[0];
    const ref = `KD-SUB-${user.username}-${Date.now()}`;

    const ps = await paystackInit({
      email: user.email,
      amountNaira,
      reference: ref,
      callbackUrl: `${FRONTEND_URL}/app.html`,
      metadata: { kind: "subscription", seller_id: user.id, plan }
    });
    res.json({ authorization_url: ps.authorization_url, reference: ref });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post("/api/withdraw", authRequired, async (req, res) => {
  const amount = Number(req.body.amount || 0);
  if (amount < 1000) return res.status(400).json({ error: "Minimum withdrawal is ₦1,000" });

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const upd = await client.query(
      "UPDATE users SET balance = balance - $1 WHERE id = $2 AND balance >= $1 RETURNING id",
      [amount, req.user.sub]
    );
    if (!upd.rows.length) {
      await client.query("ROLLBACK");
      return res.status(400).json({ error: "Insufficient balance" });
    }
    const pRes = await client.query(
      "INSERT INTO payouts (seller_id, amount, status) VALUES ($1,$2,'pending') RETURNING id",
      [req.user.sub, amount]
    );
    await client.query("COMMIT");
    res.json({ ok: true, payout_id: pRes.rows[0].id });
  } catch (err) {
    await client.query("ROLLBACK");
    res.status(500).json({ error: err.message });
  } finally {
    client.release();
  }
});

// --- Public Store & Checkout ---
app.get("/api/products", async (_req, res) => {
  const r = await pool.query(
    `SELECT p.id, p.name, p.description, p.type, p.kudidey_base_price,
            COALESCE(inv.cnt, 0)::int AS stock
     FROM products p
     LEFT JOIN (
       SELECT product_id, COUNT(*) AS cnt FROM account_inventory WHERE status = 'available' GROUP BY product_id
     ) inv ON inv.product_id = p.id
     WHERE p.active = TRUE
     ORDER BY p.created_at DESC`
  );
  res.json({ products: r.rows });
});

app.get("/api/store/:username", async (req, res) => {
  const username = String(req.params.username || "").replace(/^@/, "").toLowerCase();
  const sRes = await pool.query(
    "SELECT id, username, markup_percent, subscription_status FROM users WHERE username = $1",
    [username]
  );
  if (!sRes.rows.length) return res.status(404).json({ error: "Store not found" });

  const seller = sRes.rows[0];
  if (seller.subscription_status !== "active") {
    return res.status(403).json({ error: "Store paused", store: { username: seller.username, status: seller.subscription_status } });
  }

  const rate = 1 + Number(seller.markup_percent || 20) / 100;
  const pRes = await pool.query(
    `SELECT p.id, p.name, p.description, p.type, p.kudidey_base_price,
            COALESCE(inv.cnt, 0)::int AS stock
     FROM products p
     LEFT JOIN (
       SELECT product_id, COUNT(*) AS cnt FROM account_inventory WHERE status = 'available' GROUP BY product_id
     ) inv ON inv.product_id = p.id
     WHERE p.active = TRUE
     ORDER BY p.created_at DESC`
  );

  const products = pRes.rows.map((p) => ({
    id: p.id,
    name: p.name,
    description: p.description,
    type: p.type,
    stock: p.type === "accounts" ? p.stock : 999,
    price: Math.round(Number(p.kudidey_base_price) * rate)
  }));

  res.json({ store: { username: seller.username, status: "active" }, products });
});

app.post("/api/buy", async (req, res) => {
  try {
    const sellerUsername = String(req.body.seller_username || "").replace(/^@/, "").toLowerCase();
    const productId = req.body.product_id;
    const buyerEmail = String(req.body.buyer_email || "").trim().toLowerCase();
    const targetLink = req.body.target_link ? String(req.body.target_link).trim() : null;

    if (!buyerEmail || !productId) return res.status(400).json({ error: "Missing fields" });

    const sRes = await pool.query("SELECT id, username, markup_percent, subscription_status FROM users WHERE username = $1", [sellerUsername]);
    if (!sRes.rows.length || sRes.rows[0].subscription_status !== "active") {
      return res.status(403).json({ error: "Seller store is paused or unavailable" });
    }
    const seller = sRes.rows[0];

    const pRes = await pool.query("SELECT * FROM products WHERE id = $1 AND active = TRUE", [productId]);
    if (!pRes.rows.length) return res.status(404).json({ error: "Product not found" });
    const product = pRes.rows[0];

    if (product.type === "accounts") {
      const inv = await pool.query(
        "SELECT COUNT(*)::int AS cnt FROM account_inventory WHERE product_id = $1 AND status = 'available'",
        [product.id]
      );
      if (inv.rows[0].cnt < 1) return res.status(409).json({ error: "Account out of stock" });
    }

    const sellPrice = Math.round(Number(product.kudidey_base_price) * (1 + Number(seller.markup_percent || 20) / 100));
    const ref = `KD-ORD-${Date.now()}-${crypto.randomBytes(3).toString("hex")}`;

    const ps = await paystackInit({
      email: buyerEmail,
      amountNaira: sellPrice,
      reference: ref,
      callbackUrl: `${FRONTEND_URL}/store.html?seller=${encodeURIComponent(seller.username)}&paid=${ref}`,
      metadata: {
        kind: "order",
        seller_id: seller.id,
        product_id: product.id,
        buyer_email: buyerEmail,
        target_link: targetLink
      }
    });

    res.json({ authorization_url: ps.authorization_url, reference: ref, amount: sellPrice });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// --- Admin Routes ---
app.get("/api/admin/stats", authRequired, adminRequired, async (_req, res) => {
  const [statsRes, sellersRes, pendingRes] = await Promise.all([
    pool.query("SELECT orders_count, kudidey_profit FROM platform_stats WHERE id = 1"),
    pool.query("SELECT COUNT(*)::int AS cnt FROM users WHERE role = 'seller' AND subscription_status != 'banned'"),
    pool.query("SELECT COALESCE(SUM(amount), 0)::numeric AS total FROM payouts WHERE status = 'pending'")
  ]);
  const s = statsRes.rows[0] || { orders_count: 0, kudidey_profit: 0 };
  res.json({
    orders_count: s.orders_count,
    kudidey_profit: Number(s.kudidey_profit || 0),
    active_sellers: sellersRes.rows[0]?.cnt || 0,
    pending_payouts: Number(pendingRes.rows[0]?.total || 0)
  });
});

app.get("/api/admin/users", authRequired, adminRequired, async (_req, res) => {
  const r = await pool.query("SELECT id, username, plan, subscription_status, balance FROM users WHERE role = 'seller' ORDER BY created_at DESC");
  res.json({ users: r.rows });
});

app.patch("/api/admin/users/:id/status", authRequired, adminRequired, async (req, res) => {
  const status = req.body.subscription_status;
  if (!["active", "paused", "banned"].includes(status)) return res.status(400).json({ error: "Invalid status" });
  await pool.query("UPDATE users SET subscription_status = $1 WHERE id = $2", [status, req.params.id]);
  res.json({ ok: true });
});

app.post("/api/admin/products", authRequired, adminRequired, async (req, res) => {
  const name = String(req.body.name || "").trim();
  const type = String(req.body.type || "accounts");
  const supplierPrice = Number(req.body.supplier_price || 0);
  const basePrice = Number(req.body.kudidey_base_price || 0);

  if (type === "accounts" && basePrice - supplierPrice < 2000) {
    return res.status(400).json({ error: "Accounts require at least ₦2,000 margin above supplier price" });
  }

  const r = await pool.query(
    `INSERT INTO products (name, type, supplier_price, kudidey_base_price)
     VALUES ($1,$2,$3,$4) RETURNING id, name, type, kudidey_base_price`,
    [name, type, supplierPrice, basePrice]
  );
  res.json({ ok: true, product: r.rows[0] });
});

app.post("/api/admin/inventory", authRequired, adminRequired, async (req, res) => {
  const productId = req.body.product_id;
  const items = Array.isArray(req.body.items) ? req.body.items.map((s) => String(s).trim()).filter(Boolean) : [];
  if (!productId || !items.length) return res.status(400).json({ error: "Missing product_id or items" });

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    for (const cred of items) {
      await client.query("INSERT INTO account_inventory (product_id, credential) VALUES ($1,$2)", [productId, cred]);
    }
    await client.query("COMMIT");
    res.json({ ok: true, added: items.length });
  } catch (err) {
    await client.query("ROLLBACK");
    res.status(500).json({ error: err.message });
  } finally {
    client.release();
  }
});

app.get("/api/admin/payouts", authRequired, adminRequired, async (_req, res) => {
  const r = await pool.query(
    `SELECT p.id, p.amount, p.status, p.created_at, u.username
     FROM payouts p JOIN users u ON u.id = p.seller_id
     ORDER BY p.created_at DESC`
  );
  res.json({ payouts: r.rows });
});

app.post("/api/admin/payouts/:id/approve", authRequired, adminRequired, async (req, res) => {
  const r = await pool.query(
    "UPDATE payouts SET status = 'paid' WHERE id = $1 AND status = 'pending' RETURNING id",
    [req.params.id]
  );
  if (!r.rowCount) return res.status(404).json({ error: "Pending payout not found" });
  res.json({ ok: true });
});

app.post("/api/admin/payouts/:id/reject", authRequired, adminRequired, async (req, res) => {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const r = await client.query(
      "UPDATE payouts SET status = 'rejected' WHERE id = $1 AND status = 'pending' RETURNING seller_id, amount",
      [req.params.id]
    );
    if (!r.rowCount) {
      await client.query("ROLLBACK");
      return res.status(404).json({ error: "Pending payout not found" });
    }
    await client.query("UPDATE users SET balance = balance + $1 WHERE id = $2", [r.rows[0].amount, r.rows[0].seller_id]);
    await client.query("COMMIT");
    res.json({ ok: true });
  } catch (err) {
    await client.query("ROLLBACK");
    res.status(500).json({ error: err.message });
  } finally {
    client.release();
  }
});

app.listen(PORT, () => console.log(`KudiDey API listening on :${PORT}`));
