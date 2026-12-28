require("dotenv").config();
const bcrypt = require("bcryptjs");
const { Pool } = require("pg");

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL ? { rejectUnauthorized: false } : false
});

async function seed() {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");

    const adminEmail = (process.env.SEED_ADMIN_EMAIL || "admin@kudidey.com").toLowerCase();
    const adminPass = process.env.SEED_ADMIN_PASSWORD || "ChangeMe123!";
    const adminHash = await bcrypt.hash(adminPass, 10);

    await client.query(
      `INSERT INTO users
        (name, username, email, phone, password_hash, role, email_verified, plan, markup_percent, subscription_status, subscription_expires_at)
       VALUES
        ('KudiDey Admin', 'kudidey_admin', $1, '+2348000000000', $2, 'admin', TRUE, 'pro', 25, 'active', NOW() + INTERVAL '365 days')
       ON CONFLICT (email) DO UPDATE
         SET role = 'admin', email_verified = TRUE`,
      [adminEmail, adminHash]
    );

    const starterProducts = [
      {
        name: "Aged Instagram Account",
        description: "Verified email included. Ready for immediate login and creator/business use.",
        type: "accounts",
        supplier_price: 4000,
        kudidey_base_price: 6000
      },
      {
        name: "TikTok Account (Clean)",
        description: "Fresh verified TikTok profile with email access included.",
        type: "accounts",
        supplier_price: 3000,
        kudidey_base_price: 5000
      },
      {
        name: "Aged Facebook Account",
        description: "Established account suitable for page management and daily use.",
        type: "accounts",
        supplier_price: 5000,
        kudidey_base_price: 7200
      },
      {
        name: "Nigeria (+234) OTP Number",
        description: "One-time SMS verification code delivered instantly for supported apps.",
        type: "otp",
        supplier_price: 450,
        kudidey_base_price: 750
      },
      {
        name: "USA (+1) OTP Number",
        description: "Reliable US virtual number for instant SMS verification.",
        type: "otp",
        supplier_price: 900,
        kudidey_base_price: 1300
      },
      {
        name: "1,000 Instagram Followers",
        description: "High-quality boost delivered smoothly. Paste your profile link at checkout.",
        type: "smm",
        supplier_price: 1200,
        kudidey_base_price: 1800
      }
    ];

    let igAccountId = null;

    for (const p of starterProducts) {
      const existing = await client.query("SELECT id FROM products WHERE name = $1 LIMIT 1", [p.name]);
      let productId;
      if (existing.rows.length) {
        productId = existing.rows[0].id;
      } else {
        const ins = await client.query(
          `INSERT INTO products (name, description, type, supplier_price, kudidey_base_price)
           VALUES ($1,$2,$3,$4,$5) RETURNING id`,
          [p.name, p.description, p.type, p.supplier_price, p.kudidey_base_price]
        );
        productId = ins.rows[0].id;
      }
      if (p.name === "Aged Instagram Account") igAccountId = productId;
    }

    if (igAccountId) {
      const existingInv = await client.query(
        "SELECT COUNT(*)::int AS cnt FROM account_inventory WHERE product_id = $1",
        [igAccountId]
      );
      if (existingInv.rows[0].cnt === 0) {
        const sampleCreds = [
          "sample_ig_1 | pass_change_me_1 | recovery1@example.com",
          "sample_ig_2 | pass_change_me_2 | recovery2@example.com"
        ];
        for (const cred of sampleCreds) {
          await client.query(
            "INSERT INTO account_inventory (product_id, credential) VALUES ($1,$2)",
            [igAccountId, cred]
          );
        }
      }
    }

    await client.query("COMMIT");
    console.log(`Seeded admin (${adminEmail}) and starter KudiDey catalog.`);
  } catch (err) {
    await client.query("ROLLBACK");
    console.error("Seed failed:", err);
    process.exitCode = 1;
  } finally {
    client.release();
    await pool.end();
  }
}

seed();
