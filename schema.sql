CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  username TEXT UNIQUE NOT NULL,
  email TEXT UNIQUE NOT NULL,
  phone TEXT,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'seller', -- 'seller' | 'admin'
  email_verified BOOLEAN NOT NULL DEFAULT FALSE,
  plan TEXT NOT NULL DEFAULT 'starter', -- 'starter' | 'pro'
  markup_percent INTEGER NOT NULL DEFAULT 20, -- 20 or 25
  subscription_status TEXT NOT NULL DEFAULT 'paused', -- 'active' | 'paused' | 'banned'
  subscription_expires_at TIMESTAMPTZ,
  balance NUMERIC(12,2) NOT NULL DEFAULT 0,
  total_profit NUMERIC(12,2) NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS otp_codes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email TEXT NOT NULL,
  purpose TEXT NOT NULL, -- 'signup' | 'login'
  code_hash TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  used BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS products (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  description TEXT DEFAULT '',
  type TEXT NOT NULL, -- 'accounts' | 'otp' | 'smm'
  supplier_price NUMERIC(12,2) NOT NULL DEFAULT 0,
  kudidey_base_price NUMERIC(12,2) NOT NULL,
  active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS account_inventory (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  product_id UUID NOT NULL REFERENCES products(id) ON DELETE CASCADE,
  credential TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'available', -- 'available' | 'sold'
  sold_order_id UUID,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS orders (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  reference TEXT UNIQUE NOT NULL,
  seller_id UUID NOT NULL REFERENCES users(id),
  product_id UUID NOT NULL REFERENCES products(id),
  buyer_email TEXT NOT NULL,
  target_link TEXT,
  amount_paid NUMERIC(12,2) NOT NULL,
  kudidey_profit NUMERIC(12,2) NOT NULL,
  seller_profit NUMERIC(12,2) NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', -- 'pending' | 'delivered' | 'failed'
  delivered_payload TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS payouts (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  seller_id UUID NOT NULL REFERENCES users(id),
  amount NUMERIC(12,2) NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', -- 'pending' | 'paid' | 'rejected'
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS platform_stats (
  id INTEGER PRIMARY KEY DEFAULT 1,
  orders_count INTEGER NOT NULL DEFAULT 0,
  kudidey_profit NUMERIC(12,2) NOT NULL DEFAULT 0
);

INSERT INTO platform_stats (id, orders_count, kudidey_profit)
VALUES (1, 0, 0)
ON CONFLICT (id) DO NOTHING;
