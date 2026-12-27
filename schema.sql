-- KudiDey Database Schema (Supabase / PostgreSQL)
-- Run in Supabase SQL Editor

create extension if not exists "pgcrypto";

-- 1. Users (Sellers & Admins)
create table if not exists public.users (
  id uuid primary key default gen_random_uuid(),
  auth_user_id uuid unique,
  name text not null,
  email text not null unique,
  phone text,
  username text not null unique,
  role text not null default 'seller' check (role in ('seller', 'admin')),
  plan text not null default 'starter' check (plan in ('starter', 'pro')),
  markup_percent numeric(5,2) not null default 20.00,
  subscription_status text not null default 'paused' check (subscription_status in ('active', 'paused', 'banned')),
  store_link text generated always as ('kudidey.com/@' || username) stored,
  balance numeric(14,2) not null default 0 check (balance >= 0),
  total_profit numeric(14,2) not null default 0,
  paystack_recipient_code text,
  created_at timestamptz not null default now()
);

create index if not exists idx_users_username on public.users (lower(username));
create index if not exists idx_users_email on public.users (lower(email));

-- 2. Email OTP Codes (Signup & Login 2FA)
create table if not exists public.otp_codes (
  id uuid primary key default gen_random_uuid(),
  user_id uuid references public.users(id) on delete cascade,
  email text not null,
  purpose text not null check (purpose in ('signup', 'login')),
  code_hash text not null,
  expires_at timestamptz not null,
  used boolean not null default false,
  created_at timestamptz not null default now()
);

create index if not exists idx_otp_email_purpose on public.otp_codes (lower(email), purpose, created_at desc);

-- 3. Products (supplier_price is admin-only)
create table if not exists public.products (
  id uuid primary key default gen_random_uuid(),
  type text not null check (type in ('otp', 'smm', 'accounts')),
  name text not null,
  country_code text,
  supplier_price numeric(14,2) not null check (supplier_price >= 0),
  kudidey_base_price numeric(14,2) not null check (kudidey_base_price >= 0),
  description text,
  stock integer not null default 0 check (stock >= 0),
  active boolean not null default true,
  created_at timestamptz not null default now(),
  constraint account_min_margin check (
    type <> 'accounts' or (kudidey_base_price - supplier_price) >= 2000
  )
);

-- Public/seller-safe view (never exposes supplier_price)
create or replace view public.catalog_products as
select
  id,
  type,
  name,
  country_code,
  kudidey_base_price,
  description,
  stock,
  active,
  created_at
from public.products
where active = true;

-- 4. Subscriptions
create table if not exists public.subscriptions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.users(id) on delete cascade,
  plan text not null check (plan in ('starter', 'pro')),
  paystack_reference text not null unique,
  status text not null default 'active' check (status in ('active', 'expired', 'cancelled')),
  next_renewal timestamptz,
  created_at timestamptz not null default now()
);

-- 5. Orders (idempotent via unique paystack_reference)
create table if not exists public.orders (
  id uuid primary key default gen_random_uuid(),
  seller_id uuid not null references public.users(id) on delete restrict,
  product_id uuid not null references public.products(id) on delete restrict,
  buyer_email text not null,
  target_link text,
  paystack_reference text not null unique,
  amount_paid numeric(14,2) not null,
  supplier_cost numeric(14,2) not null,
  kudidey_profit numeric(14,2) not null,
  seller_profit numeric(14,2) not null,
  delivery_payload text,
  status text not null default 'pending' check (status in ('pending', 'delivered', 'failed', 'refunded')),
  created_at timestamptz not null default now()
);

create index if not exists idx_orders_seller on public.orders (seller_id, created_at desc);

-- 6. Payouts (Weekly seller withdrawals)
create table if not exists public.payouts (
  id uuid primary key default gen_random_uuid(),
  seller_id uuid not null references public.users(id) on delete restrict,
  amount numeric(14,2) not null check (amount > 0),
  paystack_transfer_ref text unique,
  status text not null default 'pending' check (status in ('pending', 'approved', 'paid', 'rejected')),
  created_at timestamptz not null default now(),
  processed_at timestamptz
);

create index if not exists idx_payouts_seller on public.payouts (seller_id, created_at desc);

-- 7. Waitlist
create table if not exists public.waitlist (
  id uuid primary key default gen_random_uuid(),
  email text not null unique,
  created_at timestamptz not null default now()
);

-- Enable Row Level Security
alter table public.users enable row level security;
alter table public.otp_codes enable row level security;
alter table public.products enable row level security;
alter table public.subscriptions enable row level security;
alter table public.orders enable row level security;
alter table public.payouts enable row level security;
alter table public.waitlist enable row level security;

-- Lock down direct anon writes; backend uses service_role key
create policy "deny_direct_products_select" on public.products
  for select using (false);

-- Atomic RPC: Record fulfilled order & credit seller balance once
create or replace function public.record_order_and_credit_seller(
  p_seller_id uuid,
  p_product_id uuid,
  p_buyer_email text,
  p_target_link text,
  p_paystack_reference text,
  p_amount_paid numeric,
  p_supplier_cost numeric,
  p_kudidey_profit numeric,
  p_seller_profit numeric,
  p_delivery_payload text,
  p_status text default 'delivered'
) returns uuid
language plpgsql
security definer
as $$
declare
  v_order_id uuid;
begin
  insert into public.orders (
    seller_id, product_id, buyer_email, target_link, paystack_reference,
    amount_paid, supplier_cost, kudidey_profit, seller_profit,
    delivery_payload, status
  )
  values (
    p_seller_id, p_product_id, p_buyer_email, p_target_link, p_paystack_reference,
    p_amount_paid, p_supplier_cost, p_kudidey_profit, p_seller_profit,
    p_delivery_payload, p_status
  )
  on conflict (paystack_reference) do nothing
  returning id into v_order_id;

  if v_order_id is null then
    select id into v_order_id from public.orders where paystack_reference = p_paystack_reference;
    return v_order_id;
  end if;

  if p_status = 'delivered' then
    update public.users
    set
      balance = balance + p_seller_profit,
      total_profit = total_profit + p_seller_profit
    where id = p_seller_id;

    update public.products
    set stock = greatest(stock - 1, 0)
    where id = p_product_id and type = 'accounts';
  end if;

  return v_order_id;
end;
$$;

-- Atomic RPC: Request withdrawal (locks balance immediately)
create or replace function public.request_payout(
  p_seller_id uuid,
  p_amount numeric
) returns public.payouts
language plpgsql
security definer
as $$
declare
  v_payout public.payouts;
begin
  if p_amount < 1000 then
    raise exception 'Minimum withdrawal is 1000';
  end if;

  update public.users
  set balance = balance - p_amount
  where id = p_seller_id
    and subscription_status <> 'banned'
    and balance >= p_amount;

  if not found then
    raise exception 'Insufficient balance or account restricted';
  end if;

  insert into public.payouts (seller_id, amount, status)
  values (p_seller_id, p_amount, 'pending')
  returning * into v_payout;

  return v_payout;
end;
$$;
