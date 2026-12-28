CREATE TABLE IF NOT EXISTS support_contributions (
  id TEXT PRIMARY KEY,
  telegram_id TEXT NOT NULL REFERENCES users(telegram_id),
  partner_id TEXT NOT NULL,
  partner_receipt TEXT NOT NULL,
  amount_usd_cents INTEGER NOT NULL CHECK(amount_usd_cents > 0 AND amount_usd_cents <= 1000000000),
  status TEXT NOT NULL CHECK(status IN ('verified','reversed')),
  verified_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(partner_id,partner_receipt)
);
CREATE TABLE IF NOT EXISTS support_profiles (
  telegram_id TEXT PRIMARY KEY REFERENCES users(telegram_id),
  alias TEXT NOT NULL UNIQUE,
  visible INTEGER NOT NULL DEFAULT 0 CHECK(visible IN (0,1))
);
CREATE INDEX IF NOT EXISTS support_verified_user_idx ON support_contributions(telegram_id,status);
