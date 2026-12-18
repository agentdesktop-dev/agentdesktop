-- Every claim of the enrollment token the device enrolled with, as a JSON
-- object; NULL for devices enrolled without a token, or before the claims
-- were kept.
ALTER TABLE devices ADD COLUMN enrollment_token_claims_json TEXT;
