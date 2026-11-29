--- migration:up
-- Store only the SHA-256 digest of the session token. Existing rows are
-- converted in place so currently logged-in users keep their sessions: the
-- application hashes the raw cookie token the same way before every lookup.
UPDATE sessions
SET id = encode(sha256(convert_to(id, 'UTF8')), 'hex');

--- migration:down
-- Digests cannot be reversed; invalidate all sessions instead.
DELETE FROM sessions;

--- migration:end
