-- Owner-only migration, in the same advisory-locked transaction as 0001.
ALTER TABLE authz_state ADD COLUMN IF NOT EXISTS revision bigint NOT NULL DEFAULT 0;
CREATE OR REPLACE FUNCTION authz_state_revision() RETURNS trigger
LANGUAGE plpgsql AS $$ BEGIN NEW.revision = OLD.revision + 1; RETURN NEW; END $$;
DROP TRIGGER IF EXISTS authz_state_revision ON authz_state;
CREATE TRIGGER authz_state_revision BEFORE UPDATE ON authz_state
FOR EACH ROW EXECUTE FUNCTION authz_state_revision();
CREATE TABLE IF NOT EXISTS authz_credential_issuance (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    table_uuid text NOT NULL,
    warehouse text NOT NULL,
    root text NOT NULL,
    scope text NOT NULL CHECK (scope IN ('read', 'read_write_delete')),
    principal text NOT NULL,
    client text NOT NULL,
    team text NOT NULL,
    identity_kind text NOT NULL CHECK (identity_kind IN ('direct', 'enforcing')),
    policy_revision bigint NOT NULL,
    correlation_id text NOT NULL,
    route text NOT NULL,
    provider text NOT NULL CHECK (provider = 'lakekeeper'),
    requested_duration integer NOT NULL CHECK (requested_duration = 900),
    issued_at bigint NOT NULL,
    expires_at bigint NOT NULL CHECK (expires_at > issued_at AND expires_at - issued_at <= 900),
    clock_evidence_id text NOT NULL,
    session_fingerprint text NOT NULL
);
CREATE INDEX IF NOT EXISTS authz_credential_expiry ON authz_credential_issuance(table_uuid, expires_at);
DROP TRIGGER IF EXISTS authz_credential_append_only ON authz_credential_issuance;
CREATE TRIGGER authz_credential_append_only BEFORE UPDATE OR DELETE OR TRUNCATE
ON authz_credential_issuance FOR EACH STATEMENT EXECUTE FUNCTION authz_audit_append_only();
REVOKE ALL ON authz_credential_issuance FROM PUBLIC;
