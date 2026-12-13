-- +goose Up
-- Platform vs Tenant Clients (docs/03 §4, docs/05 §2.3, 123ru7v3k78).
-- clients keeps no tenant RLS (the protocol path reads Clients before a
-- Tenant is known, docs/05 §3), so its write rules live in a trigger that
-- holds for every writer.

-- A per-Tenant enablement change bumps the Client's version, so its cache
-- entry (cli:{client_id}:{version}) is never used again.
CREATE TRIGGER tenant_client_enablements_touch AFTER INSERT OR UPDATE OR DELETE ON tenant_client_enablements
  FOR EACH ROW EXECUTE FUNCTION clients_touch_parent();

-- clients_scope_guard: outside platform scope, first_party cannot be set
-- or changed, and a tenant-scoped transaction may write only its own
-- Tenant Clients. An update that only bumps version/updated_at (a child
-- row or enablement touching its Client) is always allowed; this guard
-- fires before clients_version (triggers fire in name order), so the
-- comparison leaves out exactly the two columns that trigger then sets.
-- Without a scope only the table's owner (migrations, manual SQL) may
-- write; the application role always sets one (docs/05 §3), so an
-- unscoped write from it fails closed like RLS does.
-- +goose StatementBegin
CREATE FUNCTION clients_scope_guard() RETURNS trigger
  LANGUAGE plpgsql SET search_path = public, pg_temp AS $$
DECLARE
  scope text := public.app_scope();
BEGIN
  IF scope = 'platform' OR (scope IS NULL AND current_user = (
       SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'public.clients'::regclass)) THEN
    RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
  END IF;
  IF TG_OP = 'UPDATE'
     AND (to_jsonb(NEW) - 'version' - 'updated_at') = (to_jsonb(OLD) - 'version' - 'updated_at') THEN
    RETURN NEW;
  END IF;
  IF TG_OP <> 'INSERT' AND (scope IS DISTINCT FROM 'tenant' OR OLD.owner <> 'tenant'
                            OR OLD.owner_tenant_id IS DISTINCT FROM public.app_tenant_id()) THEN
    RAISE EXCEPTION 'client % can be changed only in platform scope or its own tenant scope', OLD.client_id
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF TG_OP = 'DELETE' THEN
    RETURN OLD;
  END IF;
  IF scope IS DISTINCT FROM 'tenant' OR NEW.owner <> 'tenant'
     OR NEW.owner_tenant_id IS DISTINCT FROM public.app_tenant_id() THEN
    RAISE EXCEPTION 'client % can be written only in platform scope or its own tenant scope', NEW.client_id
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF (TG_OP = 'INSERT' AND NEW.first_party)
     OR (TG_OP = 'UPDATE' AND NEW.first_party IS DISTINCT FROM OLD.first_party) THEN
    RAISE EXCEPTION 'first_party can be set or changed only in platform scope'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER clients_scope_guard BEFORE INSERT OR UPDATE OR DELETE ON clients
  FOR EACH ROW EXECUTE FUNCTION clients_scope_guard();

-- +goose Down
DROP TRIGGER clients_scope_guard ON clients;
DROP FUNCTION clients_scope_guard();
DROP TRIGGER tenant_client_enablements_touch ON tenant_client_enablements;
