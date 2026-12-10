-- SPDX-License-Identifier: MIT
-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
-- Plantilla Idempotente PostgreSQL 15-17+ para Rescate Vibe-to-Enterprise (QA-PG17-RLS & SEC-14)
-- Parametrizacion: reemplazar 'tenant_records' por {{TARGET_TABLE}} segun la tabla de negocio multi-tenant.

-- ============================================================================
-- 1. Roles de Minimo Privilegio (QA-PG17-RLS / NOBYPASSRLS)
-- ============================================================================
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'app_runtime_user') THEN
        -- La credencial se inyecta externamente desde Vault/Secret Manager en tiempo de despliegue.
        CREATE ROLE app_runtime_user WITH LOGIN
            NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    ELSIF EXISTS (
        SELECT 1
        FROM pg_catalog.pg_roles
        WHERE rolname = 'app_runtime_user'
          AND (rolsuper OR rolcreatedb OR rolcreaterole OR rolbypassrls)
    ) THEN
        ALTER ROLE app_runtime_user WITH
            NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'app_worm_writer') THEN
        -- Rol dedicado (NOLOGIN, NOBYPASSRLS) para funciones SECURITY DEFINER y mantenimiento del propietario.
        CREATE ROLE app_worm_writer WITH NOLOGIN
            NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;

    IF current_user <> 'app_runtime_user' THEN
        EXECUTE format('GRANT app_worm_writer TO %I', current_user);
    END IF;
END
$$;

-- ============================================================================
-- 2. Esquema Base y Purga de Politicas Permisivas Tipicas de Prototipos Vibe
-- ============================================================================
CREATE TABLE IF NOT EXISTS public.tenant_records (
    id UUID PRIMARY KEY,
    tenant_id UUID NOT NULL,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_tenant_records_tenant_id
    ON public.tenant_records (tenant_id);

REVOKE ALL ON TABLE public.tenant_records FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON TABLE public.tenant_records FROM anon;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON TABLE public.tenant_records FROM authenticated;
    END IF;
END
$$;

DROP POLICY IF EXISTS "Enable read access for all users" ON public.tenant_records;
DROP POLICY IF EXISTS "Enable insert for authenticated users only" ON public.tenant_records;
DROP POLICY IF EXISTS "Allow all" ON public.tenant_records;
DROP POLICY IF EXISTS permissive_vibe_policy ON public.tenant_records;

-- ============================================================================
-- 3. Aislamiento Estricto por Inquilino (ENABLE + FORCE ROW LEVEL SECURITY)
-- ============================================================================
ALTER TABLE public.tenant_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenant_records FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_isolation_policy ON public.tenant_records;
CREATE POLICY tenant_isolation_policy ON public.tenant_records
    FOR ALL
    TO app_runtime_user
    USING (
        tenant_id = NULLIF(pg_catalog.current_setting('app.current_tenant_id', true), '')::uuid
    )
    WITH CHECK (
        tenant_id = NULLIF(pg_catalog.current_setting('app.current_tenant_id', true), '')::uuid
    );

DROP POLICY IF EXISTS tenant_records_owner_maintenance_policy ON public.tenant_records;
CREATE POLICY tenant_records_owner_maintenance_policy ON public.tenant_records
    FOR ALL
    TO app_worm_writer
    USING (current_user <> 'app_runtime_user')
    WITH CHECK (current_user <> 'app_runtime_user');

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.tenant_records TO app_runtime_user;

-- Verificacion obligatoria en catalogo PostgreSQL 15-17+ (nunca pg_tables.forcerowsecurity):
-- SELECT n.nspname, c.relname, c.relrowsecurity, c.relforcerowsecurity
-- FROM pg_catalog.pg_class c
-- JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
-- WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') AND c.relname = 'tenant_records';

-- ============================================================================
-- 4. Funcion Pre-Auth Segura (SECURITY DEFINER) y Cadena WORM Inmutable (SEC-14)
-- ============================================================================
CREATE TABLE IF NOT EXISTS public.tenants (
    id UUID PRIMARY KEY,
    slug VARCHAR(80) UNIQUE NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE
);

REVOKE ALL ON TABLE public.tenants FROM PUBLIC;
ALTER TABLE public.tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.tenants FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenants_isolation_policy ON public.tenants;
CREATE POLICY tenants_isolation_policy ON public.tenants
    FOR SELECT
    TO app_runtime_user
    USING (
        id = NULLIF(pg_catalog.current_setting('app.current_tenant_id', true), '')::uuid
    );

DROP POLICY IF EXISTS tenants_definer_lookup_policy ON public.tenants;
CREATE POLICY tenants_definer_lookup_policy ON public.tenants
    FOR SELECT
    TO app_worm_writer
    USING (current_user <> 'app_runtime_user');

DROP POLICY IF EXISTS tenants_definer_insert_policy ON public.tenants;
CREATE POLICY tenants_definer_insert_policy ON public.tenants
    FOR INSERT
    TO app_worm_writer
    WITH CHECK (current_user <> 'app_runtime_user');

DROP POLICY IF EXISTS tenants_definer_update_policy ON public.tenants;
CREATE POLICY tenants_definer_update_policy ON public.tenants
    FOR UPDATE
    TO app_worm_writer
    USING (current_user <> 'app_runtime_user')
    WITH CHECK (current_user <> 'app_runtime_user');

GRANT SELECT ON TABLE public.tenants TO app_runtime_user;

CREATE OR REPLACE FUNCTION public.resolve_tenant_by_slug(p_slug TEXT)
RETURNS TABLE(id UUID, slug VARCHAR, is_active BOOLEAN)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
    SELECT t.id, t.slug, t.is_active
    FROM public.tenants t
    WHERE t.slug = NULLIF(pg_catalog.btrim(p_slug), '')
      AND t.is_active IS TRUE
    LIMIT 1;
$$;

REVOKE ALL ON FUNCTION public.resolve_tenant_by_slug(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.resolve_tenant_by_slug(TEXT) TO app_runtime_user;

CREATE TABLE IF NOT EXISTS public.audit_log_worm (
    seq_num BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    id UUID NOT NULL,
    tenant_id UUID NOT NULL,
    actor_username VARCHAR(128) NOT NULL,
    resource_display_name VARCHAR(255) NOT NULL,
    action VARCHAR(64) NOT NULL,
    before_state JSONB,
    after_state JSONB,
    prev_record_hash CHAR(64) NOT NULL,
    record_sha256_hash CHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (tenant_id, id)
);

CREATE INDEX IF NOT EXISTS idx_audit_log_worm_tenant_seq
    ON public.audit_log_worm (tenant_id, seq_num DESC);

REVOKE ALL ON TABLE public.audit_log_worm FROM PUBLIC;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE public.audit_log_worm FROM app_runtime_user;
GRANT SELECT ON TABLE public.audit_log_worm TO app_runtime_user;

ALTER TABLE public.audit_log_worm ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_log_worm FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS audit_log_worm_select_policy ON public.audit_log_worm;
CREATE POLICY audit_log_worm_select_policy ON public.audit_log_worm
    FOR SELECT
    TO app_runtime_user
    USING (
        tenant_id = NULLIF(pg_catalog.current_setting('app.current_tenant_id', true), '')::uuid
    );

DROP POLICY IF EXISTS audit_log_worm_insert_policy ON public.audit_log_worm;

DROP POLICY IF EXISTS audit_log_worm_definer_select_policy ON public.audit_log_worm;
CREATE POLICY audit_log_worm_definer_select_policy ON public.audit_log_worm
    FOR SELECT
    TO app_worm_writer
    USING (current_user <> 'app_runtime_user');

DROP POLICY IF EXISTS audit_log_worm_definer_insert_policy ON public.audit_log_worm;
CREATE POLICY audit_log_worm_definer_insert_policy ON public.audit_log_worm
    FOR INSERT
    TO app_worm_writer
    WITH CHECK (current_user <> 'app_runtime_user');

CREATE OR REPLACE FUNCTION public.prevent_worm_audit_mutation()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    RAISE EXCEPTION 'WORM violation: public.audit_log_worm is append-only';
END;
$$;

DROP TRIGGER IF EXISTS trg_prevent_worm_audit_mutation ON public.audit_log_worm;
CREATE TRIGGER trg_prevent_worm_audit_mutation
    BEFORE UPDATE OR DELETE ON public.audit_log_worm
    FOR EACH ROW
    EXECUTE FUNCTION public.prevent_worm_audit_mutation();

DROP TRIGGER IF EXISTS trg_prevent_worm_audit_truncate ON public.audit_log_worm;
CREATE TRIGGER trg_prevent_worm_audit_truncate
    BEFORE TRUNCATE ON public.audit_log_worm
    FOR EACH STATEMENT
    EXECUTE FUNCTION public.prevent_worm_audit_mutation();

DROP FUNCTION IF EXISTS public.append_worm_audit_entry(UUID, UUID, VARCHAR, VARCHAR, VARCHAR, JSONB, JSONB, CHAR);

-- Variante PG17 vanilla (sin extensiones obligatorias): incluye p_created_at en el payload canonico SHA-256.
-- Variante opt-in regulada con extension pgcrypto (clave HMAC inyectada via app.audit_hmac_key):
--   CREATE EXTENSION IF NOT EXISTS pgcrypto;
--   v_expected_hash := pg_catalog.encode(
--       hmac(pg_catalog.convert_to(v_canonical_payload, 'UTF8'),
--            pg_catalog.convert_to(pg_catalog.current_setting('app.audit_hmac_key', false), 'UTF8'),
--            'sha256'),
--       'hex'
--   );
CREATE OR REPLACE FUNCTION public.append_worm_audit_entry(
    p_id UUID,
    p_tenant_id UUID,
    p_actor_username VARCHAR,
    p_resource_display_name VARCHAR,
    p_action VARCHAR,
    p_before_state JSONB,
    p_after_state JSONB,
    p_record_sha256_hash CHAR(64) DEFAULT NULL,
    p_created_at TIMESTAMPTZ DEFAULT clock_timestamp()
)
RETURNS BIGINT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_session_tenant UUID;
    v_actor VARCHAR(128);
    v_resource VARCHAR(255);
    v_action VARCHAR(64);
    v_created_at TIMESTAMPTZ;
    v_prev_hash CHAR(64);
    v_canonical_payload TEXT;
    v_expected_hash CHAR(64);
    v_supplied_hash TEXT;
    v_final_hash CHAR(64);
    v_seq_num BIGINT;
BEGIN
    IF p_id IS NULL OR p_tenant_id IS NULL THEN
        RAISE EXCEPTION 'WORM validation error: p_id and p_tenant_id are required';
    END IF;
    v_session_tenant := NULLIF(pg_catalog.current_setting('app.current_tenant_id', true), '')::uuid;
    IF v_session_tenant IS NULL OR p_tenant_id <> v_session_tenant THEN
        RAISE EXCEPTION 'WORM tenant isolation error: p_tenant_id % does not match active session tenant', p_tenant_id;
    END IF;

    -- OWASP SL-4: sanitizar CR/LF y recortar espacios antes de validar, hashear e insertar.
    v_actor := pg_catalog.btrim(pg_catalog.regexp_replace(COALESCE(p_actor_username, ''), E'[\\r\\n]+', ' ', 'g'));
    v_resource := pg_catalog.btrim(pg_catalog.regexp_replace(COALESCE(p_resource_display_name, ''), E'[\\r\\n]+', ' ', 'g'));
    v_action := pg_catalog.btrim(pg_catalog.regexp_replace(COALESCE(p_action, ''), E'[\\r\\n]+', ' ', 'g'));
    v_created_at := COALESCE(p_created_at, clock_timestamp());

    IF v_actor = ''
       OR v_actor ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' THEN
        RAISE EXCEPTION 'WORM semantic audit error: p_actor_username must be human-readable (non-empty and non-UUID)';
    END IF;
    IF v_resource = ''
       OR v_resource ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' THEN
        RAISE EXCEPTION 'WORM semantic audit error: p_resource_display_name must be human-readable (non-empty and non-UUID)';
    END IF;
    IF v_action = '' THEN
        RAISE EXCEPTION 'WORM semantic audit error: p_action must be non-empty';
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtext('audit:' || p_tenant_id::text));

    SELECT a.record_sha256_hash
    INTO v_prev_hash
    FROM public.audit_log_worm a
    WHERE a.tenant_id = p_tenant_id
    ORDER BY a.seq_num DESC
    LIMIT 1;

    IF v_prev_hash IS NULL THEN
        v_prev_hash := pg_catalog.repeat('0', 64);
    END IF;

    v_canonical_payload := pg_catalog.jsonb_build_array(
        v_prev_hash,
        p_id::text,
        p_tenant_id::text,
        v_actor,
        v_resource,
        v_action,
        p_before_state,
        p_after_state,
        pg_catalog.to_char(v_created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
    )::text;
    v_expected_hash := pg_catalog.encode(
        pg_catalog.sha256(pg_catalog.convert_to(v_canonical_payload, 'UTF8')),
        'hex'
    );

    IF p_record_sha256_hash IS NOT NULL THEN
        v_supplied_hash := pg_catalog.lower(pg_catalog.btrim(p_record_sha256_hash));
        IF v_supplied_hash !~ '^[0-9a-f]{64}$' THEN
            RAISE EXCEPTION 'WORM hash validation error: p_record_sha256_hash must be 64 hex chars';
        END IF;
        IF v_supplied_hash <> v_expected_hash THEN
            RAISE EXCEPTION 'WORM hash validation error: supplied hash % does not match expected %', v_supplied_hash, v_expected_hash;
        END IF;
        v_final_hash := v_expected_hash;
    ELSE
        v_final_hash := v_expected_hash;
    END IF;

    INSERT INTO public.audit_log_worm (
        id,
        tenant_id,
        actor_username,
        resource_display_name,
        action,
        before_state,
        after_state,
        prev_record_hash,
        record_sha256_hash,
        created_at
    )
    VALUES (
        p_id,
        p_tenant_id,
        v_actor,
        v_resource,
        v_action,
        p_before_state,
        p_after_state,
        v_prev_hash,
        v_final_hash,
        v_created_at
    )
    RETURNING seq_num INTO v_seq_num;

    RETURN v_seq_num;
END;
$$;

REVOKE ALL ON FUNCTION public.append_worm_audit_entry(UUID, UUID, VARCHAR, VARCHAR, VARCHAR, JSONB, JSONB, CHAR(64), TIMESTAMPTZ) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.append_worm_audit_entry(UUID, UUID, VARCHAR, VARCHAR, VARCHAR, JSONB, JSONB, CHAR(64), TIMESTAMPTZ) TO app_runtime_user;

-- 5. Endurecimiento de roles Supabase (anon / authenticated) si existen en el cluster
DO $$
DECLARE
    v_role TEXT;
BEGIN
    FOREACH v_role IN ARRAY ARRAY['anon', 'authenticated'] LOOP
        IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = v_role) THEN
            EXECUTE format('REVOKE ALL ON TABLE public.tenants FROM %I', v_role);
            EXECUTE format('REVOKE ALL ON TABLE public.audit_log_worm FROM %I', v_role);
            EXECUTE format('REVOKE ALL ON FUNCTION public.resolve_tenant_by_slug(TEXT) FROM %I', v_role);
            EXECUTE format(
                'REVOKE ALL ON FUNCTION public.append_worm_audit_entry(UUID, UUID, VARCHAR, VARCHAR, VARCHAR, JSONB, JSONB, CHAR(64), TIMESTAMPTZ) FROM %I',
                v_role
            );
        END IF;
    END LOOP;
END;
$$;
