-- M5: technical session storage, restricted service login, and role/team isolation.
-- Run as the bootstrap owner, never as the web service role. No public base-table changes.
CREATE ROLE vulndesk_web NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA vulndesk_auth;
REVOKE ALL ON SCHEMA vulndesk_auth FROM PUBLIC;
GRANT USAGE ON SCHEMA public, vulndesk_auth TO vulndesk_web;
CREATE TABLE vulndesk_auth.web_session (
    token_digest text PRIMARY KEY CHECK (token_digest ~ '^[0-9a-f]{64}$'),
    user_id integer NOT NULL REFERENCES public.app_user(user_id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(),
    last_seen timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX web_session_user_idx ON vulndesk_auth.web_session(user_id);

-- Only a digest of a random 256-bit token is stored. No caller-supplied role/team.
CREATE FUNCTION vulndesk_auth.actor()
RETURNS TABLE(user_id integer, username text, role text, team_id integer)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT u.user_id,u.username,u.role,u.team_id
    FROM vulndesk_auth.web_session s JOIN public.app_user u ON u.user_id=s.user_id
    WHERE s.token_digest = current_setting('vulndesk.session_digest',true)
      AND s.last_seen > statement_timestamp()-interval '30 minutes'
      AND s.created_at > statement_timestamp()-interval '12 hours'
      AND u.is_active
$$;

CREATE FUNCTION vulndesk_auth.touch_session() RETURNS boolean
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH touched AS (
        UPDATE vulndesk_auth.web_session s SET last_seen=clock_timestamp()
        WHERE s.token_digest=current_setting('vulndesk.session_digest',true)
          AND s.last_seen > statement_timestamp()-interval '30 minutes'
          AND s.created_at > statement_timestamp()-interval '12 hours'
          AND EXISTS (SELECT 1 FROM public.app_user u WHERE u.user_id=s.user_id AND u.is_active)
        RETURNING 1
    ) SELECT EXISTS (SELECT 1 FROM touched)
$$;

CREATE FUNCTION vulndesk_auth.logout() RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    DELETE FROM vulndesk_auth.web_session WHERE token_digest=current_setting('vulndesk.session_digest',true)
$$;

CREATE FUNCTION vulndesk_auth.register(p_username text,p_email text,p_name text,p_hash text)
RETURNS integer LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    INSERT INTO public.app_user(username,email,full_name,password_hash)
    VALUES (p_username,p_email,p_name,p_hash) RETURNING user_id
$$;

-- Called only by the trusted backend; holds the row lock through hash verification and result.
CREATE FUNCTION vulndesk_auth.login_record(p_username text)
RETURNS TABLE(user_id integer,password_hash text,is_active boolean,locked boolean)
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT u.user_id,u.password_hash,u.is_active,COALESCE(u.locked_until>clock_timestamp(),false)
    FROM public.app_user u WHERE lower(u.username)=lower(p_username) FOR UPDATE
$$;

CREATE FUNCTION vulndesk_auth.finish_login(p_id integer,p_success boolean,p_digest text)
RETURNS boolean LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE u public.app_user%ROWTYPE; failures integer;
BEGIN
    SELECT * INTO u FROM public.app_user WHERE user_id=p_id FOR UPDATE;
    IF NOT FOUND OR NOT u.is_active OR u.locked_until>clock_timestamp() THEN RETURN false; END IF;
    IF p_success THEN
        UPDATE public.app_user SET failed_logins=0,locked_until=NULL,last_login_at=clock_timestamp()
            WHERE user_id=p_id;
        DELETE FROM vulndesk_auth.web_session
          WHERE user_id=p_id AND (last_seen<=clock_timestamp()-interval '30 minutes'
                               OR created_at<=clock_timestamp()-interval '12 hours');
        INSERT INTO vulndesk_auth.web_session(token_digest,user_id) VALUES(p_digest,p_id);
        RETURN true;
    END IF;
    failures := CASE WHEN u.locked_until IS NOT NULL THEN 1 ELSE LEAST(u.failed_logins+1,5) END;
    UPDATE public.app_user SET failed_logins=failures,
        locked_until=CASE WHEN failures>=5 THEN clock_timestamp()+interval '10 minutes' END
        WHERE user_id=p_id;
    RETURN false;
END;
$$;

CREATE FUNCTION vulndesk_auth.can_read_catalog() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT 1 FROM vulndesk_auth.actor() a WHERE a.role IN ('admin','analyst','viewer'))
$$;
CREATE FUNCTION vulndesk_auth.can_read_team(p_team integer) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT 1 FROM vulndesk_auth.actor() a
        WHERE a.role='admin' OR (a.role IN ('analyst','viewer') AND a.team_id=p_team))
$$;
CREATE FUNCTION vulndesk_auth.can_write_team(p_team integer) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (SELECT 1 FROM vulndesk_auth.actor() a
        WHERE a.role='admin' OR (a.role='analyst' AND a.team_id=p_team))
$$;

-- Serialize changes to admin eligibility; check role again after acquiring the lock.
CREATE FUNCTION vulndesk_auth.require_admin() RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(1447316789::bigint);
    IF NOT EXISTS (SELECT 1 FROM vulndesk_auth.actor() a WHERE a.role='admin') THEN
        RAISE EXCEPTION 'Not authorized' USING ERRCODE='42501';
    END IF;
END;
$$;
CREATE FUNCTION vulndesk_auth.admin_users()
RETURNS TABLE(user_id integer,username text,email text,full_name text,role text,team_id integer,is_active boolean)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM vulndesk_auth.require_admin();
    RETURN QUERY SELECT u.user_id,u.username,u.email,u.full_name,u.role,u.team_id,u.is_active
        FROM public.app_user u ORDER BY u.username,u.user_id;
END;
$$;
CREATE FUNCTION vulndesk_auth.admin_change_user(p_id integer,p_role text,p_team integer,p_active boolean)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE u public.app_user%ROWTYPE;
BEGIN
    PERFORM vulndesk_auth.require_admin();
    SELECT * INTO u FROM public.app_user WHERE user_id=p_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'Unknown user' USING ERRCODE='23503'; END IF;
    IF u.role='admin' AND u.is_active AND (p_role IS DISTINCT FROM 'admin' OR p_active IS DISTINCT FROM true)
      AND NOT EXISTS (SELECT 1 FROM public.app_user WHERE role='admin' AND is_active AND user_id<>p_id) THEN
        RAISE EXCEPTION 'Last active administrator' USING ERRCODE='23514';
    END IF;
    IF EXISTS (SELECT 1 FROM public.ticket WHERE assignee_id=p_id AND status<>'closed')
       AND (p_role IS DISTINCT FROM 'analyst' OR p_active IS DISTINCT FROM true OR p_team IS DISTINCT FROM u.team_id) THEN
        RAISE EXCEPTION 'Reassign active work first' USING ERRCODE='23514';
    END IF;
    UPDATE public.app_user SET role=p_role,team_id=p_team,is_active=p_active WHERE user_id=p_id;
    IF NOT p_active THEN DELETE FROM vulndesk_auth.web_session WHERE user_id=p_id; END IF;
END;
$$;
CREATE FUNCTION vulndesk_auth.admin_delete_user(p_id integer) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE u public.app_user%ROWTYPE;
BEGIN
    PERFORM vulndesk_auth.require_admin();
    SELECT * INTO u FROM public.app_user WHERE user_id=p_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'Unknown user' USING ERRCODE='23503'; END IF;
    IF u.role='admin' AND u.is_active AND NOT EXISTS
       (SELECT 1 FROM public.app_user WHERE role='admin' AND is_active AND user_id<>p_id) THEN
        RAISE EXCEPTION 'Last active administrator' USING ERRCODE='23514';
    END IF;
    DELETE FROM public.app_user WHERE user_id=p_id;
END;
$$;
CREATE FUNCTION vulndesk_auth.admin_create_team(p_name text) RETURNS integer
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE id integer;
BEGIN
    PERFORM vulndesk_auth.require_admin();
    INSERT INTO public.team(name) VALUES(p_name) RETURNING team_id INTO id;
    RETURN id;
END;
$$;
CREATE FUNCTION vulndesk_auth.admin_rename_team(p_id integer,p_name text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM vulndesk_auth.require_admin();
    UPDATE public.team SET name=p_name WHERE team_id=p_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'Unknown team' USING ERRCODE='23503'; END IF;
END;
$$;
CREATE FUNCTION vulndesk_auth.admin_delete_team(p_id integer) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM vulndesk_auth.require_admin();
    DELETE FROM public.team WHERE team_id=p_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'Unknown team' USING ERRCODE='23503'; END IF;
END;
$$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA vulndesk_auth FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vulndesk_auth.actor(), vulndesk_auth.touch_session(),
    vulndesk_auth.logout(), vulndesk_auth.register(text,text,text,text),
    vulndesk_auth.login_record(text), vulndesk_auth.finish_login(integer,boolean,text),
    vulndesk_auth.can_read_catalog(), vulndesk_auth.can_read_team(integer),
    vulndesk_auth.can_write_team(integer), vulndesk_auth.admin_users(),
    vulndesk_auth.admin_change_user(integer,text,integer,boolean),
    vulndesk_auth.admin_delete_user(integer), vulndesk_auth.admin_create_team(text),
    vulndesk_auth.admin_rename_team(integer,text), vulndesk_auth.admin_delete_team(integer)
    TO vulndesk_web;

-- Owners/importers deliberately bypass RLS. Only the non-owner web role is used by Flask.
ALTER TABLE public.app_user ENABLE ROW LEVEL SECURITY; -- No direct grants/policies.
ALTER TABLE public.team ENABLE ROW LEVEL SECURITY;
CREATE POLICY team_read ON public.team FOR SELECT TO vulndesk_web
    USING (vulndesk_auth.can_read_team(team_id));
GRANT SELECT ON public.team TO vulndesk_web;

ALTER TABLE public.asset ENABLE ROW LEVEL SECURITY;
CREATE POLICY asset_read ON public.asset FOR SELECT TO vulndesk_web USING (vulndesk_auth.can_read_team(team_id));
CREATE POLICY asset_insert ON public.asset FOR INSERT TO vulndesk_web WITH CHECK (vulndesk_auth.can_write_team(team_id));
CREATE POLICY asset_update ON public.asset FOR UPDATE TO vulndesk_web
    USING (vulndesk_auth.can_write_team(team_id)) WITH CHECK (vulndesk_auth.can_write_team(team_id));
CREATE POLICY asset_delete ON public.asset FOR DELETE TO vulndesk_web USING (vulndesk_auth.can_write_team(team_id));
GRANT SELECT, DELETE ON public.asset TO vulndesk_web;
GRANT INSERT(team_id,hostname,ip_address,environment,criticality) ON public.asset TO vulndesk_web;
GRANT UPDATE(hostname,ip_address,environment,criticality) ON public.asset TO vulndesk_web;
GRANT USAGE ON SEQUENCE public.asset_asset_id_seq TO vulndesk_web;

ALTER TABLE public.asset_software ENABLE ROW LEVEL SECURITY;
CREATE POLICY software_read ON public.asset_software FOR SELECT TO vulndesk_web
    USING (EXISTS (SELECT 1 FROM public.asset a WHERE a.asset_id=asset_software.asset_id));
CREATE POLICY software_insert ON public.asset_software FOR INSERT TO vulndesk_web
    WITH CHECK (EXISTS (SELECT 1 FROM public.asset a WHERE a.asset_id=asset_software.asset_id AND vulndesk_auth.can_write_team(a.team_id)));
CREATE POLICY software_update ON public.asset_software FOR UPDATE TO vulndesk_web
    USING (EXISTS (SELECT 1 FROM public.asset a WHERE a.asset_id=asset_software.asset_id AND vulndesk_auth.can_write_team(a.team_id)))
    WITH CHECK (EXISTS (SELECT 1 FROM public.asset a WHERE a.asset_id=asset_software.asset_id AND vulndesk_auth.can_write_team(a.team_id)));
CREATE POLICY software_delete ON public.asset_software FOR DELETE TO vulndesk_web
    USING (EXISTS (SELECT 1 FROM public.asset a WHERE a.asset_id=asset_software.asset_id AND vulndesk_auth.can_write_team(a.team_id)));
GRANT SELECT,DELETE ON public.asset_software TO vulndesk_web;
GRANT INSERT(asset_id,product_id,version_text,installed_at) ON public.asset_software TO vulndesk_web;
GRANT UPDATE(product_id,version_text,installed_at) ON public.asset_software TO vulndesk_web;

ALTER TABLE public.finding ENABLE ROW LEVEL SECURITY;
CREATE POLICY finding_read ON public.finding FOR SELECT TO vulndesk_web
    USING (EXISTS (SELECT 1 FROM public.asset a WHERE a.asset_id=finding.asset_id));
ALTER TABLE public.ticket ENABLE ROW LEVEL SECURITY;
CREATE POLICY ticket_read ON public.ticket FOR SELECT TO vulndesk_web
    USING (EXISTS (SELECT 1 FROM public.finding f WHERE f.finding_id=ticket.finding_id));
ALTER TABLE public.ticket_event ENABLE ROW LEVEL SECURITY;
CREATE POLICY event_read ON public.ticket_event FOR SELECT TO vulndesk_web
    USING (EXISTS (SELECT 1 FROM public.ticket t WHERE t.ticket_id=ticket_event.ticket_id));
GRANT SELECT ON public.finding,public.ticket,public.ticket_event TO vulndesk_web;
-- M7 will add narrowly controlled workflow routines, not direct event DML.
ALTER TABLE public.vendor ENABLE ROW LEVEL SECURITY;
CREATE POLICY catalog_read ON public.vendor FOR SELECT TO vulndesk_web USING (vulndesk_auth.can_read_catalog());
GRANT SELECT ON public.vendor TO vulndesk_web;
ALTER TABLE public.product ENABLE ROW LEVEL SECURITY;
CREATE POLICY catalog_read ON public.product FOR SELECT TO vulndesk_web USING (vulndesk_auth.can_read_catalog());
GRANT SELECT ON public.product TO vulndesk_web;
ALTER TABLE public.vulnerability ENABLE ROW LEVEL SECURITY;
CREATE POLICY catalog_read ON public.vulnerability FOR SELECT TO vulndesk_web USING (vulndesk_auth.can_read_catalog());
GRANT SELECT ON public.vulnerability TO vulndesk_web;
ALTER TABLE public.cwe ENABLE ROW LEVEL SECURITY;
CREATE POLICY catalog_read ON public.cwe FOR SELECT TO vulndesk_web USING (vulndesk_auth.can_read_catalog());
GRANT SELECT ON public.cwe TO vulndesk_web;
ALTER TABLE public.vulnerability_cwe ENABLE ROW LEVEL SECURITY;
CREATE POLICY catalog_read ON public.vulnerability_cwe FOR SELECT TO vulndesk_web USING (vulndesk_auth.can_read_catalog());
GRANT SELECT ON public.vulnerability_cwe TO vulndesk_web;
ALTER TABLE public.kev_entry ENABLE ROW LEVEL SECURITY;
CREATE POLICY catalog_read ON public.kev_entry FOR SELECT TO vulndesk_web USING (vulndesk_auth.can_read_catalog());
GRANT SELECT ON public.kev_entry TO vulndesk_web;
ALTER TABLE public.vuln_affected_product ENABLE ROW LEVEL SECURITY;
CREATE POLICY catalog_read ON public.vuln_affected_product FOR SELECT TO vulndesk_web USING (vulndesk_auth.can_read_catalog());
GRANT SELECT ON public.vuln_affected_product TO vulndesk_web;
ALTER TABLE public.epss_score ENABLE ROW LEVEL SECURITY;
CREATE POLICY catalog_read ON public.epss_score FOR SELECT TO vulndesk_web USING (vulndesk_auth.can_read_catalog());
GRANT SELECT ON public.epss_score TO vulndesk_web;
GRANT SELECT ON public.vulnerability_severity,public.latest_epss TO vulndesk_web;
