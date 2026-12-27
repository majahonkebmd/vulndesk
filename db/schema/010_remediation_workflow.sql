-- M7: controlled workflow operations. Existing tables, RLS and grants remain intact.
-- One coarse transaction lock shared with M5 admin eligibility changes and inventory
-- writes. This prevents an inventory change racing a refresh/closure and makes claim
-- and eligibility checks atomic; optimize the coarse granularity only after M9 evidence.
CREATE SCHEMA vulndesk_workflow;
REVOKE ALL ON SCHEMA vulndesk_workflow FROM PUBLIC;
GRANT USAGE ON SCHEMA vulndesk_workflow TO vulndesk_web;

CREATE FUNCTION vulndesk_workflow.lock_inventory_write() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(1447316789::bigint);
    RETURN NULL;
END;
$$;
CREATE TRIGGER asset_workflow_serialization
BEFORE INSERT OR UPDATE OR DELETE ON public.asset
FOR EACH STATEMENT EXECUTE FUNCTION vulndesk_workflow.lock_inventory_write();
CREATE TRIGGER software_workflow_serialization
BEFORE INSERT OR UPDATE OR DELETE ON public.asset_software
FOR EACH STATEMENT EXECUTE FUNCTION vulndesk_workflow.lock_inventory_write();

-- Internal helpers are not granted to the web role. Check identity only AFTER waiting
-- for the same lock used by admin_change_user/admin_delete_user.
CREATE FUNCTION vulndesk_workflow.lock_actor()
RETURNS TABLE(user_id integer,role text,team_id integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'Use read committed workflow transaction' USING ERRCODE='40001';
    END IF;
    PERFORM pg_advisory_xact_lock(1447316789::bigint);
    RETURN QUERY SELECT a.user_id,a.role,a.team_id
        FROM vulndesk_auth.actor() a JOIN public.app_user u ON u.user_id=a.user_id
        WHERE a.role IN ('admin','analyst') AND u.is_active
        FOR KEY SHARE OF u;
    IF NOT FOUND THEN RAISE EXCEPTION 'Not authorized' USING ERRCODE='42501'; END IF;
END;
$$;

CREATE FUNCTION vulndesk_workflow.assert_team(p_role text,p_actor_team integer,p_target integer)
RETURNS void LANGUAGE plpgsql STABLE SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF p_target IS NULL OR (p_role IS DISTINCT FROM 'admin' AND p_actor_team IS DISTINCT FROM p_target)
       OR NOT EXISTS (SELECT 1 FROM public.team WHERE team_id=p_target) THEN
        RAISE EXCEPTION 'Not authorized' USING ERRCODE='42501';
    END IF;
END;
$$;

-- Trusted query helper used only inside controlled refresh/closure routines.
CREATE FUNCTION vulndesk_workflow.team_matches(p_team integer)
RETURNS TABLE(asset_id integer,cve_id text)
LANGUAGE sql STABLE SET search_path = pg_catalog, pg_temp AS $$
    SELECT DISTINCT a.asset_id,ap.cve_id
    FROM public.asset a
    JOIN public.asset_software s ON s.asset_id=a.asset_id
    JOIN public.vuln_affected_product ap ON ap.product_id=s.product_id
    WHERE a.team_id=p_team AND s.version_norm IS NOT NULL
      AND public.version_matches(s.version_norm,ap.ver_from,ap.from_inclusive,ap.ver_until,ap.until_inclusive)
$$;

CREATE FUNCTION vulndesk_workflow.refresh_team(p_team integer)
RETURNS TABLE(matched bigint,nonmatching_history bigint,unsupported_software bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE acting record; checked_at timestamptz;
BEGIN
    SELECT * INTO acting FROM vulndesk_workflow.lock_actor();
    PERFORM vulndesk_workflow.assert_team(acting.role,acting.team_id,p_team);
    PERFORM 1 FROM public.team WHERE team_id=p_team FOR KEY SHARE;
    checked_at := clock_timestamp();

    INSERT INTO public.finding AS existing(asset_id,cve_id,status,current_match,first_seen,last_seen,last_checked_at)
        SELECT m.asset_id,m.cve_id,'open',true,checked_at,checked_at,checked_at
        FROM vulndesk_workflow.team_matches(p_team) m
    ON CONFLICT (asset_id,cve_id) DO UPDATE SET
        status=CASE WHEN NOT existing.current_match AND existing.status IN ('fixed','accepted_risk')
                    THEN 'open' ELSE existing.status END,
        current_match=true,
        last_seen=GREATEST(existing.last_seen,checked_at),
        last_checked_at=GREATEST(existing.last_checked_at,checked_at);
    GET DIAGNOSTICS matched=ROW_COUNT;

    WITH matches AS MATERIALIZED (SELECT * FROM vulndesk_workflow.team_matches(p_team))
    UPDATE public.finding f SET current_match=false,last_checked_at=GREATEST(f.last_checked_at,checked_at)
    FROM public.asset a
    WHERE a.asset_id=f.asset_id AND a.team_id=p_team
      AND NOT EXISTS (SELECT 1 FROM matches m WHERE m.asset_id=f.asset_id AND m.cve_id=f.cve_id);
    GET DIAGNOSTICS nonmatching_history=ROW_COUNT;

    SELECT count(*) INTO unsupported_software FROM public.asset_software s
        JOIN public.asset a ON a.asset_id=s.asset_id
        WHERE a.team_id=p_team AND s.version_norm IS NULL;
    RETURN NEXT;
END;
$$;

CREATE FUNCTION vulndesk_workflow.create_ticket(p_finding bigint,p_priority integer)
RETURNS bigint LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE acting record; f public.finding%ROWTYPE; target_team integer; new_id bigint;
        action_at timestamptz; sla integer;
BEGIN
    SELECT * INTO acting FROM vulndesk_workflow.lock_actor();
    SELECT * INTO f FROM public.finding WHERE finding_id=p_finding;
    IF NOT FOUND THEN RAISE EXCEPTION 'Not authorized' USING ERRCODE='42501'; END IF;
    SELECT team_id INTO target_team FROM public.asset WHERE asset_id=f.asset_id;
    PERFORM vulndesk_workflow.assert_team(acting.role,acting.team_id,target_team);
    PERFORM 1 FROM public.team WHERE team_id=target_team FOR KEY SHARE;
    PERFORM 1 FROM public.asset WHERE asset_id=f.asset_id FOR KEY SHARE;
    SELECT * INTO f FROM public.finding WHERE finding_id=p_finding FOR UPDATE;
    IF f.status IS DISTINCT FROM 'open' THEN
        RAISE EXCEPTION 'Finding is not open' USING ERRCODE='VD001';
    END IF;
    IF EXISTS (SELECT 1 FROM public.ticket WHERE finding_id=p_finding AND status<>'closed') THEN
        RAISE EXCEPTION 'Active ticket exists' USING ERRCODE='23505';
    END IF;
    sla := CASE p_priority WHEN 1 THEN 7 WHEN 2 THEN 14 WHEN 3 THEN 30 WHEN 4 THEN 90 END;
    IF sla IS NULL THEN RAISE EXCEPTION 'Invalid priority' USING ERRCODE='VD004'; END IF;
    action_at := clock_timestamp();
    INSERT INTO public.ticket(finding_id,created_by,priority,status,due_date,created_at)
        VALUES(p_finding,acting.user_id,p_priority,'open',(action_at AT TIME ZONE 'UTC')::date+sla,action_at)
        RETURNING ticket_id INTO new_id;
    INSERT INTO public.ticket_event(ticket_id,actor_id,event_type,new_status,created_at)
        VALUES(new_id,acting.user_id,'created','open',action_at);
    RETURN new_id;
END;
$$;

CREATE FUNCTION vulndesk_workflow.move_ticket(p_ticket bigint,p_action text,p_assignee integer,
                                                p_note text,p_resolution text)
RETURNS void LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE acting record; t public.ticket%ROWTYPE; f public.finding%ROWTYPE;
    target_team integer; new_assignee integer; next_status text; kind text;
    old_assignee integer; note_text text; action_at timestamptz;
BEGIN
    SELECT * INTO acting FROM vulndesk_workflow.lock_actor();
    SELECT * INTO t FROM public.ticket WHERE ticket_id=p_ticket;
    IF NOT FOUND THEN RAISE EXCEPTION 'Not authorized' USING ERRCODE='42501'; END IF;
    SELECT * INTO f FROM public.finding WHERE finding_id=t.finding_id;
    SELECT team_id INTO target_team FROM public.asset WHERE asset_id=f.asset_id;
    PERFORM vulndesk_workflow.assert_team(acting.role,acting.team_id,target_team);

    IF p_action IS NULL OR p_action NOT IN ('claim','assign','reassign','start','resolve','return','close','comment')
       OR (p_assignee IS NOT NULL AND p_action NOT IN ('assign','reassign'))
       OR (p_resolution IS NOT NULL AND p_action<>'close') THEN
        RAISE EXCEPTION 'Invalid action' USING ERRCODE='VD004';
    END IF;
    note_text := NULLIF(btrim(p_note),'');
    IF note_text IS NOT NULL AND (length(note_text)>2000 OR note_text !~ '[^[:space:]]') THEN
        RAISE EXCEPTION 'Invalid note' USING ERRCODE='VD004';
    END IF;
    IF p_action IN ('resolve','return','close','comment') AND note_text IS NULL THEN
        RAISE EXCEPTION 'Review or comment required' USING ERRCODE='VD004';
    END IF;
    -- Acquire relevant user locks before team/asset/finding/ticket rows.
    IF p_action IN ('assign','reassign') THEN
        IF acting.role<>'admin' THEN RAISE EXCEPTION 'Not authorized' USING ERRCODE='42501'; END IF;
        PERFORM 1 FROM public.app_user u WHERE u.user_id=p_assignee
          AND u.role='analyst' AND u.is_active AND u.team_id=target_team FOR KEY SHARE;
        IF NOT FOUND THEN RAISE EXCEPTION 'Ineligible assignee' USING ERRCODE='VD003'; END IF;
        new_assignee := p_assignee;
    ELSE
        new_assignee := acting.user_id;
    END IF;
    PERFORM 1 FROM public.team WHERE team_id=target_team FOR KEY SHARE;
    PERFORM 1 FROM public.asset WHERE asset_id=f.asset_id FOR KEY SHARE;
    SELECT * INTO f FROM public.finding WHERE finding_id=t.finding_id FOR UPDATE;
    SELECT * INTO t FROM public.ticket WHERE ticket_id=p_ticket FOR UPDATE;
    action_at := GREATEST(clock_timestamp(),t.created_at,
        (SELECT max(e.created_at) FROM public.ticket_event e WHERE e.ticket_id=p_ticket));

    IF p_action='comment' THEN
        INSERT INTO public.ticket_event(ticket_id,actor_id,event_type,note,created_at)
            VALUES(p_ticket,acting.user_id,'comment',note_text,action_at);
        RETURN;
    ELSIF p_action IN ('claim','assign') THEN
        IF p_action='claim' AND acting.role<>'analyst' THEN
            RAISE EXCEPTION 'Only analysts claim' USING ERRCODE='42501';
        END IF;
        IF t.status<>'open' OR t.assignee_id IS NOT NULL THEN
            RAISE EXCEPTION 'Ticket already claimed' USING ERRCODE='VD001';
        END IF;
        UPDATE public.ticket SET status='claimed',assignee_id=new_assignee WHERE ticket_id=p_ticket;
        UPDATE public.finding SET status='in_progress' WHERE finding_id=f.finding_id;
        INSERT INTO public.ticket_event(ticket_id,actor_id,event_type,old_status,new_status,new_assignee_id,note,created_at)
            VALUES(p_ticket,acting.user_id,'claimed','open','claimed',new_assignee,note_text,action_at);
        RETURN;
    ELSIF p_action='reassign' THEN
        IF t.status NOT IN ('claimed','in_progress','resolved') OR t.assignee_id IS NOT DISTINCT FROM new_assignee THEN
            RAISE EXCEPTION 'Invalid reassignment' USING ERRCODE='VD001';
        END IF;
        old_assignee := t.assignee_id;
        UPDATE public.ticket SET assignee_id=new_assignee WHERE ticket_id=p_ticket;
        INSERT INTO public.ticket_event(ticket_id,actor_id,event_type,old_assignee_id,new_assignee_id,note,created_at)
            VALUES(p_ticket,acting.user_id,'reassigned',old_assignee,new_assignee,note_text,action_at);
        RETURN;
    END IF;

    IF acting.role<>'admin' AND t.assignee_id IS DISTINCT FROM acting.user_id THEN
        RAISE EXCEPTION 'Not authorized' USING ERRCODE='42501';
    END IF;
    next_status := CASE p_action
        WHEN 'start' THEN CASE WHEN t.status='claimed' THEN 'in_progress' END
        WHEN 'resolve' THEN CASE WHEN t.status='in_progress' THEN 'resolved' END
        WHEN 'return' THEN CASE WHEN t.status='resolved' THEN 'in_progress' END
        WHEN 'close' THEN CASE WHEN t.status='resolved' THEN 'closed' END END;
    IF next_status IS NULL THEN RAISE EXCEPTION 'Invalid transition' USING ERRCODE='VD001'; END IF;
    IF p_action='close' THEN
        IF p_resolution IS NULL OR p_resolution NOT IN ('fixed','accepted_risk') THEN
            RAISE EXCEPTION 'Resolution required' USING ERRCODE='VD004';
        END IF;
        IF p_resolution='accepted_risk' AND acting.role<>'admin' THEN
            RAISE EXCEPTION 'Admin decision required' USING ERRCODE='42501';
        END IF;
        -- Require a recorded no-match and a fresh check against current inventory.
        -- The common lock excludes software changes until this operation commits.
        IF p_resolution='fixed' AND (f.current_match OR EXISTS (
            SELECT 1 FROM public.asset_software s JOIN public.vuln_affected_product ap ON ap.product_id=s.product_id
            WHERE s.asset_id=f.asset_id AND ap.cve_id=f.cve_id AND s.version_norm IS NOT NULL
              AND public.version_matches(s.version_norm,ap.ver_from,ap.from_inclusive,ap.ver_until,ap.until_inclusive)
        )) THEN RAISE EXCEPTION 'Supported match remains' USING ERRCODE='VD002'; END IF;
        UPDATE public.ticket SET status='closed',resolution=p_resolution,closed_at=action_at WHERE ticket_id=p_ticket;
        UPDATE public.finding SET status=p_resolution WHERE finding_id=f.finding_id;
    ELSE
        UPDATE public.ticket SET status=next_status WHERE ticket_id=p_ticket;
        UPDATE public.finding SET status='in_progress' WHERE finding_id=f.finding_id;
    END IF;
    INSERT INTO public.ticket_event(ticket_id,actor_id,event_type,old_status,new_status,note,created_at)
        VALUES(p_ticket,acting.user_id,'status_changed',t.status,next_status,note_text,action_at);
END;
$$;

-- Read-only safe usernames scoped to a visible ticket's actual participants.
CREATE FUNCTION vulndesk_workflow.ticket_people(p_ticket bigint)
RETURNS TABLE(user_id integer,username text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    WITH allowed AS (
        SELECT t.ticket_id,t.created_by,t.assignee_id FROM public.ticket t
        JOIN public.finding f ON f.finding_id=t.finding_id
        JOIN public.asset a ON a.asset_id=f.asset_id
        WHERE t.ticket_id=p_ticket AND vulndesk_auth.can_read_team(a.team_id)
    ), ids AS (
        SELECT created_by AS id FROM allowed UNION SELECT assignee_id FROM allowed
        UNION SELECT e.actor_id FROM public.ticket_event e JOIN allowed t ON t.ticket_id=e.ticket_id
        UNION SELECT e.old_assignee_id FROM public.ticket_event e JOIN allowed t ON t.ticket_id=e.ticket_id
        UNION SELECT e.new_assignee_id FROM public.ticket_event e JOIN allowed t ON t.ticket_id=e.ticket_id
    )
    SELECT u.user_id,u.username FROM public.app_user u JOIN ids ON ids.id=u.user_id ORDER BY u.user_id
$$;

CREATE FUNCTION vulndesk_workflow.eligible_analysts(p_team integer)
RETURNS TABLE(user_id integer,username text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT u.user_id,u.username FROM public.app_user u
    WHERE u.team_id=p_team AND u.role='analyst' AND u.is_active
      AND EXISTS (SELECT 1 FROM vulndesk_auth.actor() a WHERE a.role='admin')
    ORDER BY u.username,u.user_id
$$;

REVOKE ALL ON ALL FUNCTIONS IN SCHEMA vulndesk_workflow FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vulndesk_workflow.refresh_team(integer),
    vulndesk_workflow.create_ticket(bigint,integer),
    vulndesk_workflow.move_ticket(bigint,text,integer,text,text),
    vulndesk_workflow.ticket_people(bigint),vulndesk_workflow.eligible_analysts(integer)
    TO vulndesk_web;

-- One row per finding. Read-only security-invoker view inherits M5 RLS.
CREATE VIEW public.finding_risk WITH (security_invoker=true) AS
SELECT f.finding_id,f.asset_id,f.cve_id,f.status,f.current_match,f.first_seen,f.last_seen,f.last_checked_at,
       a.team_id,a.hostname,a.criticality,t.name AS team_name,v.cvss_score,v.severity,
       k.cve_id IS NOT NULL AS in_kev,e.epss,e.score_date,
       active.ticket_id AS active_ticket_id
FROM public.finding f
JOIN public.asset a ON a.asset_id=f.asset_id
JOIN public.team t ON t.team_id=a.team_id
JOIN public.vulnerability_severity v ON v.cve_id=f.cve_id
LEFT JOIN public.kev_entry k ON k.cve_id=f.cve_id
LEFT JOIN public.latest_epss e ON e.cve_id=f.cve_id
LEFT JOIN public.ticket active ON active.finding_id=f.finding_id AND active.status<>'closed';
GRANT SELECT ON public.finding_risk TO vulndesk_web;
