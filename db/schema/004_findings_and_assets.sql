-- Operational tables. Cross-row authorization and workflow enforcement are deferred.

CREATE TABLE public.asset (
    asset_id integer GENERATED ALWAYS AS IDENTITY NOT NULL,
    team_id integer NOT NULL,
    hostname text NOT NULL,
    ip_address inet,
    environment text NOT NULL,
    criticality smallint NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    PRIMARY KEY (asset_id),
    FOREIGN KEY (team_id) REFERENCES public.team (team_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT asset_identity_positive CHECK (asset_id > 0),
    CONSTRAINT hostname_present CHECK (hostname = btrim(hostname) AND hostname ~ '[^[:space:]]'),
    CONSTRAINT ip_host_address CHECK (ip_address IS NULL OR masklen(ip_address) = CASE family(ip_address) WHEN 4 THEN 32 ELSE 128 END),
    CONSTRAINT asset_environment CHECK (environment IN ('prod','staging','dev')),
    CONSTRAINT asset_criticality CHECK (criticality BETWEEN 1 AND 5)
);

CREATE TABLE public.asset_software (
    asset_id integer NOT NULL,
    product_id integer NOT NULL,
    version_text text NOT NULL,
    installed_at date,
    version_norm bigint[] GENERATED ALWAYS AS (public.parse_version(version_text)) STORED,
    PRIMARY KEY (asset_id, product_id, version_text),
    FOREIGN KEY (asset_id) REFERENCES public.asset (asset_id) ON UPDATE RESTRICT ON DELETE CASCADE,
    FOREIGN KEY (product_id) REFERENCES public.product (product_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT software_version_present CHECK (version_text ~ '[^[:space:]]')
);

CREATE TABLE public.finding (
    finding_id bigint GENERATED ALWAYS AS IDENTITY NOT NULL,
    asset_id integer NOT NULL,
    cve_id text NOT NULL,
    status text DEFAULT 'open' NOT NULL,
    current_match boolean NOT NULL,
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    last_checked_at timestamptz NOT NULL,
    PRIMARY KEY (finding_id),
    FOREIGN KEY (asset_id) REFERENCES public.asset (asset_id) ON UPDATE RESTRICT ON DELETE CASCADE,
    FOREIGN KEY (cve_id) REFERENCES public.vulnerability (cve_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT finding_identity_positive CHECK (finding_id > 0),
    CONSTRAINT finding_status CHECK (status IN ('open','in_progress','fixed','accepted_risk')),
    CONSTRAINT finding_time_order CHECK (first_seen <= last_seen AND last_seen <= last_checked_at)
);

CREATE TABLE public.ticket (
    ticket_id bigint GENERATED ALWAYS AS IDENTITY NOT NULL,
    finding_id bigint NOT NULL,
    created_by integer NOT NULL,
    assignee_id integer,
    priority smallint NOT NULL,
    status text DEFAULT 'open' NOT NULL,
    due_date date NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    closed_at timestamptz,
    resolution text,
    PRIMARY KEY (ticket_id),
    FOREIGN KEY (finding_id) REFERENCES public.finding (finding_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    FOREIGN KEY (created_by) REFERENCES public.app_user (user_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    FOREIGN KEY (assignee_id) REFERENCES public.app_user (user_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT ticket_identity_positive CHECK (ticket_id > 0),
    CONSTRAINT ticket_priority CHECK (priority BETWEEN 1 AND 4),
    CONSTRAINT ticket_status CHECK (status IN ('open','claimed','in_progress','resolved','closed')),
    CONSTRAINT ticket_assignee_state CHECK ((status = 'open') = (assignee_id IS NULL)),
    CONSTRAINT ticket_closed_time CHECK ((status = 'closed') = (closed_at IS NOT NULL)),
    CONSTRAINT ticket_closed_resolution CHECK ((status = 'closed') = (resolution IS NOT NULL) AND (resolution IS NULL OR resolution IN ('fixed','accepted_risk'))),
    CONSTRAINT ticket_time_order CHECK (closed_at IS NULL OR closed_at >= created_at),
    CONSTRAINT ticket_due_date CHECK (due_date >= (created_at AT TIME ZONE 'UTC')::date)
);

CREATE TABLE public.ticket_event (
    event_id bigint GENERATED ALWAYS AS IDENTITY NOT NULL,
    ticket_id bigint NOT NULL,
    actor_id integer,
    event_type text NOT NULL,
    old_status text,
    new_status text,
    old_assignee_id integer,
    new_assignee_id integer,
    note text,
    created_at timestamptz DEFAULT now() NOT NULL,
    PRIMARY KEY (event_id),
    FOREIGN KEY (ticket_id) REFERENCES public.ticket (ticket_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    FOREIGN KEY (actor_id) REFERENCES public.app_user (user_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    FOREIGN KEY (old_assignee_id) REFERENCES public.app_user (user_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    FOREIGN KEY (new_assignee_id) REFERENCES public.app_user (user_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT ticket_event_identity_positive CHECK (event_id > 0),
    CONSTRAINT event_type CHECK (event_type IN ('created','claimed','status_changed','reassigned','comment')),
    CONSTRAINT event_old_new_status CHECK ((old_status IS NULL OR old_status IN ('open','claimed','in_progress','resolved','closed')) AND (new_status IS NULL OR new_status IN ('open','claimed','in_progress','resolved','closed'))),
    CONSTRAINT event_note CHECK (note IS NULL OR note ~ '[^[:space:]]'),
    CONSTRAINT event_payload_shape CHECK (COALESCE(CASE event_type
            WHEN 'created' THEN old_status IS NULL AND new_status = 'open'
                AND old_assignee_id IS NULL AND new_assignee_id IS NULL
            WHEN 'claimed' THEN old_status = 'open' AND new_status = 'claimed'
                AND old_assignee_id IS NULL AND new_assignee_id IS NOT NULL
            WHEN 'status_changed' THEN
                ((old_status = 'claimed' AND new_status = 'in_progress')
                 OR (old_status = 'in_progress' AND new_status = 'resolved')
                 OR (old_status = 'resolved' AND new_status IN ('in_progress','closed')))
                AND old_assignee_id IS NULL AND new_assignee_id IS NULL
                AND ((old_status <> 'resolved' AND new_status <> 'resolved') OR note IS NOT NULL)
            WHEN 'reassigned' THEN old_status IS NULL AND new_status IS NULL
                AND old_assignee_id IS NOT NULL AND new_assignee_id IS NOT NULL
                AND old_assignee_id <> new_assignee_id
            WHEN 'comment' THEN old_status IS NULL AND new_status IS NULL
                AND old_assignee_id IS NULL AND new_assignee_id IS NULL AND note IS NOT NULL
            ELSE false
        END, false))
);
