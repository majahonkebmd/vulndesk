-- Operational identity tables. Restricted roles and RLS are deferred to M5.

CREATE TABLE public.team (
    team_id integer GENERATED ALWAYS AS IDENTITY NOT NULL,
    name text NOT NULL,
    PRIMARY KEY (team_id),
    CONSTRAINT team_identity_positive CHECK (team_id > 0),
    CONSTRAINT team_name_present CHECK (name = btrim(name) AND name ~ '[^[:space:]]')
);

CREATE TABLE public.app_user (
    user_id integer GENERATED ALWAYS AS IDENTITY NOT NULL,
    username text NOT NULL,
    email text,
    full_name text,
    password_hash text NOT NULL,
    team_id integer,
    role text DEFAULT 'pending' NOT NULL,
    is_active boolean DEFAULT true NOT NULL,
    failed_logins smallint DEFAULT 0 NOT NULL,
    locked_until timestamptz,
    last_login_at timestamptz,
    created_at timestamptz DEFAULT now() NOT NULL,
    PRIMARY KEY (user_id),
    FOREIGN KEY (team_id) REFERENCES public.team (team_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT app_user_identity_positive CHECK (user_id > 0),
    CONSTRAINT username_format CHECK (username COLLATE "C" ~ '^[A-Za-z0-9_]{3,30}$' AND username !~ '[[:space:]]'),
    CONSTRAINT email_format CHECK (email IS NULL OR (email = btrim(email) AND email COLLATE "C" ~ '^[^[:space:]@]+@[^[:space:]@]+$')),
    CONSTRAINT password_hash_present CHECK (password_hash COLLATE "C" ~ '^[$]argon2id[$]v=19[$]m=[1-9][0-9]*,t=[1-9][0-9]*,p=[1-9][0-9]*[$][A-Za-z0-9+/]+[$][A-Za-z0-9+/]+$'
            AND password_hash !~ '[[:space:]]'),
    CONSTRAINT role_domain CHECK (role IN ('pending','viewer','analyst','admin')),
    CONSTRAINT role_team_membership CHECK ((role IN ('viewer','analyst')) = (team_id IS NOT NULL)),
    CONSTRAINT failed_logins_domain CHECK (failed_logins >= 0)
);
