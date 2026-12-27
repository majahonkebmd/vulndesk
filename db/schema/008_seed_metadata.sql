-- One coherent imported catalog per database. Never silently merge snapshots.
-- Separate technical metadata; original 15 public relations stay unchanged.
CREATE TABLE vulndesk_meta.seed_import (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    bundle_sha256 text NOT NULL CHECK (bundle_sha256 ~ '^[0-9a-f]{64}$'),
    manifest_sha256 text NOT NULL CHECK (manifest_sha256 ~ '^[0-9a-f]{64}$'),
    kind text NOT NULL CHECK (kind IN ('public','synthetic')),
    manifest jsonb NOT NULL,
    imported_at timestamptz NOT NULL DEFAULT now(),
    demo_loaded boolean NOT NULL DEFAULT false,
    demo_summary jsonb,
    CHECK (demo_loaded = (demo_summary IS NOT NULL))
);
