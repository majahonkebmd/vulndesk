-- M3 foundational functions. Explicit migrations, not automatic app startup.
-- Fixed domains: nonnegative ASCII decimal components, at most eight, 15 digits each.
CREATE FUNCTION public.parse_version(raw text) RETURNS bigint[]
LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog
AS $$
DECLARE
    parts bigint[];
    n integer;
BEGIN
    IF raw COLLATE "C" !~ '^[0-9]{1,15}([.][0-9]{1,15}){0,7}$'
       OR raw COLLATE "C" ~ '[^0-9.]' THEN
        RETURN NULL;
    END IF;
    parts := string_to_array(raw, '.')::bigint[];
    n := cardinality(parts);
    WHILE n > 1 AND parts[n] = 0 LOOP
        n := n - 1;
    END LOOP;
    RETURN parts[1:n];
END;
$$;

CREATE FUNCTION public.is_canonical_version(parts bigint[]) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog
AS $$
DECLARE
    part bigint;
    n integer := cardinality(parts);
BEGIN
    IF n < 1 OR n > 8 OR array_ndims(parts) IS DISTINCT FROM 1
       OR array_lower(parts, 1) IS DISTINCT FROM 1 THEN
        RETURN false;
    END IF;
    FOREACH part IN ARRAY parts LOOP
        IF part IS NULL OR part < 0 OR part > 999999999999999 THEN
            RETURN false;
        END IF;
    END LOOP;
    RETURN n = 1 OR parts[n] <> 0;
END;
$$;

-- Use only on already-validated affected criteria, after joining the same product.
-- Both NULL bounds are an explicitly approved all-versions criterion (M4 importer).
CREATE FUNCTION public.version_matches(v bigint[], lower_v bigint[], lower_inc boolean,
                                       upper_v bigint[], upper_inc boolean) RETURNS boolean
LANGUAGE sql IMMUTABLE PARALLEL SAFE
SET search_path = pg_catalog
AS $$
    SELECT COALESCE(
        public.is_canonical_version(v)
        AND (lower_v IS NULL) = (lower_inc IS NULL)
        AND (upper_v IS NULL) = (upper_inc IS NULL)
        AND (lower_v IS NULL OR public.is_canonical_version(lower_v))
        AND (upper_v IS NULL OR public.is_canonical_version(upper_v))
        AND (lower_v IS NULL OR v > lower_v OR (lower_inc AND v = lower_v))
        AND (upper_v IS NULL OR v < upper_v OR (upper_inc AND v = upper_v)),
        false
    );
$$;

CREATE TABLE public.vendor (
    vendor_id integer GENERATED ALWAYS AS IDENTITY NOT NULL,
    name text NOT NULL,
    PRIMARY KEY (vendor_id),
    CONSTRAINT vendor_identity_positive CHECK (vendor_id > 0),
    CONSTRAINT vendor_name_present CHECK (name = btrim(name) AND name ~ '[^[:space:]]')
);

CREATE TABLE public.product (
    product_id integer GENERATED ALWAYS AS IDENTITY NOT NULL,
    vendor_id integer NOT NULL,
    name text NOT NULL,
    PRIMARY KEY (product_id),
    FOREIGN KEY (vendor_id) REFERENCES public.vendor (vendor_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
    CONSTRAINT product_identity_positive CHECK (product_id > 0),
    CONSTRAINT product_name_present CHECK (name = btrim(name) AND name ~ '[^[:space:]]')
);
