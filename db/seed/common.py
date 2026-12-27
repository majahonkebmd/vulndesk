"""Shared snapshot format and validation primitives; standard library only."""
from decimal import Decimal, InvalidOperation
from datetime import date, datetime, timezone
import hashlib
import json
from pathlib import Path
import re

FORMAT = 1
TABLES = ("vendor", "product", "vulnerability", "cwe", "vulnerability_cwe",
          "kev_entry", "vuln_affected_product", "epss_score")
CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.ASCII)
NAME_RE = re.compile(r"[A-Za-z0-9_.-]+", re.ASCII)
VERSION_RE = re.compile(r"[0-9]{1,15}(?:\.[0-9]{1,15}){0,7}", re.ASCII)


class DataError(ValueError):
    """Invalid source content or incompatible snapshot."""


def json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                       allow_nan=False) + "\n").encode("utf-8")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def write_json(path, value):
    Path(path).write_bytes(json_bytes(value))


def cve_id(value):
    if not isinstance(value, str) or not CVE_RE.fullmatch(value):
        raise DataError("invalid_cve_id")
    return value


def timestamp(value):
    if not isinstance(value, str) or "T" not in value:
        raise DataError("invalid_timestamp")
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        # NVD timestamps without an explicit offset are UTC.
        return dt.replace(tzinfo=dt.tzinfo or timezone.utc).astimezone(timezone.utc).isoformat()
    except (ValueError, OverflowError):
        raise DataError("invalid_timestamp") from None


def calendar_date(value):
    try:
        if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
            raise ValueError
        return date.fromisoformat(value).isoformat()
    except ValueError:
        raise DataError("invalid_date") from None


def number(value, maximum, *, score=False):
    try:
        if isinstance(value, bool) or len(str(value)) > 64:
            raise ValueError
        d = Decimal(str(value))
        if not d.is_finite() or not 0 <= d <= maximum or abs(d.as_tuple().exponent) > 64:
            raise ValueError
        if score:
            if d.quantize(Decimal("0.1")) != d:
                raise ValueError
            return format(d, ".1f")
        return format(d, "f")
    except (ValueError, TypeError, InvalidOperation):
        raise DataError("invalid_score") from None


def normalize_version(raw):
    if not isinstance(raw, str) or not VERSION_RE.fullmatch(raw):
        return None
    parts = [int(value) for value in raw.split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def canonical_vector(vector):
    return (isinstance(vector, list) and 1 <= len(vector) <= 8
            and all(type(n) is int and 0 <= n <= 999999999999999 for n in vector)
            and (len(vector) == 1 or vector[-1] != 0))


def valid_range(lo, li, hi, ui):
    for vec, inc in ((lo, li), (hi, ui)):
        if vec is None:
            if inc is not None:
                return False
        elif type(inc) is not bool or not canonical_vector(vec):
            return False
    return lo is None or hi is None or lo < hi or (lo == hi and li and ui)


def matches(version, row):
    v = normalize_version(version)
    if v is None:
        return False
    lo, hi = row["ver_from"], row["ver_until"]
    return ((lo is None or v > tuple(lo) or (row["from_inclusive"] and v == tuple(lo)))
            and (hi is None or v < tuple(hi) or (row["until_inclusive"] and v == tuple(hi))))


def counts(tables):
    return {name: len(tables[name]) for name in TABLES}
