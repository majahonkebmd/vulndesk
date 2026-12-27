"""M6 form/query validation; no Flask or database dependencies."""
from datetime import date
from ipaddress import ip_address
import re

ENVIRONMENTS = ("prod", "staging", "dev")
SEVERITIES = ("unknown", "none", "low", "medium", "high", "critical")
PAGE_SIZE = 25
MAX_ID = 2147483647


def text(raw, label, limit=200, required=False, strip=True):
    if (not isinstance(raw, str) or len(raw) > limit
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw)):
        raise ValueError(f"Invalid {label} (maximum {limit} characters).")
    value = raw.strip() if strip else raw
    if required and not value.strip():
        raise ValueError(f"{label.capitalize()} is required.")
    return value


def integer(raw, label, minimum=1, maximum=MAX_ID, optional=False):
    if raw == "" and optional:
        return None
    if not isinstance(raw, str) or not re.fullmatch(r"[0-9]{1,10}", raw):
        raise ValueError(f"Invalid {label}.")
    result = int(raw)
    if not minimum <= result <= maximum:
        raise ValueError(f"Invalid {label}.")
    return result


def choice(raw, label, values, optional=False):
    if raw == "" and optional:
        return ""
    if raw not in values:
        raise ValueError(f"Invalid {label}.")
    return raw


def page_number(args):
    return integer(args.get("page", "1"), "page", maximum=100000)


def asset_fields(form):
    hostname = text(form.get("hostname", ""), "hostname", 253, required=True)
    address = text(form.get("ip_address", ""), "IP address", 64)
    if address:
        try:
            if "%" in address or "/" in address:
                raise ValueError
            address = str(ip_address(address))
        except ValueError:
            raise ValueError("Enter a valid IPv4 or IPv6 host address (without a network prefix or zone).") from None
    return (hostname, address or None,
            choice(form.get("environment", ""), "environment", ENVIRONMENTS),
            integer(form.get("criticality", ""), "criticality", maximum=5))


def software_fields(form):
    product = integer(form.get("product_id", ""), "product")
    # Preserve the original version string, including unsupported syntax.
    version = text(form.get("version_text", ""), "version", 256, required=True, strip=False)
    installed = text(form.get("installed_at", ""), "installation date", 10)
    if installed:
        try:
            if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", installed):
                raise ValueError
            installed = date.fromisoformat(installed)
        except ValueError:
            raise ValueError("Enter a real installation date (YYYY-MM-DD).") from None
    return product, version, installed or None


def software_key(values):
    return (integer(values.get("old_product_id", ""), "product"),
            text(values.get("old_version_text", ""), "version", 256, required=True, strip=False))


def asset_filters(args):
    return {"q": text(args.get("q", ""), "search"),
            "environment": choice(args.get("environment", ""), "environment", ENVIRONMENTS, optional=True),
            "criticality": integer(args.get("criticality", ""), "criticality", maximum=5, optional=True),
            "product": text(args.get("product", ""), "product"),
            "team_id": integer(args.get("team_id", ""), "team", optional=True)}


def catalog_filters(args):
    return {"q": text(args.get("q", ""), "search"),
            "severity": choice(args.get("severity", ""), "severity", SEVERITIES, optional=True),
            "kev": choice(args.get("kev", ""), "KEV filter", ("yes", "no"), optional=True),
            "vendor": text(args.get("vendor", ""), "vendor"),
            "product": text(args.get("product", ""), "product")}


def cve_key(raw):
    if not isinstance(raw, str) or not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,32}", raw.upper(), re.ASCII):
        raise ValueError("Invalid CVE identifier.")
    return raw.upper()


def range_label(lower, lower_inclusive, upper, upper_inclusive):
    def version(parts):
        return ".".join(str(p) for p in parts)
    if lower is not None and upper is not None and lower == upper and lower_inclusive and upper_inclusive:
        return "Exactly " + version(lower)
    pieces = []
    if lower is not None:
        pieces.append(("≥ " if lower_inclusive else "> ") + version(lower))
    if upper is not None:
        pieces.append(("≤ " if upper_inclusive else "< ") + version(upper))
    return " and ".join(pieces) if pieces else "All versions (explicit supported criterion)"
