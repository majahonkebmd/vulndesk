"""Deterministic fictional inventory; no credentials or live hosts are included."""
from .common import DataError, matches, normalize_version

TEAMS = ("VulnDesk Demo Blue", "VulnDesk Demo Green")
USERS = (
    ("demo_admin", None, "admin"), ("demo_pending", None, "pending"),
    ("demo_blue_analyst", TEAMS[0], "analyst"), ("demo_blue_viewer", TEAMS[0], "viewer"),
    ("demo_green_analyst", TEAMS[1], "analyst"), ("demo_green_viewer", TEAMS[1], "viewer"),
)


def version_text(v):
    return ".".join(map(str,v))


def candidates(row):
    result = [(0,), (1,), (2,), (3,), (999999999999999,)*8]
    for edge in (row["ver_from"],row["ver_until"]):
        if edge is None:
            continue
        e = tuple(edge)
        result.append(e)
        if len(e)<8:
            result.append(e+(1,))
        if e[-1]<999999999999999:
            result.append(e[:-1]+(e[-1]+1,))
        if e[-1]>0:
            result.append(e[:-1]+(e[-1]-1,))
    return sorted({version_text(v) for v in result},key=lambda s:normalize_version(s))


def make_demo(tables):
    """Pick a supported pair with a provable nonmatch for that same CVE/product."""
    rows=tables["vuln_affected_product"]
    groups={}
    for row in rows:
        groups.setdefault((row["cve_id"],row["vendor"],row["product"]),[]).append(row)
    for (cve,vendor,product),ranges in sorted(groups.items()):
        options=sorted({v for r in ranges for v in candidates(r)},key=normalize_version)
        positive=next((v for v in options if any(matches(v,r) for r in ranges)),None)
        negative=next((v for v in options if not any(matches(v,r) for r in ranges)),None)
        if positive is not None and negative is not None:
            break
    else:
        raise DataError("No supported match/nonmatch pair for same CVE/product; choose a broader sample.")
    assets=[]
    for idx,team in enumerate(TEAMS):
        label=("blue","green")[idx]
        for suffix,version,expected in (("match",positive,True),("nonmatch",negative,False),
                                         ("unsupported","demo-build-unsupported",False)):
            assets.append(dict(team=team,hostname=f"demo-{label}-{suffix}.example.test",
                               environment="dev",criticality=3,version=version,
                               vendor=vendor,product=product,expected_match=expected))
    return {"teams":list(TEAMS),"users":list(USERS),"assets":assets,
            "reference_cve":cve,"reference_product":[vendor,product],
            "positive_version":positive,"negative_version":negative}
