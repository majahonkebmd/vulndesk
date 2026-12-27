"""CVSS v3.1 base-only canonicalization and scoring (FIRST specification §7.1)."""
from decimal import Decimal as D, ROUND_HALF_UP, localcontext
from .common import DataError, number

BASE = {
    "AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC",
    "C": "NLH", "I": "NLH", "A": "NLH",
}
OPTIONAL = {
    "E": "XHFPU", "RL": "XUWTO", "RC": "XCRU", "CR": "XHML", "IR": "XHML", "AR": "XHML",
    "MAV": "XNALP", "MAC": "XLH", "MPR": "XNLH", "MUI": "XNR", "MS": "XUC",
    "MC": "XNLH", "MI": "XNLH", "MA": "XNLH",
}


def base_vector(vector):
    if not isinstance(vector, str) or not vector.startswith("CVSS:3.1/"):
        raise DataError("cvss_invalid_vector")
    metrics = {}
    for field in vector.split("/")[1:]:
        parts = field.split(":")
        if len(parts) != 2:
            raise DataError("cvss_invalid_vector")
        key, value = parts
        allowed = (BASE | OPTIONAL).get(key, "")
        if key in metrics or len(value) != 1 or value not in allowed:
            raise DataError("cvss_invalid_vector")
        metrics[key] = value
    if not set(BASE) <= set(metrics):
        raise DataError("cvss_invalid_vector")
    return "CVSS:3.1/" + "/".join(f"{key}:{metrics[key]}" for key in BASE), metrics


def base_score(metrics):
    with localcontext() as ctx:
        ctx.prec = 50
        w = lambda mapping, key: D(mapping[metrics[key]])
        c = {"N":"0","L":".22","H":".56"}
        iss = 1 - (1-w(c,"C")) * (1-w(c,"I")) * (1-w(c,"A"))
        changed = metrics["S"] == "C"
        impact = D("7.52")*(iss-D(".029")) - D("3.25")*(iss-D(".02"))**15 if changed else D("6.42")*iss
        if impact <= 0:
            return "0.0"
        av = w({"N":".85","A":".62","L":".55","P":".2"},"AV")
        ac = w({"L":".77","H":".44"},"AC")
        pr = w({"N":".85","L":".68" if changed else ".62","H":".50" if changed else ".27"},"PR")
        ui = w({"N":".85","R":".62"},"UI")
        value = min(D("10"), (impact + D("8.22")*av*ac*pr*ui) * (D("1.08") if changed else 1))
        # FIRST Appendix A: round to a five-decimal integer before rounding up to one decimal.
        scaled = int((value * 100000).quantize(D("1"), rounding=ROUND_HALF_UP))
        return format(D((scaled + 9999) // 10000) / 10, ".1f")


def choose_metric(cve, skips):
    metrics = cve.get("metrics")
    candidates = metrics.get("cvssMetricV31", []) if isinstance(metrics, dict) else []
    if not isinstance(candidates, list) or not candidates:
        skips["cvss_v31_missing"] += 1
        return None, None
    candidates = sorted((c for c in candidates if isinstance(c, dict)),
                        key=lambda c: (c.get("source") != "nvd@nist.gov",
                                       c.get("type") != "Primary", str(c.get("source")), str(c.get("cvssData"))))
    for entry in candidates:
        try:
            data = entry.get("cvssData", {})
            if not isinstance(data, dict) or data.get("version") != "3.1":
                raise DataError("cvss_invalid_vector")
            score = number(data.get("baseScore"), 10, score=True)
            vector = data.get("vectorString")
            if vector is None or vector == "":
                skips["cvss_score_only"] += 1
                return score, None
            canonical, metrics = base_vector(vector)
            if base_score(metrics) != score:
                raise DataError("cvss_score_vector_mismatch")
            return score, canonical
        except DataError as exc:
            skips[str(exc)] += 1
    skips["cvss_no_valid_metric"] += 1
    return None, None
