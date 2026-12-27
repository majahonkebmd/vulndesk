"""Pure M7 validation and lifecycle constants; database independently checks writes."""
import re

FINDING_STATUSES=("open","in_progress","fixed","accepted_risk")
TICKET_STATUSES=("open","claimed","in_progress","resolved","closed")
ACTIONS=("claim","assign","reassign","start","resolve","return","close","comment")
RESOLUTIONS=("fixed","accepted_risk")
SLA_DAYS={1:7,2:14,3:30,4:90}
MAX_BIGINT=9223372036854775807


def positive_bigint(raw):
    if not isinstance(raw,str) or not re.fullmatch(r"[0-9]{1,19}",raw):
        raise ValueError("Invalid identifier.")
    result=int(raw)
    if not 1<=result<=MAX_BIGINT:
        raise ValueError("Invalid identifier.")
    return result


def note(raw, required=False):
    if not isinstance(raw,str) or len(raw)>2000 or any(ord(c)<32 and c not in "\r\n\t" or ord(c)==127 for c in raw):
        raise ValueError("Review/comment must be at most 2,000 characters and contain valid text.")
    value=raw.strip() or None
    if required and value is None:
        raise ValueError("A review or comment is required.")
    return value


def priority(raw):
    if raw not in ("1","2","3","4"):
        raise ValueError("Select priority P1–P4.")
    return int(raw)


def action_fields(form):
    action=form.get("action","")
    if action not in ACTIONS:
        raise ValueError("Invalid workflow action.")
    assignee=form.get("assignee_id","")
    if action in ("assign","reassign"):
        assignee=positive_bigint(assignee)
        if assignee>2147483647:
            raise ValueError("Invalid assignee.")
    elif assignee:
        raise ValueError("Unexpected assignee.")
    else:
        assignee=None
    resolution=form.get("resolution","")
    if action=="close":
        if resolution not in RESOLUTIONS:
            raise ValueError("Select a resolution.")
    elif resolution:
        raise ValueError("Unexpected resolution.")
    else:
        resolution=None
    return action,assignee,note(form.get("note",""),action in ("resolve","return","close","comment")),resolution
