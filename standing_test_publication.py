"""Bounded standing authorization for Test-only publication and renewal.

No candidate code execution. No Stable or maintenance authority. Callers must
supply independently authenticated owner records and separate read/write API
clients; a preview has no write capability. Exact source VERSION is never
rewritten or allocated by this service.
"""
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
from urllib.parse import quote

from sign_approved import canonical
from manual_development_application_review import VERSION, read_record, prepare_document
from private_read_diagnostics import PrivateReadError

FIELDS={"format","destination","issued_at","expires_at","records"}
DOMAIN="kindred-standing-test-publication-1"

def standing_record(raw, expected, now):
    if not isinstance(raw,str) or len(raw)>16384 or not re.fullmatch(r"[a-f0-9]{64}",expected or ""):
        raise ValueError("Invalid standing approval")
    if hashlib.sha256(raw.encode("utf-8")).hexdigest()!=expected:
        raise ValueError("Standing approval changed")
    def unique(pairs):
        obj={}
        for k,v in pairs:
            if k in obj:raise ValueError("Duplicate approval field")
            obj[k]=v
        return obj
    value=json.loads(raw,object_pairs_hook=unique)
    if not isinstance(value,dict) or set(value)!=FIELDS or value["format"]!=DOMAIN or value["destination"]!="test":
        raise ValueError("Unexpected standing scope")
    issued=datetime.fromisoformat(value["issued_at"])
    expires=datetime.fromisoformat(value["expires_at"])
    if issued.tzinfo is None or expires.tzinfo is None or not issued<=now<expires or expires-issued>timedelta(days=7):
        raise ValueError("Standing authorization expired or too broad")
    rows=value["records"]
    if not isinstance(rows,list) or not 1<=len(rows)<=8:
        raise ValueError("Require one to eight exact releases")
    checked=[]
    for row in rows:
        encoded=canonical(row)
        checked.append(read_record(encoded.decode("ascii"),hashlib.sha256(encoded).hexdigest()))
    if (len({r["source"] for r in checked})!=len(checked)
            or len({r["version"] for r in checked})!=len(checked)
            or len({(r["baseline_commit"],r["baseline_version"]) for r in checked})!=1):
        raise ValueError("Conflicting identities or baselines")
    return checked,expires

def missing(get,path):
    try:return get(path)
    except PrivateReadError as error:
        if str(error)=="publisher-gate: HTTP 404":return None
        raise

def prepare_release(row,get):
    """Read-only plan for an exact, versioned, possibly unpublished commit."""
    version=row["version"]
    tag="v"+version
    source=row["source"]
    if not VERSION.fullmatch(version):
        raise ValueError("Unsupported Development version")
    if get("contents/VERSION?ref="+source,raw=True).strip()!=version:
        raise ValueError("Source needs its own unused VERSION")
    if get("contents/VERSION?ref="+row["baseline_commit"],raw=True).strip()!=row["baseline_version"]:
        raise ValueError("Baseline identity differs")
    commit=get("git/commits/"+source)
    if commit.get("sha")!=source or not re.fullmatch(r"[a-f0-9]{40}",commit.get("tree",{}).get("sha","")):
        raise ValueError("Unverified commit tree")
    release=missing(get,"releases/tags/"+quote(tag,safe=""))
    if release is not None:
        # Existing release must pass the same immutable and exact tag checks.
        raw=canonical(row)
        prepare_document(raw.decode("ascii"),hashlib.sha256(raw).hexdigest(),get=get)
        return {"action":"renew","tag":tag,"source":source}
    if missing(get,"git/ref/tags/"+quote(tag,safe="")) is not None:
        raise ValueError("Version already reserved; never move or reuse tag")
    if get("immutable-releases").get("enabled") is not True:
        raise ValueError("Immutable release protection required")
    return {"action":"create","tag":tag,"source":source}

def prepare_batch(raw,expected,*,get,now):
    rows,expires=standing_record(raw,expected,now)
    return rows,expires,[prepare_release(row,get) for row in rows]

def provision(raw,expected,*,get,create,clock=lambda:datetime.now(timezone.utc)):
    """Create only missing releases, then verify all before signing elsewhere.

    The separate release-write client is called only with fixed request fields.
    The caller must enforce protected workflow, environment and owner identity.
    """
    rows,expires,plans=prepare_batch(raw,expected,get=get,now=clock())
    for row,plan in zip(rows,plans):
        if clock()>=expires:
            raise ValueError("Standing approval expired")
        current=prepare_release(row,get)
        if current!=plan:
            raise ValueError("Publication changed; review again")
        if plan["action"]=="create":
            create({"tag_name":plan["tag"],"target_commitish":plan["source"],
                    "name":plan["tag"],"draft":False,"prerelease":True,
                    "make_latest":"false","body":"Development application for Test only. Functional qualification is optional."})
    docs=[]
    now=clock()
    if now>=expires:raise ValueError("Standing approval expired")
    for row in rows:
        encoded=canonical(row)
        doc=prepare_document(encoded.decode("ascii"),hashlib.sha256(encoded).hexdigest(),get=get,now=now)
        doc["expires_at"]=min(datetime.fromisoformat(doc["expires_at"]),expires).isoformat()
        docs.append(doc)
    return docs
