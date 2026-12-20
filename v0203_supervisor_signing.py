"""Private proposed Supervisor-only signing adapter.

The protected authority must supply independently authenticated GitHub and
registry readers, its pinned publisher key and an explicit owner approval.
This module does not publish an envelope, provision a key or admit the NAS.
"""
from datetime import datetime, timedelta, timezone
from hashlib import sha256

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from v0203_supervisor_review import canonical, review, RECORD_SHA256

DOMAIN = b"kindred-supervisor-release-v1\x00"


def sign_supervisor(record, *, approved_record_sha256, get, read_registry,
                    private_package, key, publisher_pin, now=None):
    """Review current evidence and issue only the fixed Supervisor envelope."""
    if approved_record_sha256 != RECORD_SHA256:
        raise ValueError("Require owner approval of the exact evidence digest")
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Require the independently provisioned publisher key")
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    if sha256(public).hexdigest() != publisher_pin:
        raise ValueError("Publisher key differs from the protected fingerprint")
    accepted = review(record, get, read_registry, private_package)
    if (accepted.get("scope") != "supervisor-release-review-only"
            or accepted.get("signing_authorized") is not False):
        raise ValueError("Unexpected Supervisor review result")
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("Require timezone-aware signing time")
    document = {field: accepted[field] for field in
                ("format", "repository", "source_commit", "version", "image_ref", "image_id")}
    document.update(issued_at=now.isoformat(), expires_at=(now + timedelta(days=30)).isoformat())
    message = DOMAIN + canonical(document)
    signature = key.sign(message)
    key.public_key().verify(signature, message)
    return {"document": document, "signature": signature.hex()}
