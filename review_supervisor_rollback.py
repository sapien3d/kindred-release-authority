"""Offline review only. No signing, publication, credentials or runtime access."""
import hashlib
import json

EXPECTED = {
    "format": "kindred-supervisor-rollback-review-1",
    "repository": "sapien3d/kindred",
    "version": "0.20.1",
    "source_commit": "3ef5a212c5909e794ed3d2e6e907965255a8ffbd",
    "image_ref": "ghcr.io/sapien3d/kindred-installer@sha256:dbfe41da4a8e313c2a37817055441002a58344e1fc02c32fa883f44e2bce9f2c",
    "image_id": "sha256:23920cd1d29f7cdc7e7721e6ed72d91f8f58e6cd7c114c8c442f7ba1ad04ed6a",
    "scope": "supervisor-only",
}

def review(record):
    """Validate exact requested identity, not provenance or authorization."""
    if type(record) is not dict or record != EXPECTED:
        raise ValueError("Unexpected historical Supervisor identity or scope")
    raw = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return {
        "record": dict(record),
        "review_sha256": hashlib.sha256(raw.encode("ascii")).hexdigest(),
        "signature_issued": False,
        "execution_authorized": False,
        "remaining": ["independent historical provenance verification",
                      "supported publisher authorization",
                      "persistent state compatibility",
                      "separate operator approval"],
    }
