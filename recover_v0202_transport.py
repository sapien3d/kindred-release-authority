"""One-time Stable v0.20.2 transport recovery. Only signed data-image packaging."""
import base64
import gzip
import hashlib
import http.client
import io
import json
import os
import re
import subprocess
import tempfile
import tarfile
from pathlib import Path
from datetime import datetime, timezone, timedelta
from urllib.parse import urlencode, urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HOST = "ghcr.io"
REPO = "sapien3d/kindred-installer"
PREFIX = "/v2/" + REPO
SOURCE = "73a057ac29a52dd79113e06356929ebd32f588ec"
RECORD_SHA = "d016bbf2e48f67c3bf9d98bc90e67ae6a744350de6363ba470d7001ddd6d50a9"
ORIGINAL = "sha256:18ab21cc2b7e4b9f19873b9e55c33308c4bc471f6b3c5423e5a2d0a22e1be494"
ENVELOPE_SHA = "45241a4226ba8c2665cc1c04f519cbc72b6e959eb99c1cf5bf361b58b98c7773"
FINGERPRINT = "b7d945f368c222bcf492dc01a8329cde72aecebf0a6e5eabaaefefedae7c5796"
EXACT = "authorization-" + SOURCE
STABLE = "authorization-stable"
ARCHIVE = "authorization-retained-provenance-" + SOURCE
STAGE = "authorization-compatible-" + SOURCE
OCI = "application/vnd.oci.image.manifest.v1+json"
DOCKER = "application/vnd.docker.distribution.manifest.v2+json"
INDEX = ("application/vnd.oci.image.index.v1+json",
         "application/vnd.docker.distribution.manifest.list.v2+json")
ACCEPT = ", ".join((OCI, DOCKER) + INDEX)
LIMIT = 65536
DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")
INSTALLER_REF = "ghcr.io/" + REPO + "@sha256:5727b5f81241f9adbf29c299d0315da0bde67bdb3a2bca1ae97590c39f5a3730"
INSTALLER_ID = "sha256:6c461da041cb44008924df1ef11830f93a3382b19c569e8c938358997ae6e037"

def require(ok, message):
    if not ok:
        raise ValueError(message)

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def digest(raw):
    return "sha256:" + sha(raw)

def parse(raw):
    def unique(pairs):
        result = {}
        for k, v in pairs:
            require(k not in result, "Duplicate JSON member")
            result[k] = v
        return result
    return json.loads(raw, object_pairs_hook=unique)

def request(method, url, headers, body=None, *, blob=False, allowed=(200,), limit=LIMIT):
    for attempt in range(3):
        p = urlsplit(url)
        require(p.scheme == "https" and not p.username and not p.password
                and p.port in (None, 443) and not p.fragment
                and (p.hostname == HOST or
                     (blob and attempt > 0 and p.hostname and p.hostname.endswith(".githubusercontent.com"))),
                "Unsafe registry endpoint")
        conn = http.client.HTTPSConnection(p.hostname, timeout=30)
        try:
            path = p.path + ("?" + p.query if p.query else "")
            conn.request(method, path, body=body, headers=headers)
            res = conn.getresponse()
            if res.status in (301, 302, 303, 307, 308):
                require(blob and method == "GET", "Unexpected registry redirect")
                url = res.getheader("Location") or ""
                headers = {}  # never forward credentials
                continue
            require(res.status in allowed, "Unexpected registry HTTP status: " + str(res.status))
            raw = res.read(limit + 1)
            require(len(raw) <= limit, "Registry response exceeds bound")
            return res.status, raw, dict((k.lower(), v) for k, v in res.getheaders())
        finally:
            conn.close()
    raise ValueError("Too many registry redirects")

class Registry:
    def __init__(self):
        actor = os.environ["GITHUB_ACTOR"]
        require(actor == "sapien3d" and os.environ["GITHUB_TRIGGERING_ACTOR"] == actor,
                "Require exact owner dispatch")
        basic = base64.b64encode((actor + ":" + os.environ["REGISTRY_TOKEN"]).encode()).decode()
        query = urlencode({"service": HOST, "scope": "repository:" + REPO + ":pull,push"})
        _, raw, _ = request("GET", "https://" + HOST + "/token?" + query,
                            {"Authorization": "Basic " + basic}, limit=32768)
        token = parse(raw).get("token")
        require(isinstance(token, str) and re.fullmatch(r"[A-Za-z0-9._~+\/=\-]{1,16384}", token),
                "Invalid registry token")
        self.headers = {"Authorization": "Bearer " + token, "Accept": ACCEPT}

    def call(self, method, path, body=None, *, content_type=None, **kw):
        headers = dict(self.headers)
        if content_type:
            headers["Content-Type"] = content_type
        return request(method, "https://" + HOST + path, headers, body, **kw)

    def manifest(self, ref, optional=False):
        status, raw, headers = self.call("GET", PREFIX + "/manifests/" + ref,
                                        allowed=(200, 404) if optional else (200,))
        if status == 404:
            return None
        actual = digest(raw)
        require(headers.get("docker-content-digest", actual) == actual, "Manifest digest mismatch")
        if DIGEST.fullmatch(ref):
            require(actual == ref, "Immutable manifest mismatch")
        doc = parse(raw)
        require(doc.get("schemaVersion") == 2 and doc.get("mediaType") in (OCI, DOCKER) + INDEX,
                "Unexpected manifest format")
        return raw, doc

    def blob(self, descriptor):
        d, size = descriptor.get("digest"), descriptor.get("size")
        require(isinstance(d, str) and DIGEST.fullmatch(d) and type(size) is int
                and 0 < size <= LIMIT, "Unsafe blob descriptor")
        _, raw, _ = self.call("GET", PREFIX + "/blobs/" + d, blob=True, limit=size)
        require(len(raw) == size and digest(raw) == d, "Blob identity mismatch")
        return raw

    def put_manifest(self, tag, raw, media):
        self.call("PUT", PREFIX + "/manifests/" + tag, raw, content_type=media, allowed=(201,))
        require(self.manifest(tag)[0] == raw, "Manifest readback mismatch: " + tag)

def docker(*args, stdin=None):
    """Same Docker CLI transport as the successful independent signer."""
    env = {k: v for k, v in os.environ.items()
           if k in ("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "DOCKER_CONFIG")}
    result = subprocess.run(["docker", *args], input=stdin, capture_output=True,
                            timeout=180, env=env)
    require(result.returncode == 0, "Docker metadata " + args[0] + " failed")
    return result.stdout


def push_metadata(release_raw):
    """Repackage only the previously verified data file, no candidate image build."""
    tag = HOST + "/" + REPO + ":" + STAGE
    docker("login", HOST, "-u", os.environ["GITHUB_ACTOR"], "--password-stdin",
           stdin=os.environ["REGISTRY_TOKEN"].encode())
    try:
        with tempfile.TemporaryDirectory(prefix="kindred-transport-repair-") as name:
            folder = Path(name)
            (folder / "release.json").write_bytes(release_raw)
            (folder / "Dockerfile").write_text("FROM scratch\nCOPY release.json /release.json\n",
                                                  encoding="ascii")
            docker("build", "--network=none", "-t", tag, name)
            docker("push", tag)
    finally:
        docker("logout", HOST)


def child(reg, doc):
    if doc["mediaType"] in INDEX:
        choices = [x for x in doc.get("manifests", []) if
                   x.get("platform", {}).get("os") == "linux" and
                   x.get("platform", {}).get("architecture") == "amd64"]
        require(len(choices) == 1 and DIGEST.fullmatch(choices[0].get("digest", "")),
                "Require one AMD64 authorization manifest")
        _, doc = reg.manifest(choices[0]["digest"])
    require(doc["mediaType"] in (OCI, DOCKER), "Unexpected child manifest")
    return doc

def file_from_layer(reg, layer, filename):
    encoded = reg.blob(layer)
    media = layer.get("mediaType")
    if media in ("application/vnd.oci.image.layer.v1.tar+gzip",
                 "application/vnd.docker.image.rootfs.diff.tar.gzip"):
        with gzip.GzipFile(fileobj=io.BytesIO(encoded)) as f:
            raw = f.read(LIMIT + 1)
    else:
        require(media == "application/vnd.oci.image.layer.v1.tar", "Unsupported layer type")
        raw = encoded
    require(len(raw) <= LIMIT, "Expanded layer exceeds bound")
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tf:
        members = tf.getmembers()
        require(len(members) == 1 and members[0].name in (filename, "./" + filename)
                and members[0].isreg() and 0 < members[0].size <= 16384,
                "Unexpected authorization tar member")
        contents = tf.extractfile(members[0]).read(16385)
    return contents, digest(raw)

def verify_envelope(key, raw, domain):
    env = parse(raw)
    require(set(env) == {"document", "signature"} and isinstance(env["document"], dict)
            and re.fullmatch("[a-f0-9]{128}", env["signature"]), "Invalid envelope")
    key.verify(bytes.fromhex(env["signature"]), domain + canonical(env["document"]))
    return env

def verify_documents(key, release_raw, provenance_raw):
    release = verify_envelope(key, release_raw, b"kindred-installer-release-v1\0")
    doc = release["document"]
    require(set(doc) == {"format", "repository", "source_commit", "version", "image_ref",
                         "image_id", "issued_at", "expires_at"}
            and doc["format"] == "kindred-installer-release-1"
            and doc["repository"] == "sapien3d/kindred" and doc["source_commit"] == SOURCE
            and doc["version"] == "0.20.2" and doc["image_ref"] == INSTALLER_REF
            and doc["image_id"] == INSTALLER_ID, "Unexpected signed Installer identity")
    issued, expiry = (datetime.fromisoformat(doc[k]) for k in ("issued_at", "expires_at"))
    require(issued <= datetime.now(timezone.utc) < expiry
            and timedelta(0) < expiry-issued <= timedelta(days=30), "Authorization expired or invalid")
    provenance = verify_envelope(key, provenance_raw, b"kindred-retained-stable-packaging-provenance-v1\0")
    p = provenance["document"]
    require(p.get("format") == "kindred-retained-stable-packaging-provenance-1"
            and p.get("dependency_correction") == "sqlite-libs=3.49.2-r2"
            and sha(canonical(p["record"])) == RECORD_SHA
            and p.get("installer_envelope_sha256") == sha(canonical(release))
            and re.fullmatch("[a-f0-9]{64}", p.get("supervisor_envelope_sha256", "")),
            "Signed retained provenance differs from accepted record")
    return release

def main():
    require(os.environ["GITHUB_REPOSITORY"] == "sapien3d/kindred-release-authority"
            and os.environ["GITHUB_REF"] == "refs/heads/main"
            and os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch", "Protected owner dispatch required")
    public = bytes.fromhex(os.environ["PUBLIC_KEY_HEX"])
    require(len(public) == 32 and sha(public) == FINGERPRINT == os.environ["PUBLIC_FINGERPRINT"],
            "Public key differs from protected pin")
    key = Ed25519PublicKey.from_public_bytes(public)
    reg = Registry()

    original_raw, original = reg.manifest(ARCHIVE)
    require(digest(original_raw) == ORIGINAL, "Preserved original digest differs from run 50358808489")
    source_manifest = child(reg, original)
    require(len(source_manifest.get("layers", [])) == 2, "Require original two-layer artifact")
    release_layer, provenance_layer = source_manifest["layers"]
    release_raw, diff_id = file_from_layer(reg, release_layer, "release.json")
    provenance_raw, _ = file_from_layer(reg, provenance_layer, "packaging-provenance.json")
    release = verify_documents(key, release_raw, provenance_raw)
    require(sha(canonical(release)) == ENVELOPE_SHA, "Installer envelope differs from previous verified run")
    require(parse(reg.blob(source_manifest["config"])).get("rootfs", {}).get("diff_ids", [None])[0]
            == diff_id, "Original config does not bind release layer")
    print("Existing signature and retained provenance: PASS")
    print("Original authorization manifest:", digest(original_raw))
    print("Unchanged Installer envelope SHA256:", sha(canonical(release)))

    # The earlier run successfully archived the original and stopped before
    # either live alias changed. Never delete or overwrite that archive.
    existing_stage = reg.manifest(STAGE, optional=True)
    permitted_before = (original_raw,) if existing_stage is None else (original_raw, existing_stage[0])
    for tag in (EXACT, STABLE):
        require(reg.manifest(tag)[0] in permitted_before, "Unexpected current authorization alias: " + tag)
    if existing_stage is None:
        push_metadata(release_raw)
    staged_raw, staged_root = reg.manifest(STAGE)
    staged = child(reg, staged_root)
    require(len(staged.get("layers", [])) == 1, "Dev5 transport check failed")
    recovered, recovered_diff = file_from_layer(reg, staged["layers"][0], "release.json")
    config = parse(reg.blob(staged["config"]))
    require(recovered == release_raw and config.get("architecture") == "amd64"
            and config.get("os") == "linux"
            and config.get("rootfs", {}).get("diff_ids") == [recovered_diff],
            "Staged data differs")
    verify_documents(key, recovered, provenance_raw)
    require(reg.manifest(ARCHIVE)[0] == original_raw, "Original preservation failed")
    # Use the verified immutable staging manifest verbatim; manifest PUT was
    # already proven by the prior successful archive operation.
    manifest, media = staged_raw, staged_root["mediaType"]
    allowed = (original_raw, manifest)
    print("Dev5 single-layer compatibility readback: PASS")

    for tag in (EXACT, STABLE):
        before = reg.manifest(tag)[0]
        require(before in allowed, "Authorization alias changed before publication")
        if before != manifest:
            reg.put_manifest(tag, manifest, media)
    require(reg.manifest(EXACT)[0] == manifest and reg.manifest(STABLE)[0] == manifest
            and reg.manifest(ARCHIVE)[0] == original_raw, "Final registry verification failed")
    print("Compatible authorization manifest:", digest(manifest))
    print("Original retained provenance tag:", ARCHIVE)
    print("Exact and Stable authorization tags: PASS")
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
        out.write("Original authorization: `" + digest(original_raw) + "`\n\n"
                  "Compatible authorization: `" + digest(manifest) + "`\n\n"
                  "Unchanged Installer envelope SHA256: `" + sha(canonical(release)) + "`\n\n"
                  "Original signed provenance preserved: `" + ARCHIVE + "`\n\n"
                  "Dev5 single-layer format and both alias readbacks: PASS. No signing or application/maintenance image build.\n")

if __name__ == "__main__":
    main()
