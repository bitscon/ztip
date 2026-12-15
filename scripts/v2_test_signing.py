"""TEST ONLY: build and sign ZTIP 2.0 receipts with published test keys.

The tests and the vector generator (``scripts/build-v2-vectors.py``) build signed
receipts here: start from a passing case made from the worked examples in
``examples/v2/``, change what a test needs, then :func:`assemble` links every
digest (binding, witness subject and audience, ``inputAttestations``) and signs
every line again, so a vector differs from a pass in exactly the way it means
to.

Keys. The Ed25519 keys are the published test vectors of RFC 8032 section 7.1:
TEST 1 is the gate key, TEST 2 the plane's acceptance key, TEST 3 the plane's
level-2 witness key, TEST 1024 a stranger's key that nothing trusts. Signing
uses the ``cryptography`` package; Ed25519 signatures are deterministic. The
certificate routes are signed by the in-process stand-in in
``scripts/v2_mock_sigstore.py``, whose keys are published there too. Nothing
signed here may be trusted anywhere: every key is public.

This module lives in ``scripts/`` and is never part of the ``ztip`` package.
"""

from __future__ import annotations

import base64
import binascii
import copy
import datetime as dt
import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent))
from v2_mock_sigstore import MockInstance  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = REPO_ROOT / "examples" / "v2"

# RFC 8032 section 7.1, TEST 1, TEST 2, TEST 3 and TEST 1024 secret keys:
# published test vectors, never to be enrolled or trusted anywhere.
GATE = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
PLANE = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
WITNESS = bytes.fromhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
STRANGER = bytes.fromhex("f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5")

PAYLOAD_TYPE = "application/vnd.in-toto+json"
ZTIP = "https://zerotrustintelligence.io/ztip/"
PLANE_ID = "urn:uuid:6f1c2a9e-3b7d-4e55-9a01-2c8d5e7f9b14"
REPO_NAME = "example-org/example-repo"
REPO_URI = "https://github.com/example-org/example-repo"
REPO_ID = "100001"
# The verifier's clock in every vector. The shared revocation list is issued after
# every acceptance it vouches for and an hour before this clock: fresh, and not
# dated in the verifier's future.
LEVEL1_NOW = "2026-12-03T19:00:00Z"
LEVEL2_NOW = "2026-12-03T19:00:00Z"
REVOCATIONS_ISSUED_ON = "2026-12-03T18:00:00Z"
ROUTES = ("plane-witnessed", "public-good", "github")

#: TEST ONLY: a "signer" that writes the trivial signature a small-order key
#: accepts (the identity point's encoding and 32 zero bytes), for the vectors
#: that show such a key is refused (KEY_INVALID) before any signature is tried.
SMALL_ORDER_SIGNER = b"test only: small-order trivial signature"
_IDENTITY = bytes([1]) + bytes(31)
FORMATS = ("sha1", "sha256")


def public(secret: bytes) -> bytes:
    if secret == SMALL_ORDER_SIGNER:
        return _IDENTITY
    return Ed25519PrivateKey.from_private_bytes(secret).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def public_pem(secret: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(secret).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def key_id(secret: bytes) -> str:
    if secret == SMALL_ORDER_SIGNER:
        return "SHA256:" + hashlib.sha256(_IDENTITY).hexdigest()
    return "SHA256:" + hashlib.sha256(public(secret)).hexdigest()


def pae(payload_type: str, payload: bytes) -> bytes:
    kind = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload)


def sign(secret: bytes, message: bytes) -> bytes:
    if secret == SMALL_ORDER_SIGNER:
        return _IDENTITY + bytes(32)
    return Ed25519PrivateKey.from_private_bytes(secret).sign(message)


def b64(data: bytes, encoding: str = "standard") -> str:
    """Base64 in one of the forms the vectors exercise: ``standard`` and
    ``url-safe`` (padded, what DSSE v1.0.2 allows) and ``unpadded`` (the standard
    alphabet without padding, which a verifier refuses)."""
    if encoding == "url-safe":
        return base64.urlsafe_b64encode(data).decode("ascii")
    text = base64.b64encode(data).decode("ascii")
    return text.rstrip("=") if encoding == "unpadded" else text


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def render(doc) -> bytes:
    """A statement's exact payload bytes, in the examples' layout."""
    return (json.dumps(doc, indent=2, ensure_ascii=True) + "\n").encode("ascii")


def compact(doc) -> bytes:
    return json.dumps(doc, separators=(",", ":")).encode("ascii")


def envelope(payload: bytes, *secrets: bytes, payload_type: str = PAYLOAD_TYPE,
             encoding: str = "standard") -> dict:
    """A DSSE envelope with one signature per secret, in order, its base64 in
    ``encoding`` (see :func:`b64`)."""
    return {
        "payloadType": payload_type,
        "payload": b64(payload, encoding),
        "signatures": [{"keyid": key_id(s),
                        "sig": b64(sign(s, pae(payload_type, payload)), encoding)}
                       for s in secrets],
    }


def load(name: str) -> dict:
    return copy.deepcopy(json.loads((EXAMPLES / name).read_text("utf-8")))


def label_hex(label: str, fmt: str) -> str:
    digest = hashlib.sha256(b"ztip test vector " + label.encode()).hexdigest()
    return digest[:40] if fmt == "sha1" else digest


def parse_time(text: str) -> dt.datetime:
    return dt.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)


# -- contracts -----------------------------------------------------------------------

def contract_bytes(kind: str, **changes) -> bytes:
    """A contract version's exact bytes: ``level-1`` (the worked example's),
    ``early-warning`` (the same, requiring only early warning), or the level-2
    ones by route. ``changes`` set top-level members (``None`` removes one)."""
    if kind in ("level-1", "early-warning"):
        doc = json.loads((EXAMPLES / "contracts" / "contract-terms-v7.json").read_text())
        if kind == "early-warning":
            doc["requiredLevel"] = "early-warning"
    else:
        name = ("contract-terms-level-2-public-good.json" if kind == "public-good"
                else "contract-terms-level-2.json")
        doc = json.loads((EXAMPLES / "contracts" / name).read_text())
    for key, value in changes.items():
        if value is None:
            doc.pop(key, None)
        else:
            doc[key] = value
    return (json.dumps(doc, indent=2) + "\n").encode()


# -- cases ---------------------------------------------------------------------------

def _set_contract(case: dict, data: bytes) -> None:
    digest = sha256(data)
    case["contracts"] = [data]
    case["completion"]["predicate"]["contract"]["digest"]["sha256"] = digest
    acceptance = case["acceptance"]["predicate"]
    acceptance["policy"]["digest"]["sha256"] = digest
    acceptance[ZTIP + "currentContract"]["digest"]["sha256"] = digest


def _set_tree(case: dict, tree: str, fmt: str) -> None:
    old = case["completion"]["subject"][0]["digest"]["gitTree"]
    case["completion"]["subject"] = [{"digest": {"gitTree": tree}}]
    case["completion"]["predicate"]["objectFormat"] = fmt
    case["acceptance"]["subject"] = [{"digest": {"gitTree": tree}}]
    for item in case["acceptance"]["predicate"]["inputAttestations"]:
        if "uri" in item:
            item["uri"] = item["uri"].replace(old, tree)
    case["tree"] = tree


def level1(fmt: str = "sha1", level: str = "level-1") -> dict:
    """A passing early-warning or level-1 case, gate-signed and plane-accepted."""
    case = {
        "route": "gate key",
        "enrollment": load("gate-key-level-1.json"),
        "completion": load("completion-level-1-pass.json"),
        "witness": None,
        "acceptance": load("acceptance-level-1-pass.json"),
        "now": LEVEL1_NOW,
        "repository_id": REPO_ID,
        "commit": None,
    }
    if level == "early-warning":
        case["enrollment"]["predicate"]["ceiling"] = "early-warning"
        case["completion"]["predicate"]["assurance"]["level"] = "early-warning"
        case["acceptance"]["predicate"]["verifiedLevels"] = ["ZTIP_COMPLETION_EARLY_WARNING"]
    _set_contract(case, contract_bytes(level))
    tree = case["completion"]["subject"][0]["digest"]["gitTree"] if fmt == "sha1" \
        else label_hex(f"{level} tree", fmt)
    _set_tree(case, tree, fmt)
    return case


def level2(route: str, fmt: str = "sha1") -> dict:
    """A passing level-2 case on ``route``."""
    case = {
        "route": route,
        "enrollment": None,
        "completion": load(f"completion-level-2-{route}.json"),
        "witness": load("witness-level-2-plane-witnessed.json")
        if route == "plane-witnessed" else None,
        "acceptance": load(f"acceptance-level-2-{route}.json"),
        "now": LEVEL2_NOW,
        "repository_id": REPO_ID,
    }
    if route == "plane-witnessed":
        claims = case["witness"]["predicate"]["claims"]
        case["certificate"] = None
    else:
        doc = load(f"certificates/certificate-level-2-{route}.json")
        claims = doc["claims"]
        case["certificate"] = {"issuer": doc["issuer"], "identity": doc["subjectAlternativeName"],
                               "claims": claims}
    _set_contract(case, contract_bytes(route))
    if fmt == "sha1":
        tree = case["completion"]["subject"][0]["digest"]["gitTree"]
        commit = case["completion"]["predicate"]["source"]["commit"]
    else:
        tree, commit = label_hex(f"{route} tree", fmt), label_hex(f"{route} commit", fmt)
    _set_tree(case, tree, fmt)
    set_commit(case, commit)
    return case


def set_commit(case: dict, commit: str) -> None:
    case["completion"]["predicate"]["source"]["commit"] = commit
    case["acceptance"]["predicate"][ZTIP + "run"]["commit"] = commit
    claims = (case["witness"]["predicate"]["claims"] if case["witness"] is not None
              else case["certificate"]["claims"])
    claims["sourceRepositoryDigest"] = commit
    case["commit"] = commit


def passing(name: str, fmt: str) -> dict:
    """One of the passing cases: ``early-warning``, ``level-1`` or a level-2 route."""
    if name in ("early-warning", "level-1"):
        return level1(fmt, name)
    return level2(name, fmt)


# -- assembling and signing ------------------------------------------------------------

_SERIALS = {"public-good": 7_000_001, "github": 8_000_001}


def assemble(case: dict, *, signers: dict | None = None, link: bool = True,
             extra_lines: tuple = (), encoding: str = "standard",
             lenient_payload: bool = False, edit: dict | None = None) -> bytes:
    """The receipt file for ``case``: every digest linked (unless ``link`` is
    false), every line signed by its role's key, or by the keys ``signers`` names
    for a line kind (``completion`` may also be ``"certificate"``), each
    envelope's base64 in ``encoding`` (see :func:`b64`). With ``lenient_payload``
    a certificate-route bundle carries its payload as :func:`lenient_payload`
    gives it: the rules read one payload and the certificate signs another. ``edit``
    maps a line kind to a function of its bytes, applied as soon as the line is
    written, before any digest of it is taken."""
    signers = signers or {}
    edit = edit or {}
    lines: dict[str, bytes] = {}
    completion = copy.deepcopy(case["completion"])
    binding = _member(completion, "predicate", "repository", "binding")
    if not isinstance(binding, dict):
        binding = {}
    if case["enrollment"] is not None:
        lines["enrollment"] = compact(envelope(render(case["enrollment"]),
                                               *signers.get("enrollment", (PLANE,)),
                                               encoding=encoding))
        if "enrollment" in edit:
            lines["enrollment"] = edit["enrollment"](lines["enrollment"])
        if link and binding.get("type") == "plane-enrollment":
            binding["digest"] = {"sha256": sha256(lines["enrollment"])}
    payload = render(completion)
    btype = binding.get("type")
    if btype == "oidc-certificate" and signers.get("completion", "certificate") == "certificate":
        lines["completion"] = compact(certificate_bundle(case, payload,
                                                         lenient=lenient_payload))
    else:
        default = (GATE,) if btype == "plane-enrollment" else (WITNESS,)
        lines["completion"] = compact(envelope(payload, *signers.get("completion", default),
                                               encoding=encoding))
    if "completion" in edit:
        lines["completion"] = edit["completion"](lines["completion"])
    if case["witness"] is not None:
        witness = copy.deepcopy(case["witness"])
        if link:
            witness["subject"] = [{"digest": {"sha256": sha256(payload)}}]
            token = _member(witness, "predicate", "token")
            if isinstance(token, dict):
                token["audience"] = "sha256:" + sha256(payload)
        lines["witness"] = compact(envelope(render(witness),
                                            *signers.get("witness", (WITNESS,)),
                                            encoding=encoding))
        if "witness" in edit:
            lines["witness"] = edit["witness"](lines["witness"])
    acceptance = copy.deepcopy(case["acceptance"])
    if link:
        attestations = _member(acceptance, "predicate", "inputAttestations")
        for item in attestations if isinstance(attestations, list) else []:
            if isinstance(item, dict) and isinstance(item.get("name"), str) \
                    and item.get("name") in lines \
                    and isinstance(item.get("digest"), dict):
                item["digest"]["sha256"] = sha256(lines[item["name"]])
    lines["acceptance"] = compact(envelope(render(acceptance),
                                           *signers.get("acceptance", (PLANE,)),
                                           encoding=encoding))
    if "acceptance" in edit:
        lines["acceptance"] = edit["acceptance"](lines["acceptance"])
    order = [k for k in ("enrollment", "completion", "witness", "acceptance") if k in lines]
    return b"".join(lines[k] + b"\n" for k in order) + b"".join(
        line + b"\n" for line in extra_lines)


def _member(doc, *path):
    """``doc[path...]`` when every step is an object, else None, so that a test can
    build a receipt from a statement it broke on purpose."""
    for key in path:
        if not isinstance(doc, dict):
            return None
        doc = doc.get(key)
    return doc


def lenient_payload(payload: bytes) -> tuple[bytes, str, bytes]:
    """TEST ONLY: ``(read, text, signed)`` for a bundle whose payload means two things.

    ``text`` is the padded URL-safe base64 of ``read`` (``payload`` with leading and
    trailing spaces, which JSON allows, added until the text holds a ``-`` or ``_``
    and still decodes when those are dropped). DSSE
    readers that accept either alphabet decode it to ``read``; a reader that decodes
    the standard alphabet leniently, dropping every other character (Python's
    ``base64.b64decode`` by default), decodes it to ``signed``. The certificate
    signs ``signed``: the Sigstore library verifies a payload other than the one
    the rules read."""
    for pad in range(3 * 64):
        read = b" " * (pad % 3) + payload + b" " * (pad // 3)
        text = base64.urlsafe_b64encode(read).decode("ascii")
        if "-" not in text and "_" not in text:
            continue
        try:
            signed = base64.b64decode(text)
        except (binascii.Error, ValueError):
            continue
        if signed != read:
            return read, text, signed
    raise ValueError("no payload with two readings found")


def certificate_bundle(case: dict, payload: bytes, *, lenient: bool = False) -> dict:
    if lenient:
        _, text, signed = lenient_payload(payload)
        bundle = certificate_bundle(case, signed)
        bundle["dsseEnvelope"]["payload"] = text
        return bundle
    route = case["route"]
    certificate = case["certificate"]
    claims = dict(certificate["claims"])
    claims["issuer"] = certificate["issuer"]
    issued_on = _member(case["completion"], "predicate", "issuedOn")
    try:   # a statement broken on purpose may hold no readable time: sign at the usual one
        issued = parse_time(issued_on if isinstance(issued_on, str) else LEVEL1_NOW)
    except ValueError:
        issued = parse_time(LEVEL1_NOW)
    serial = _SERIALS[route] + (0 if len(case["tree"]) == 40 else 1)
    # A case may name another stand-in instance (``mock_label``) and change the leaf's
    # profile (``leaf``, see MockInstance._leaf).
    return MockInstance(route, label=case.get("mock_label")).sign(
        payload, identity=certificate["identity"], claims=claims,
        signed_at=issued + dt.timedelta(seconds=5), serial=serial, leaf=case.get("leaf"))


def trusted_root(route: str = "public-good", label: str | None = None) -> bytes:
    return (json.dumps(MockInstance(route, label=label).trusted_root(), indent=2)
            + "\n").encode()


def revocation_list(*, issued_on: str = REVOCATIONS_ISSUED_ON, revoked: tuple = (),
                    plane_id: str = PLANE_ID, signer: bytes = PLANE,
                    subject_key: bytes = PLANE) -> bytes:
    """A revocation list file: one envelope line signed by ``signer``.
    ``revoked`` holds ``(secret or key id, revokedOn, reason)`` triples."""
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"digest": {"sha256": sha256(public(subject_key))}}],
        "predicateType": ZTIP + "revocations/v1",
        "predicate": {
            "plane": {"id": plane_id},
            "issuedOn": issued_on,
            "revoked": [{"keyId": secret if isinstance(secret, str) else key_id(secret),
                         "revokedOn": when, "reason": reason}
                        for secret, when, reason in revoked],
        },
    }
    return compact(envelope(render(statement), signer)) + b"\n"


# -- the chain and the key history -----------------------------------------------------------

#: TEST ONLY: later plane acceptance keys, for the key-change vectors. Seeds derived from a
#: fixed label, never enrolled or trusted anywhere.
PLANE_NEXT = hashlib.sha256(b"ztip test only: plane acceptance key, second").digest()
PLANE_THIRD = hashlib.sha256(b"ztip test only: plane acceptance key, third").digest()
GENESIS = "0" * 64
CHAIN = ZTIP + "chain"


def set_chain(case: dict, seq: int, previous: str | None = None,
              repository_id: str = REPO_ID) -> None:
    """Give ``case``'s acceptance the chain link ``seq``, ``previous`` (the genesis at 0,
    else a fixed stand-in digest unless given) and ``repository_id``."""
    if previous is None:
        previous = GENESIS if seq == 0 else sha256(b"ztip test only: a previous acceptance")
    case["acceptance"]["predicate"][CHAIN] = {
        "seq": seq, "previousDigest": {"sha256": previous}, "repositoryId": repository_id}


def chain_seq(case: dict) -> int:
    return case["acceptance"]["predicate"][CHAIN]["seq"]


def chain_link(receipt: bytes) -> str:
    """The previousDigest of a receipt file's acceptance line (its last line)."""
    line = json.loads(receipt.rstrip(b"\n").split(b"\n")[-1])
    statement = json.loads(base64.b64decode(line["payload"]))
    return statement["predicate"][CHAIN]["previousDigest"]["sha256"]


def acceptance_digest(receipt: bytes) -> str:
    """The line digest of a receipt file's acceptance line (its last line)."""
    return sha256(receipt.rstrip(b"\n").split(b"\n")[-1])


def chained(case: dict, seq: int, *, signers: dict | None = None,
            minutes_before: int = 1) -> bytes:
    """Link ``case`` at ``seq`` to a previous receipt at ``seq - 1``: the same receipt
    accepted ``minutes_before`` earlier. Returns the previous receipt's bytes."""
    previous = copy.deepcopy(case)
    when = parse_time(case["acceptance"]["predicate"]["timeVerified"]) \
        - dt.timedelta(minutes=minutes_before)
    previous["acceptance"]["predicate"]["timeVerified"] = when.strftime("%Y-%m-%dT%H:%M:%SZ")
    set_chain(previous, seq - 1)
    data = assemble(previous, signers=signers)
    set_chain(case, seq, acceptance_digest(data))
    return data


#: TEST ONLY: the fork marker each key change names, by the change's seq: the line digest of
#: the last acceptance the old key signed. The vector builder sets the ones a vector holds the
#: acceptance for; any other seq gets a fixed stand-in digest.
LAST_DIGESTS: dict = {}


def last_digest(seq: int) -> str:
    """The fork marker for a change at ``seq``: the known one, else a fixed stand-in."""
    return LAST_DIGESTS.get(seq) or sha256(b"ztip test only: the last acceptance before seq %d"
                                           % seq)


def key_change(old: bytes, new: bytes, seq: int, *, plane_id: str = PLANE_ID,
               repository_id: str = REPO_ID, signer: bytes | None = None,
               signers: tuple | None = None, last: str | None = None,
               edit=None) -> bytes:
    """One key-change entry line (with its LF): ``old`` hands the chain over to ``new``
    from ``seq``, naming ``last`` (default :func:`last_digest`) as the line digest of the
    last acceptance ``old`` signed. Signed by both ``old`` and ``new`` unless ``signers``
    names the keys (or ``signer`` the one key) that sign it. ``edit`` may change the
    statement before it is signed."""
    raw = public(new)
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"digest": {"sha256": sha256(raw)}}],
        "predicateType": ZTIP + "key-change/v1",
        "predicate": {
            "plane": {"id": plane_id},
            "repositoryId": repository_id,
            "seq": seq,
            "lastAcceptanceDigest": {"sha256": last or last_digest(seq)},
            "previousKey": {"keyId": key_id(old), "publicKey": b64(public(old))},
            "newKey": {"keyId": key_id(new), "publicKey": b64(raw)},
        },
    }
    if edit is not None:
        edit(statement)
    if signers is None:
        signers = (signer,) if signer is not None else (old, new)
    return compact(envelope(render(statement), *signers)) + b"\n"
