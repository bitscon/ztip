"""TEST ONLY: build and sign ZTIP 2.0 receipts with published test keys.

The tests and the vector generator (``scripts/build-v2-vectors.py``) build signed
receipts here: start from a passing case made from the worked examples in
``examples/v2/``, change what a test needs, then :func:`assemble` links every
digest (binding, witness subject and audience, ``inputAttestations``) and signs
every line again, so a vector differs from a pass in exactly the way it means
to.

Keys. The Ed25519 keys are the published test vectors of RFC 8032 section 7.1:
TEST 1 is the gate key, TEST 2 the plane's acceptance key, TEST 3 the plane's
level-2 witness key, TEST 1024 a stranger's key that nothing trusts. The ECDSA P-256
keys (``GATE_P256`` and the others below) are scalars derived from published labels.
Signing uses the ``cryptography`` package; Ed25519 signatures are deterministic, and
P-256 signatures are made deterministic (RFC 6979) and given the low S. The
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

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import (decode_dss_signature,
                                                             encode_dss_signature)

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


class P256Secret(bytes):
    """TEST ONLY: an ECDSA P-256 private scalar, 32 bytes big-endian. Every function here
    that takes a secret signs and names keys of this type in P-256, any other in Ed25519."""


#: The order of the group of P-256 (FIPS 186-5).
P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551


#: Every P-256 test secret made here (TEST ONLY), the newest last: the keys
#: :func:`p256_signer` looks a signature's signer up in.
_P256_MADE: dict[bytes, "P256Secret"] = {}


def _made(secret: "P256Secret") -> "P256Secret":
    _P256_MADE.pop(bytes(secret), None)
    _P256_MADE[bytes(secret)] = secret
    return secret


def p256_secret(label: str) -> P256Secret:
    """TEST ONLY: the P-256 scalar derived from a published ``label``."""
    d = int.from_bytes(hashlib.sha256(b"ztip test only: " + label.encode()).digest(), "big")
    return _made(P256Secret((d % (P256_N - 1) + 1).to_bytes(32, "big")))


#: TEST ONLY: P-256 keys for the gate, the plane's acceptance and witness keys, later plane
#: acceptance keys and a stranger. Never enrolled or trusted anywhere.
GATE_P256 = p256_secret("P-256 gate key")
PLANE_P256 = p256_secret("P-256 plane acceptance key")
WITNESS_P256 = p256_secret("P-256 plane witness key")
PLANE_P256_NEXT = p256_secret("P-256 plane acceptance key, second")
PLANE_P256_THIRD = p256_secret("P-256 plane acceptance key, third")
STRANGER_P256 = p256_secret("P-256 stranger key")


def _p256(secret: bytes):
    return ec.derive_private_key(int.from_bytes(secret, "big"), ec.SECP256R1())


def public(secret: bytes) -> bytes:
    """A key's bytes: an Ed25519 key's raw 32 bytes, a P-256 key's SubjectPublicKeyInfo."""
    if secret == SMALL_ORDER_SIGNER:
        return _IDENTITY
    if isinstance(secret, P256Secret):
        return _p256(secret).public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return Ed25519PrivateKey.from_private_bytes(secret).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def public_pem(secret: bytes) -> bytes:
    if isinstance(secret, P256Secret):
        return _p256(secret).public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return Ed25519PrivateKey.from_private_bytes(secret).public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def algorithm(secret: bytes) -> str:
    """The key's algorithm, as ``key.algorithm`` and its key id name it."""
    return "ecdsa-p256" if isinstance(secret, P256Secret) else "ed25519"


def key_id(secret: bytes) -> str:
    if secret == SMALL_ORDER_SIGNER:
        return "ed25519:SHA256:" + hashlib.sha256(_IDENTITY).hexdigest()
    return f"{algorithm(secret)}:SHA256:" + hashlib.sha256(public(secret)).hexdigest()


def p256_values(signature: bytes) -> tuple[int, int]:
    return decode_dss_signature(signature)


def p256_der(r: int, s: int) -> bytes:
    """The one DER form of a P-256 signature with these values (any S, as given)."""
    return encode_dss_signature(r, s)


def high_s(signature: bytes) -> bytes:
    """TEST ONLY: the malleable twin of a low-S P-256 signature: S replaced by n - S, a
    signature the library verifies and ZTIP refuses (VF-19)."""
    r, s = decode_dss_signature(signature)
    return encode_dss_signature(r, P256_N - s)


def pae(payload_type: str, payload: bytes) -> bytes:
    kind = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload)


def sign(secret: bytes, message: bytes) -> bytes:
    if secret == SMALL_ORDER_SIGNER:
        return _IDENTITY + bytes(32)
    if isinstance(secret, P256Secret):
        der = _p256(secret).sign(message, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
        r, s = decode_dss_signature(der)
        return encode_dss_signature(r, min(s, P256_N - s))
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


def use_keys(case: dict, *, gate: bytes | None = None, plane: bytes | None = None,
             witness: bytes | None = None) -> dict:
    """Give ``case`` other keys: the enrollment names ``gate`` (its algorithm, key, id and
    subject), the witness line names ``witness``, and :func:`assemble` signs each line with
    its role's key of the case (``case["keys"]``) unless told otherwise."""
    keys = case.setdefault("keys", {})
    if gate is not None:
        keys["gate"] = gate
        if case.get("enrollment") is not None:
            name_key(case["enrollment"], gate)
    if plane is not None:
        keys["plane"] = plane
    if witness is not None:
        keys["witness"] = witness
        if case.get("witness") is not None:
            case["witness"]["predicate"]["witness"]["keyId"] = key_id(witness)
    return case


def name_key(enrollment: dict, secret: bytes) -> None:
    """Make ``enrollment`` name the key of ``secret``: algorithm, key, id and subject."""
    raw = public(secret)
    enrollment["predicate"]["key"].update(algorithm=algorithm(secret), publicKey=b64(raw),
                                          keyId=key_id(secret))
    enrollment["subject"] = [{"digest": {"sha256": sha256(raw)}}]


def case_key(case: dict, role: str) -> bytes:
    """The key of ``role`` (``gate``, ``plane``, ``witness``) that signs ``case``."""
    default = {"gate": GATE, "plane": PLANE, "witness": WITNESS}[role]
    return case.get("keys", {}).get(role, default)


#: The passing cases signed with P-256 keys, by name, and the keys each uses.
P256_PASSES = {"p256-level-1": ("level-1", {"gate": "GATE_P256", "plane": "PLANE_P256"}),
               "p256-plane-witnessed": ("plane-witnessed", {"plane": "PLANE_P256",
                                                            "witness": "WITNESS_P256"})}


def passing(name: str, fmt: str) -> dict:
    """One of the passing cases: ``early-warning``, ``level-1``, a level-2 route, or one of
    :data:`P256_PASSES` (the same receipt with P-256 keys)."""
    if name in P256_PASSES:
        base, keys = P256_PASSES[name]
        return use_keys(passing(base, fmt), **{role: globals()[secret]
                                                for role, secret in keys.items()})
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
                                               *signers.get("enrollment",
                                                            (case_key(case, "plane"),)),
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
        default = (case_key(case, "gate"),) if btype == "plane-enrollment" \
            else (case_key(case, "witness"),)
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
                                            *signers.get("witness",
                                                         (case_key(case, "witness"),)),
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
                                           *signers.get("acceptance",
                                                        (case_key(case, "plane"),)),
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
              repository_id: str = REPO_ID, era: int = 0) -> None:
    """Give ``case``'s acceptance the chain link ``era`` and ``seq``, ``previous`` (the
    genesis at era 0 seq 0, else a fixed stand-in digest unless given) and
    ``repository_id``."""
    if previous is None:
        previous = GENESIS if (era, seq) == (0, 0) else \
            sha256(b"ztip test only: a previous acceptance")
    case["acceptance"]["predicate"][CHAIN] = {
        "era": era, "seq": seq, "previousDigest": {"sha256": previous},
        "repositoryId": repository_id}


def chain_seq(case: dict) -> int:
    return case["acceptance"]["predicate"][CHAIN]["seq"]


def chain_era(case: dict) -> int:
    return case["acceptance"]["predicate"][CHAIN]["era"]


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
               edit=None, era: int = 0) -> bytes:
    """One key-change entry line (with its LF): ``old`` hands the chain over to ``new``
    from ``seq`` of era ``era``, naming ``last`` (default :func:`last_digest`) as the line
    digest of the last acceptance ``old`` signed. Signed by both ``old`` and ``new`` unless ``signers``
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
            "era": era,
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

#: TEST ONLY: a fourth plane acceptance key, for the vectors of a chain idle across three key
#: changes. Seed derived from a fixed label, never enrolled or trusted anywhere.
PLANE_FOURTH = hashlib.sha256(b"ztip test only: plane acceptance key, fourth").digest()
BREAK_REASONS = ("KEY_LOST", "KEY_COMPROMISED", "PLANE_RESTORED")


def chain_break(old: bytes, new: bytes, seq: int, *, last: str, reason: str = "KEY_LOST",
                plane_id: str = PLANE_ID, repository_id: str = REPO_ID,
                signers: tuple | None = None, edit=None, era: int = 0) -> bytes:
    """One break record line (with its LF): the chain whose current key ``old`` is lost
    ends era ``era`` at ``seq`` (the first seq of it the plane does not hold) and starts
    the next era under ``new``, naming ``last`` as the line digest of the last acceptance
    the plane still holds in the era (or at seq 0 the break that started it) and
    ``reason``. Signed by ``new`` alone unless
    ``signers`` names the keys that sign it. ``edit`` may change the statement before it is
    signed."""
    raw = public(new)
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"digest": {"sha256": sha256(raw)}}],
        "predicateType": ZTIP + "chain-break/v1",
        "predicate": {
            "plane": {"id": plane_id},
            "repositoryId": repository_id,
            "era": era,
            "seq": seq,
            "lastHeldDigest": {"sha256": last},
            "reason": reason,
            "previousKey": {"keyId": key_id(old), "publicKey": b64(public(old))},
            "newKey": {"keyId": key_id(new), "publicKey": b64(raw)},
        },
    }
    if edit is not None:
        edit(statement)
    return compact(envelope(render(statement), *(signers or (new,)))) + b"\n"


def line_digest(line: bytes) -> str:
    """The line digest of one line (a break record, an entry): its bytes without the LF."""
    return sha256(line.rstrip(b"\n"))


# -- P-256 faults (TEST ONLY): keys and signatures in no accepted form, shared by the
# vector builder and the differential sweep ----------------------------------------------

P256_PREFIX = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
P256_FIELD = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b


def p256_spki(x: int, y: int, prefix: bytes = P256_PREFIX) -> bytes:
    """A P-256 key's bytes for the point (x, y), each written in 32 bytes, as given."""
    return prefix + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def p256_xy(secret: bytes) -> tuple[int, int]:
    raw = public(secret)
    return int.from_bytes(raw[27:59], "big"), int.from_bytes(raw[59:], "big")


def p256_low_x_point() -> tuple[int, int]:
    """The point on P-256 with the smallest x that has one (y the smaller root): x + p
    still fits in 32 bytes, so the point can be written with a coordinate at or above p."""
    for x in range(1, 1000):
        rhs = (x ** 3 - 3 * x + P256_B) % P256_FIELD
        y = pow(rhs, (P256_FIELD + 1) // 4, P256_FIELD)
        if y * y % P256_FIELD == rhs:
            return x, min(y, P256_FIELD - y)
    raise SystemExit("no low-x point on P-256")


def pem(der: bytes) -> bytes:
    text = base64.b64encode(der).decode()
    lines = [text[i:i + 64] for i in range(0, len(text), 64)]
    return ("-----BEGIN PUBLIC KEY-----\n" + "\n".join(lines)
            + "\n-----END PUBLIC KEY-----\n").encode()


#: Bad P-256 keys, each as the bytes a key file or a statement would carry.
def bad_p256_keys() -> dict:
    x, y = p256_xy(PLANE_P256)
    lx, ly = p256_low_x_point()
    compressed = bytes.fromhex("3039301306072a8648ce3d020106082a8648ce3d030107032200") + \
        bytes([2 + (y & 1)]) + x.to_bytes(32, "big")
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import serialization
    p384_key = ec.derive_private_key(7, ec.SECP384R1()).public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    k1_key = ec.derive_private_key(7, ec.SECP256K1()).public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return {
        "off-curve": ("its point moved off the curve (y + 1)", p256_spki(x, (y + 1))),
        "coordinate-at-prime": ("a point on the curve written with x + p, a coordinate at or "
                                "above the field's prime", p256_spki(lx + P256_FIELD, ly)),
        "compressed": ("the point in its compressed form", compressed),
        "infinity": ("the point at infinity (the single byte 00 for the point)",
                     bytes.fromhex("3019301306072a8648ce3d020106082a8648ce3d03010703020000")),
        "other-curve": ("a valid P-256 point under another curve's identifier "
                        "(1.2.840.10045.3.1.6)",
                        p256_spki(x, y, P256_PREFIX.replace(bytes.fromhex("2a8648ce3d030107"),
                                                             bytes.fromhex("2a8648ce3d030106")))),
        "p384": ("a P-384 key", p384_key),
        "secp256k1": ("a secp256k1 key", k1_key),
        "trailing-byte": ("one more byte after the key", public(PLANE_P256) + b"\x00"),
        "point-only": ("the 65 bytes of the point alone, no SubjectPublicKeyInfo",
                       public(PLANE_P256)[26:]),
        # Alias encodings: a valid point under another form, each of the 91 bytes.
        "y-at-prime": ("the point with y = 1 written with y + p, a coordinate at or above the "
                       "field's prime: the same point under another key id",
                       p256_spki(P256_Y_ONE_X, 1 + P256_FIELD)),
        "hybrid-06": ("the point in the hybrid form 06 (the form byte 06, x and y)",
                      _prefix_byte(26, 0x06) + public(PLANE_P256)[27:]),
        "hybrid-07": ("the point in the hybrid form 07 (the form byte 07, x and y)",
                      _prefix_byte(26, 0x07) + public(PLANE_P256)[27:]),
        "unused-bits": ("the bit string saying it has one unused bit (01 for 00)",
                        _prefix_byte(25, 0x01) + public(PLANE_P256)[27:]),
        "bit-string-length": ("the bit string's length one less (41 for 42)",
                              _prefix_byte(24, 0x41) + public(PLANE_P256)[27:]),
        "bit-string-tag": ("the point in an octet string (tag 04 for the bit string's 03)",
                           _prefix_byte(23, 0x04) + public(PLANE_P256)[27:]),
        "algorithm-identifier-other": ("the point under another algorithm identifier "
                            "(1.2.840.10045.2.2 for id-ecPublicKey)",
                            _prefix_byte(12, 0x02) + public(PLANE_P256)[27:]),
    }


#: x of a point on P-256 whose y is 1 (TEST ONLY): y + p still fits in 32 bytes, so the
#: point can be written with y at or above the field's prime. Checked where it is used.
P256_Y_ONE_X = 0x8d0177ebab9c6e9e10db6dd095dbac0d6375e8a97b70f611875d877f0069d2c7


def _prefix_byte(index: int, value: int) -> bytes:
    """The P-256 key prefix with its byte at ``index`` replaced by ``value``."""
    prefix = bytearray(P256_PREFIX)
    prefix[index] = value
    return bytes(prefix)


def der_int(value: int, pad: bool = False) -> bytes:
    body = value.to_bytes(max(1, (value.bit_length() + 7) // 8), "big")
    if body[0] & 0x80:
        body = b"\x00" + body
    if pad:
        body = b"\x00" + body
    return b"\x02" + bytes([len(body)]) + body


def der_sig(r_part: bytes, s_part: bytes) -> bytes:
    body = r_part + s_part
    return b"\x30" + bytes([len(body)]) + body


#: Every form of a P-256 signature that is not its one form (VF-19), as a change of the
#: valid low-S signature. Each is a signature the line's key does not verify.
P256_SIGNATURE_FAULTS = {
    "high-s": ("its S replaced by n - S: the malleable twin, which the library verifies",
               high_s),
    "long-form-length": ("the sequence's length in long form (81 LL)",
                         lambda d: b"\x30\x81" + d[1:]),
    "padded-integer": ("r with a zero byte before it that it does not need",
                       lambda d: der_sig(der_int(p256_values(d)[0], pad=True),
                                          der_int(p256_values(d)[1]))),
    "padded-s": ("s with a zero byte before it that it does not need",
                 lambda d: der_sig(der_int(p256_values(d)[0]),
                                    der_int(p256_values(d)[1], pad=True))),
    "trailing-byte": ("one byte after the sequence", lambda d: d + b"\x00"),
    "raw-r-s": ("r and s as 64 raw bytes (the form JOSE and WebCrypto write), the length of "
                "an Ed25519 signature",
                lambda d: p256_values(d)[0].to_bytes(32, "big")
                + p256_values(d)[1].to_bytes(32, "big")),
    "r-zero": ("r of zero", lambda d: der_sig(der_int(0), der_int(p256_values(d)[1]))),
    "r-plus-n": ("r replaced by r + n, the same value modulo n",
                 lambda d: der_sig(der_int(p256_values(d)[0] + P256_N),
                                    der_int(p256_values(d)[1]))),
    "s-zero": ("s of zero", lambda d: der_sig(der_int(p256_values(d)[0]), der_int(0))),
    "integer-tag-other": ("r tagged as another type (a bit string)",
                          lambda d: d[:2] + b"\x03" + d[3:]),
    "s-integer-tag-other": ("s tagged as another type (a bit string)",
                            lambda d: der_sig(der_int(p256_values(d)[0]),
                                              b"\x03" + der_int(p256_values(d)[1])[1:])),
    "byte-inside-sequence": ("one byte after s inside the sequence, its length counting it",
                             lambda d: b"\x30" + bytes([d[1] + 1]) + d[2:] + b"\x00"),
    "r-zero-length": ("r as an integer of no bytes (02 00)",
                      lambda d: der_sig(b"\x02\x00", der_int(p256_values(d)[1]))),
    "s-zero-length": ("s as an integer of no bytes (02 00)",
                      lambda d: der_sig(der_int(p256_values(d)[0]), b"\x02\x00")),
    "sequence-tag-other": ("a SET (tag 31) in place of the SEQUENCE",
                           lambda d: b"\x31" + d[1:]),
    "sequence-length-long": ("the sequence's length one more than the bytes that follow",
                             lambda d: b"\x30" + bytes([d[1] + 1]) + d[2:]),
    "s-length-past-end": ("s's length one more than the bytes left in the sequence",
                          lambda d: _s_length_past_end(d)),
    "one-byte": ("the single byte 30, the start of a sequence and nothing else",
                 lambda d: b"\x30"),
}


def _s_length_past_end(signature: bytes) -> bytes:
    r, s = p256_values(signature)
    s_part = der_int(s)
    return der_sig(der_int(r), s_part[:1] + bytes([s_part[1] + 1]) + s_part[2:])


def p256_resign(secret: P256Secret, message: bytes, label: str) -> bytes:
    """TEST ONLY: a second valid P-256 signature of ``message`` by ``secret``, in its one form
    (low S), made with a nonce drawn from ``label`` instead of the deterministic one: the
    same signed content in other bytes, as a plane that signs again with fresh randomness
    would give it."""
    k = int.from_bytes(p256_secret(label), "big")
    r = _p256(P256Secret(k.to_bytes(32, "big"))).public_key().public_numbers().x % P256_N
    e = int.from_bytes(hashlib.sha256(message).digest(), "big")
    s = pow(k, -1, P256_N) * (e + r * int.from_bytes(secret, "big")) % P256_N
    return encode_dss_signature(r, min(s, P256_N - s))


#: The largest S of the one form, (n - 1) / 2; (n + 1) / 2 is the smallest S it refuses.
P256_LOW_S_MAX = (P256_N - 1) // 2


def p256_key_for(message: bytes, s: int, label: str) -> tuple[P256Secret, int]:
    """TEST ONLY: a P-256 secret, and the r of its signature of ``message`` whose S is
    exactly ``s``. With the nonce k drawn from ``label``, R = kG and r its x; the key
    d = r^-1 (s k - e) mod n makes (r, s) verify, since s^-1 (e + r d) = k. The key is
    made for this one message: a test key like the others, never trusted."""
    e = int.from_bytes(hashlib.sha256(message).digest(), "big")
    k = int.from_bytes(p256_secret(label), "big")
    r = _p256(P256Secret(k.to_bytes(32, "big"))).public_key().public_numbers().x % P256_N
    d = pow(r, -1, P256_N) * (s * k - e) % P256_N
    if not r or not d:
        raise SystemExit("no key for this message and label")
    return _made(P256Secret(d.to_bytes(32, "big"))), r


def p256_signer(signature: bytes, message: bytes) -> P256Secret:
    """TEST ONLY: the test secret made here whose key verifies ``signature`` of
    ``message``, the newest first."""
    for secret in reversed(list(_P256_MADE.values())):
        try:
            _p256(secret).public_key().verify(signature, message, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            continue
        return secret
    raise SystemExit("no P-256 test key made here signs this")


def p256_signature_s_needing_zero(secret: P256Secret, message: bytes) -> bytes:
    """TEST ONLY: a valid signature of ``message`` by ``secret`` in its one form (low S)
    whose s needs its leading zero byte: 2^247 <= s < 2^248, so its DER body is a zero
    byte and 31 bytes whose top bit is set. About one signature in 256 has it; the
    nonces are drawn from numbered labels until one gives it."""
    for n in range(1 << 14):
        sig = p256_resign(secret, message, f"P-256 s needing its zero byte {n}")
        if p256_values(sig)[1].bit_length() == 248:
            return sig
    raise SystemExit("no nonce gives an s that needs its zero byte")


def negative_s(signature: bytes, message: bytes) -> bytes:
    """TEST ONLY: a valid signature of ``message`` by the key that made ``signature``,
    whose s needs its zero byte, written without it: the same (r, s) as a negative
    INTEGER, a second encoding a reader of unsigned bytes takes (VF-19)."""
    r, s = p256_values(p256_signature_s_needing_zero(p256_signer(signature, message),
                                                     message))
    return der_sig(der_int(r), b"\x02\x1f" + s.to_bytes(31, "big"))


negative_s.reads_message = True
P256_SIGNATURE_FAULTS["negative-s"] = (
    "a valid s that needs its zero byte (2^247 <= s < 2^248) written without it: a "
    "negative integer", negative_s)


def p256_change(change, signature: bytes, message: bytes) -> bytes:
    """``change`` applied to one signature of a line whose signed bytes are ``message``
    (a change marked ``reads_message`` makes a new signature of them)."""
    if getattr(change, "reads_message", False):
        return change(signature, message)
    return change(signature)
