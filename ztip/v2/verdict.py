"""The one verdict over a ZTIP 2.0 receipt.

:func:`evaluate` runs every rule of :data:`ztip.v2.rules.RULES` against one
input bundle (:class:`Inputs`) and returns a :class:`Verdict`. It is the only
public way to say a receipt is accepted.

A receipt is ``ACCEPTED`` only when all of these hold:

* there is exactly one result for every rule id in ``RULE_IDS``, and every one
  is ``ok``;
* the completion's ``result`` is ``PASSED``;
* the acceptance's ``verificationResult`` is ``PASSED``;
* R23 decided ``PASSED`` (the newest acceptance for the tree passed).

Otherwise the outcome is ``REFUSED`` (some rule refused, or the completion or
the acceptance says ``FAILED``; ``codes`` says why), or, when nothing refused
but some rule was not checked, ``INCOMPLETE``. Only a caller that asks for an
offline partial verdict (``partial=True``) gets ``PARTIAL`` instead of
``INCOMPLETE``: "partial: not checked ...", a different outcome, never the word
accepted.

The three signature rules (R2, R3, R22.signature) verify Ed25519 signatures
under the trust anchors (``anchors``), and at level 2 on the ``public-good`` route
the Sigstore bundle through the optional Sigstore library. Some rules can be not
checked for a reason no caller can waive: a certificate route whose signature
could not be verified (``github`` needs the timestamp-capable helper;
``public-good`` needs the library and a trust root) makes the verdict
``INCOMPLETE`` even when a partial verdict was asked for. A missing revocation
list, alone, makes it ``PARTIAL``: "revocation not checked", never ``ACCEPTED``; so
does a chain link above seq 0 without the previous receipt ("link not checked"),
alone or with revocation.

Every verdict carries the covered work window (``window``): from the session
start the plane recorded to the end of the check run, the time runtime
enforcement was shown to be in place. A session opened a second before the
checks ran is accepted, and the window says so: a short window proves little.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Any, Mapping

from . import certificates, keyhistory, schema, signatures
from . import codes as C
from . import rules as R
from .model import (
    CertificateIdentity,
    ContractHistory,
    JudgedRepository,
    NonceRecord,
    SessionRecord,
    TrustAnchors,
)
from .receipt import Receipt, decode_base64, over_caps, parse
from .statements import (
    BINDING_CERTIFICATE,
    BINDING_WITNESSED,
    CURRENT_CONTRACT_EXTENSION,
    NONCE_ISSUED_EXTENSION,
)

ACCEPTED = "ACCEPTED"
REFUSED = "REFUSED"
PARTIAL = "PARTIAL"
INCOMPLETE = "INCOMPLETE"

#: The rules that still run on a receipt with no single reading (RF-11), and why the
#: others are not run.
UNREAD_RULES = frozenset({"R0", "R1"})
NOT_RUN = ("not run: the receipt does not hold exactly one completion and at most one "
           "statement of each other known kind (R0), so there is no reading to judge")
NEEDS_ONE_READING = "one-reading"
#: A rule of a later stage than the first stage with a fault is not run (the stage order).
NOT_RUN_LATER = "not run: an earlier stage refused the receipt ({stage}: {name})"
NEEDS_EARLIER_STAGE = "earlier-stage"
#: Not-checked reasons that no caller can waive: the verdict stays INCOMPLETE.
BLOCKING = frozenset({certificates.NEEDS_TIMESTAMP_HELPER, certificates.NEEDS_SIGSTORE_LIBRARY,
                      certificates.NEEDS_TRUST_ROOT})


@dataclass(frozen=True)
class Inputs:
    """Everything a verdict reads. ``receipt``, ``repository`` and ``plane_id``
    are required.

    ``receipt``
        The receipt file's exact bytes. Line digests are computed from them here,
        never taken from the caller.
    ``repository``
        The repository being judged (name, address, numeric id at level 2).
    ``plane_id``
        The plane the verifier trusts (``urn:uuid:...``), named by its trust
        anchor. The enrollment, the nonce and the acceptance must all come from it.
    ``contracts``
        The published contract versions, each built from its exact bytes with
        ``ContractVersion.from_bytes``. Online the plane's numbered history;
        offline the files the holder has, and the acceptance names the current one.
    ``tree``
        The tree being judged, computed by the verifier from the repository.
    ``commit``
        Level 2: the commit the verifier resolved ``tree`` from. It must be the
        certificate's commit (R29).
    ``nonce_record``, ``session_record``
        The plane's own records (online).
    ``certificate``
        Level 2 on a certificate route: the verified certificate's claims, when
        the caller verified the certificate itself (the plane, online). When it
        is not given they are read from the certificate in the completion's
        Sigstore bundle, and they count only because R2 must verify that same
        bundle for the verdict to be ``ACCEPTED``. On the plane-witnessed route
        the claims are read from the witness line, and this input is not used.
    ``outputs``
        Check outputs in hand, by check id.
    ``other_acceptances``
        Every other acceptance for the same tree and repository (R23), already
        verified by the caller (the plane, online).
    ``other_receipts``
        Other receipt files for the same tree and repository, exact bytes (R23,
        offline). Each counts only when its acceptance line verifies under the
        plane's acceptance key; one that does not, or that is over the receipt
        size cap, refuses the verdict (``SIGNATURE_INVALID``,
        ``RECEIPT_TOO_LARGE``).
    ``now``
        The verifier's clock, used to refuse a ``timeVerified`` in the future.
        Without it R19 is not checked, so the verdict cannot be ``ACCEPTED``.
    ``anchors``
        The trust anchors (:class:`~ztip.v2.model.TrustAnchors`): the plane's
        acceptance key, its level-2 witness key, and Sigstore trust roots by
        route. Without them no signature verifies and the verdict is refused.
    ``revocations``
        The exact bytes of the plane's signed revocation list file (R3).
        Without it revocation is not checked and the verdict is at best
        ``PARTIAL``.
    ``revocation_max_age``
        The oldest revocation list that counts, measured against ``now``
        (default 7 days): an older one leaves revocation not checked.
    ``previous_receipt``
        The exact bytes of the receipt holding the repository's previous acceptance
        (R32). Without it a chain link above seq 0 is not checked and the verdict is
        at best ``PARTIAL``.
    ``key_history``
        The exact bytes of the plane's key history for the repository: its signed
        key-change entries, oldest first. Without it the pinned key signs every seq.
    ``anchor_receipts``
        The exact bytes of the receipts holding the anchoring path of an acceptance signed
        by a retired key (AC-7, R32). Without the whole path that acceptance is not
        anchored and the verdict is at best ``PARTIAL``.
    """

    receipt: bytes
    repository: JudgedRepository
    plane_id: str
    contracts: ContractHistory = field(default_factory=ContractHistory)
    tree: str | None = None
    commit: str | None = None
    nonce_record: NonceRecord | None = None
    session_record: SessionRecord | None = None
    certificate: CertificateIdentity | None = None
    outputs: Mapping[str, bytes] | None = None
    other_acceptances: tuple[Any, ...] = ()
    now: datetime | None = None
    revocations: bytes | None = None
    anchors: TrustAnchors | None = None
    other_receipts: tuple[bytes, ...] = ()
    revocation_max_age: timedelta = R.DEFAULT_REVOCATION_MAX_AGE
    previous_receipt: bytes | None = None
    key_history: bytes | tuple[bytes, ...] | None = None
    anchor_receipts: tuple[bytes, ...] = ()


@dataclass(frozen=True)
class Verdict:
    """The outcome, every rule's result, the reason codes, the rules not checked
    and ``window``: the plane-recorded session start and the end of the check run
    when the contract requires runtime enforcement and R21 held, else ``None``."""

    outcome: str
    results: tuple[R.RuleResult, ...]
    codes: tuple[str, ...]
    not_checked: tuple[str, ...]
    window: tuple[datetime, datetime] | None = None
    enforcement_required: bool | None = None
    #: The first stage with a fault (1 to 7, ``ztip.v2.rules.STAGES``), or None.
    stage: int | None = None

    @property
    def accepted(self) -> bool:
        return self.outcome == ACCEPTED

    def summary(self) -> str:
        if self.outcome == ACCEPTED:
            text = "accepted"
        elif self.outcome == REFUSED:
            text = "refused: " + ", ".join(self.codes)
        else:
            label = "partial" if self.outcome == PARTIAL else "not accepted"
            text = f"{label}: not checked " + ", ".join(self.not_checked)
        if self.window is not None:
            start, end = self.window
            text += (f"; enforcement covered {_utc(start)} to {_utc(end)} "
                     f"({_duration(end - start)})")
        elif self.enforcement_required is False:
            text += "; no runtime enforcement: the contract does not require it"
        return text


def _utc(when: datetime) -> str:
    text = when.strftime("%Y-%m-%dT%H:%M:%S")
    if when.microsecond:
        text += f".{when.microsecond:06d}".rstrip("0")
    return text + "Z"


def _duration(span: timedelta) -> str:
    seconds = int(span.total_seconds())
    if seconds < 0:
        return "negative"
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, seconds = divmod(rest, 60)
    parts = [f"{days} d" if days else "", f"{hours} h" if hours else "",
             f"{minutes} min" if minutes else "", f"{seconds} s"]
    return " ".join(p for p in parts if p)


@dataclass(frozen=True)
class _Context:
    inputs: Inputs
    receipt: Receipt
    completion: Any
    enrollment: Any
    acceptance: Any
    completion_digest: str | None
    enrollment_digest: str | None
    witness: Any
    witness_digest: str | None
    completion_payload_digest: str | None
    certificate: Any
    contracts: ContractHistory
    time_verified: datetime | None
    nonce_issued_at: datetime | None
    bundle_check: Any = None
    other_acceptances: tuple[Any, ...] = ()
    refused_others: tuple[tuple[str, str], ...] = ()
    other_digests: tuple[str | None, ...] = ()
    history: Any = None
    #: The trust anchors with the acceptance key in force at this acceptance's seq.
    anchors: Any = None
    key_history_problem: str = ""
    previous: Any = None
    previous_digest: str | None = None
    previous_refused: tuple[str, str] | None = None
    previous_content: str | None = None
    other_contents: tuple[str | None, ...] = ()
    #: The anchoring receipts that count, each ``(number, statement, digest, content)``, and
    #: those that do not, each ``(number, code, why)`` (R32, AR-25).
    anchor_held: tuple[tuple[int, Any, str | None, str | None], ...] = ()
    anchor_refused: tuple[tuple[int, str, str], ...] = ()
    #: AC-18: the receipts whose acceptance sits in an era whose key history was not given,
    #: weighed for nothing.
    unweighed: tuple[str, ...] = ()


def _context(inputs: Inputs) -> _Context:
    receipt = parse(inputs.receipt)
    acceptance = receipt.statement("acceptance")
    contracts = inputs.contracts if isinstance(inputs.contracts, ContractHistory) \
        else ContractHistory()
    if contracts.current_digest is None and not contracts.numbered:
        named_current = R._get(acceptance, "predicate", CURRENT_CONTRACT_EXTENSION,
                               "digest", "sha256")
        if isinstance(named_current, str):
            contracts = ContractHistory(contracts.versions, current_digest=named_current)
    record = inputs.nonce_record if isinstance(inputs.nonce_record, NonceRecord) else None
    completion = receipt.statement("completion")
    witness = receipt.statement("witness")
    line = receipt.line("completion")
    payload = decode_base64(line.envelope.get("payload")) \
        if line is not None and isinstance(line.envelope, Mapping) else None
    btype = R._get(completion, "predicate", "repository", "binding", "type")
    route = R._get(completion, "predicate", "issuer", "signingRoute")
    bundle_check = None
    if btype == BINDING_WITNESSED:
        certificate = CertificateIdentity.from_witness(witness)
    elif inputs.certificate is not None:
        certificate = inputs.certificate
    elif btype == BINDING_CERTIFICATE and line is not None and line.bundle is not None:
        certificate = certificates.claims_of(line.bundle, route)
    else:
        certificate = None
    if btype == BINDING_CERTIFICATE and line is not None and line.bundle is not None \
            and isinstance(inputs.anchors, TrustAnchors):
        roots = inputs.anchors.sigstore_roots
        bundle_check = certificates.verify_bundle(
            line.bundle, route=route,
            trusted_root=roots.get(route) if isinstance(route, str) else None,
            payload_type=line.envelope.get("payloadType")
            if isinstance(line.envelope, Mapping) else None,
            payload=payload, test_instance=inputs.anchors.sigstore_test_instance is True)
    elif line is not None and line.bundle is not None:
        anchors = inputs.anchors if isinstance(inputs.anchors, TrustAnchors) else None
        bundle_check = certificates.stage_two_check(
            line.bundle, route=route,
            trusted_root=anchors.sigstore_roots.get(route)
            if anchors is not None and isinstance(route, str) else None,
            test_instance=anchors is not None and anchors.sigstore_test_instance is True)
    history, history_problem, anchors_in_force = _key_history(inputs, acceptance)
    unweighed: list[str] = []
    others, other_digests, refused_others, other_contents = _other_receipts(inputs, history,
                                                                            unweighed)
    previous, previous_digest, previous_refused, previous_content = \
        _previous_receipt(inputs, history, unweighed)
    anchor_held, anchor_refused = _anchor_receipts(inputs, history, unweighed)
    return _Context(
        inputs=inputs,
        receipt=receipt,
        completion=completion,
        enrollment=receipt.statement("enrollment"),
        acceptance=acceptance,
        completion_digest=receipt.digest("completion"),
        enrollment_digest=receipt.digest("enrollment"),
        witness=witness,
        witness_digest=receipt.digest("witness"),
        completion_payload_digest=(hashlib.sha256(payload).hexdigest()
                                   if payload is not None else None),
        certificate=certificate,
        contracts=contracts,
        time_verified=R.parse_time(R._get(acceptance, "predicate", "timeVerified")),
        nonce_issued_at=(record.issued_at if record is not None else R.parse_time(
            R._get(acceptance, "predicate", NONCE_ISSUED_EXTENSION))),
        bundle_check=bundle_check,
        other_acceptances=others,
        refused_others=refused_others,
        other_digests=other_digests,
        history=history,
        anchors=anchors_in_force,
        key_history_problem=history_problem,
        previous=previous,
        previous_digest=previous_digest,
        previous_refused=previous_refused,
        previous_content=previous_content,
        other_contents=other_contents,
        anchor_held=anchor_held,
        anchor_refused=anchor_refused,
        unweighed=tuple(unweighed),
    )


def _key_history(inputs: Inputs, acceptance: Any
                 ) -> tuple[keyhistory.KeyHistory | None, str, Any]:
    """The key history (the pinned key alone when none was given or it cannot be used),
    why it cannot be used, and the trust anchors with the key in force at this
    acceptance's position (a chain that does not read: the pinned key)."""
    if not isinstance(inputs.anchors, TrustAnchors):
        return None, "", inputs.anchors
    pinned = inputs.anchors.plane_key
    link = R.chain_of(acceptance)
    history, problem = keyhistory.KeyHistory(pinned), ""
    # Without an acceptance whose chain reads, the history is not weighed: the pinned key
    # alone, no code from the history, and the missing line decides at stage 6
    # (R22.signature).
    if inputs.key_history is not None and link is not None:
        history, problem = keyhistory.read(
            inputs.key_history, pinned=pinned, witness_key=inputs.anchors.witness_key,
            plane_id=inputs.plane_id, repository_id=link[2] if link else None)
    at = link[0] if link else None
    line = keyhistory.plane_line(history, at)
    # Where no key is in force (AC-12), no key is taken at this acceptance's position: the
    # plane key named stays the newest, and R22.signature refuses the line.
    anchors = replace(inputs.anchors,
                      plane_key=line.acceptance[0] if line.acceptance else history.newest(),
                      plane_line=line)
    return history, problem, anchors


def _acceptance_of(data: Any, what: str, history: keyhistory.KeyHistory | None,
                   unweighed: list[str] | None = None
                   ) -> tuple[Any, str | None, tuple[str, str] | None, str | None]:
    """Of another receipt's exact bytes, only the acceptance line signed by the plane's
    acceptance key in force at that acceptance's seq: ``(statement, line digest, None,
    signed content)``, or ``(None, None, (code, why), None)``. One whose acceptance sits in
    an era whose key history was not given (AC-18) is weighed for nothing: ``(None, None,
    None, None)``, as if it were not given, and ``what`` is added to ``unweighed``."""
    if not isinstance(data, (bytes, bytearray)):
        return None, None, (C.SIGNATURE_INVALID, f"{what} is not a file's bytes"), None
    whole = over_caps(bytes(data))
    if whole:
        # Over a receipt's caps, as this receipt would be (RF-14): refused, never read.
        return None, None, (C.RECEIPT_TOO_LARGE, f"{what}: {whole}"), None
    parsed = parse(bytes(data))
    many = parsed.count("acceptance")
    if many > 1:
        # A receipt holds one acceptance line; of several, none is taken as its acceptance.
        return None, None, (C.SIGNATURE_INVALID, f"{what} holds {many} acceptance lines, and "
                                                 "a receipt holds one: none of them is "
                                                 "taken"), None
    line = parsed.line("acceptance")
    link = R.chain_of(line.statement) if line is not None else None
    if line is not None and link is not None and history is not None \
            and not history.given(link[0]):
        if unweighed is not None:
            unweighed.append(what)
        return None, None, None, None
    keys = history.keys_at(link[0] if link else None) if history is not None else ()
    if line is None or not keys or not signatures.signed_by(
            line.envelope, {str(i): key for i, key in enumerate(keys)}):
        return None, None, (C.SIGNATURE_INVALID, f"{what} has no acceptance line signed by "
                                                 "the plane's acceptance key in force at its "
                                                 "seq"), None
    return line.statement, line.digest, None, R.line_content(line.envelope)


def _previous_receipt(inputs: Inputs, history: keyhistory.KeyHistory | None,
                      unweighed: list[str] | None = None
                      ) -> tuple[Any, str | None, tuple[str, str] | None, str | None]:
    if inputs.previous_receipt is None:
        return None, None, None, None
    return _acceptance_of(inputs.previous_receipt, "the previous receipt", history, unweighed)


def _anchor_receipts(inputs: Inputs, history: keyhistory.KeyHistory | None,
                     unweighed: list[str] | None = None
                     ) -> tuple[tuple[tuple[int, Any, str | None, str | None], ...],
                                tuple[tuple[int, str, str], ...]]:
    """The anchoring receipts (AC-7): those that count, each ``(number, statement, line
    digest, signed content)``, and those that do not, each ``(number, code, why)``."""
    try:
        files = tuple(inputs.anchor_receipts or ())
    except TypeError:
        return (), ((1, C.CHAIN_LINK_MISMATCH, "the anchoring receipts are not a list"),)
    held, refused = [], []
    for number, data in enumerate(files, start=1):
        statement, digest, why, content = _acceptance_of(
            data, f"anchoring receipt {number}", history, unweighed)
        if why is not None:
            refused.append((number, why[0], why[1]))
        elif statement is not None:
            held.append((number, statement, digest, content))
    return tuple(held), tuple(refused)


def _other_receipts(inputs: Inputs, history: keyhistory.KeyHistory | None = None,
                    unweighed: list[str] | None = None
                    ) -> tuple[tuple[Any, ...], tuple[str | None, ...],
                               tuple[tuple[str, str], ...], tuple[str | None, ...]]:
    """The acceptances of the other receipts that count, their line digests (None for a
    statement given without its bytes), why the others refuse, and the signed content of
    each that counts (None for a statement given without its bytes)."""
    try:
        given = tuple(inputs.other_acceptances or ())
        files = tuple(inputs.other_receipts or ())
    except TypeError:
        return (), (), ((C.CONFLICTING_RECEIPTS, "the other receipts are not a list"),), ()
    found, digests, refused = list(given), [None] * len(given), []
    contents: list[str | None] = [None] * len(given)
    for number, data in enumerate(files, start=1):
        statement, digest, why, content = _acceptance_of(data, f"other receipt {number}",
                                                         history, unweighed)
        if why is not None:
            refused.append(why)
            continue
        if statement is None:
            continue
        found.append(statement)
        digests.append(digest)
        contents.append(content)
    return tuple(found), tuple(digests), tuple(refused), tuple(contents)


def _valid(statement: Any, kind: str) -> Any:
    """``statement`` when it matches its schema, else None: the other rules of stage 4 (R4,
    R5, R17) judge only statements that match their schema (the stage order)."""
    if statement is None or schema.validate(kind, statement):
        return None
    return statement


#: How each rule reads the input bundle. A test holds these keys to RULE_IDS.
_APPLY = {
    "R0": lambda c: R.r0_statements(receipt=c.receipt, contracts=c.contracts),
    "R1": lambda c: R.r1_receipt(c.receipt, bundle_check=c.bundle_check),
    "R2": lambda c: R.r2_signatures(receipt=c.receipt, anchors=c.anchors,
                                    bundle_check=c.bundle_check),
    "R3": lambda c: R.r3_key_status(enrollment=c.enrollment, time_verified=c.time_verified,
                                    revocations=c.inputs.revocations,
                                    completion=c.completion, anchors=c.anchors,
                                    plane_id=c.inputs.plane_id, now=c.inputs.now,
                                    max_age=c.inputs.revocation_max_age),
    "R4": lambda c: R.r4_predicate_types(_valid(c.completion, "completion"),
                                         enrollment=_valid(c.enrollment, "enrollment"),
                                         acceptance=_valid(c.acceptance, "acceptance"),
                                         witness=_valid(c.witness, "witness"),
                                         completion_required=False),
    "R5": lambda c: R.r5_subjects(_valid(c.completion, "completion"),
                                  enrollment=_valid(c.enrollment, "enrollment"),
                                  acceptance=_valid(c.acceptance, "acceptance")),
    "R6": lambda c: R.r6_subject_is_tree(c.completion, tree=c.inputs.tree),
    "R7": lambda c: R.r7_repository_binding(
        c.completion, repository=c.inputs.repository, plane_id=c.inputs.plane_id,
        enrollment=c.enrollment, enrollment_digest=c.enrollment_digest,
        certificate=c.certificate, contracts=c.contracts),
    "R8": lambda c: R.r8_level_ceiling(c.completion, enrollment=c.enrollment),
    "R9": lambda c: R.r9_level_required(c.completion, contracts=c.contracts),
    "R10": lambda c: R.r10_contract_published(c.completion, contracts=c.contracts),
    "R11": lambda c: R.r11_contract_not_tightened(c.completion, contracts=c.contracts),
    "R12": lambda c: R.r12_contract_verifiable(c.completion, contracts=c.contracts),
    "R13": lambda c: R.r13_results_cover_contract(c.completion, contracts=c.contracts),
    "R14": lambda c: R.r14_check_sources(c.completion),
    "R15": lambda c: R.r15_result_consistency(c.completion),
    "R16": lambda c: R.r16_clean_copy(c.completion),
    "R17": lambda c: R.r17_identifiers(_valid(c.completion, "completion"),
                                       enrollment=_valid(c.enrollment, "enrollment"),
                                       acceptance=_valid(c.acceptance, "acceptance"),
                                       contracts=ContractHistory(tuple(
                                           v for v in c.contracts.versions if not v.problems)),
                                       witness=_valid(c.witness, "witness")),
    "R18": lambda c: R.r18_nonce(
        c.completion, plane_id=c.inputs.plane_id, nonce_record=c.inputs.nonce_record,
        completion_digest=c.completion_digest, time_verified=c.time_verified,
        acceptance=c.acceptance, contracts=c.contracts),
    "R19": lambda c: R.r19_times(c.completion, nonce_issued_at=c.nonce_issued_at,
                                 time_verified=c.time_verified, now=c.inputs.now),
    "R20": lambda c: R.r20_issuer_profile(c.completion, contracts=c.contracts),
    "R21": lambda c: R.r21_enforcement(c.completion, contracts=c.contracts,
                                       session_record=c.inputs.session_record,
                                       acceptance=c.acceptance,
                                       repository=c.inputs.repository,
                                       plane_id=c.inputs.plane_id),
    "R22": lambda c: R.r22_acceptance(
        c.completion, c.acceptance, completion_digest=c.completion_digest,
        repository=c.inputs.repository, plane_id=c.inputs.plane_id,
        enrollment_digest=c.enrollment_digest, contracts=c.contracts,
        nonce_record=c.inputs.nonce_record, session_record=c.inputs.session_record,
        witness_digest=c.witness_digest),
    "R22.signature": lambda c: R.r22_acceptance_signature(
        acceptance_envelope=(c.receipt.line("acceptance").envelope
                             if c.receipt.line("acceptance") else None),
        anchors=c.anchors, receipt=c.receipt, key_history_problem=c.key_history_problem,
        key_history_untrusted=getattr(c.history, "untrusted", "") or "",
        unweighed=c.unweighed),
    "R23": lambda c: R.r23_receipt_history(c.acceptance, others=c.other_acceptances,
                                           refused_others=c.refused_others,
                                           now=c.inputs.now,
                                           own_digest=c.receipt.digest("acceptance"),
                                           other_digests=c.other_digests,
                                           previous=c.previous,
                                           previous_digest=c.previous_digest,
                                           history=c.history,
                                           own_content=_own_content(c),
                                           other_contents=c.other_contents,
                                           previous_content=c.previous_content,
                                           anchors=c.anchor_held),
    "R24": lambda c: R.r24_legacy_receipt(is_legacy=False, newly_shipped=False, now=None),
    "R25": lambda c: R.r25_check_outputs(c.completion, outputs=c.inputs.outputs),
    "R26": lambda c: R.r26_signer(c.completion, certificate=c.certificate,
                                  contracts=c.contracts),
    "R27": lambda c: R.r27_runner(c.completion, certificate=c.certificate,
                                  contracts=c.contracts),
    "R28": lambda c: R.r28_trigger(c.completion, certificate=c.certificate,
                                   contracts=c.contracts),
    "R29": lambda c: R.r29_run(c.completion, certificate=c.certificate,
                               acceptance=c.acceptance, nonce_record=c.inputs.nonce_record,
                               commit=c.inputs.commit),
    "R30": lambda c: R.r30_signing_route(c.completion, certificate=c.certificate,
                                         contracts=c.contracts),
    "R31": lambda c: R.r31_witness(c.completion, witness=c.witness,
                                   completion_payload_digest=c.completion_payload_digest,
                                   plane_id=c.inputs.plane_id, acceptance=c.acceptance,
                                   witness_key=c.inputs.anchors.witness_key
                                   if isinstance(c.inputs.anchors, TrustAnchors) else None),
    "R32": lambda c: R.r32_chain_link(c.acceptance, previous=c.previous,
                                      previous_digest=c.previous_digest,
                                      previous_refused=c.previous_refused,
                                      given=c.inputs.previous_receipt is not None
                                      and "the previous receipt" not in c.unweighed,
                                      own_digest=c.receipt.digest("acceptance"),
                                      history=c.history,
                                      own_content=_own_content(c),
                                      previous_content=c.previous_content,
                                      anchors=c.anchor_held,
                                      anchors_refused=c.anchor_refused),
}


def _own_content(c: _Context) -> str | None:
    """This receipt's acceptance line's signed content."""
    line = c.receipt.line("acceptance")
    return R.line_content(line.envelope) if line is not None else None


def _at_stage(result: R.RuleResult, first: int) -> R.RuleResult:
    """``result`` as the stage order reports it when ``first`` is the first stage with a
    fault: only that stage's codes; a rule of a later stage, or one whose faults are all
    later, is not run."""
    here = tuple(sorted({code for stage, code in R.stage_faults(result) if stage == first}))
    if here:
        return replace(result, codes=here)
    if result.status == R.REFUSED or R.RULE_STAGE[result.rule] > first:
        return R.RuleResult(result.rule, R.NOT_CHECKED, (),
                            NOT_RUN_LATER.format(stage=first, name=R.STAGES[first]),
                            NEEDS_EARLIER_STAGE, result.facts)
    return result


def evaluate(inputs: Inputs, *, partial: bool = False) -> Verdict:
    """Run every rule against ``inputs`` and decide. Never raises on the content
    of the receipt or the contracts."""
    if not isinstance(inputs, Inputs):
        raise TypeError("evaluate() takes an Inputs bundle")
    ctx = _context(inputs)
    # Every rule's codes, and the verdict's, are in sorted order.
    results = tuple(replace(r, codes=tuple(sorted(set(r.codes))))
                    for r in (_APPLY[rule.id](ctx) for rule in R.RULES))
    if ctx.receipt.kind_problems:
        # RF-11: a receipt that does not hold exactly one completion, or holds two
        # statements of one known kind, has no reading to judge. Only the reader's own
        # rules (R0, R1) give codes; every other rule is not run.
        results = tuple(r if r.rule in UNREAD_RULES else
                        R.RuleResult(r.rule, R.NOT_CHECKED, (), NOT_RUN, NEEDS_ONE_READING)
                        for r in results)
    counts = Counter(result.rule for result in results)
    if set(counts) != R.RULE_IDS or any(n != 1 for n in counts.values()) \
            or {rule.id for rule in R.RULES} != R.RULE_IDS:
        raise RuntimeError("the rule table does not give exactly one result per rule id")
    # The stage order: the codes of the first stage with any fault, and nothing later.
    faults = [fault for result in results for fault in R.stage_faults(result)]
    first = min((stage for stage, _ in faults), default=None)
    if first is not None:
        results = tuple(_at_stage(r, first) for r in results)
    codes: list[str] = [code for stage, code in faults if stage == first]
    if first is None or first == R.VERDICT_STAGE:
        if R._get(ctx.completion, "predicate", "result") == "FAILED":
            codes.append(C.COMPLETION_FAILED)
        acceptance_codes = R._get(ctx.acceptance, "predicate", R.REASON_CODES_EXTENSION)
        if R._get(ctx.acceptance, "predicate", "verificationResult") == "FAILED" \
                and isinstance(acceptance_codes, list):
            codes.extend(c for c in acceptance_codes if R._member(c, C.ACCEPTANCE_REASON_CODES))
    codes = sorted(set(codes))
    not_checked = tuple(r.rule for r in results if r.status == R.NOT_CHECKED)
    by_id = {r.rule: r for r in results}
    passed = (
        R._get(ctx.completion, "predicate", "result") == "PASSED"
        and R._get(ctx.acceptance, "predicate", "verificationResult") == "PASSED"
        and (by_id["R23"].facts or {}).get("decided") == "PASSED"
    )
    if codes or not passed:
        # Not passed with no code cannot happen while R22 and R23 hold; refuse anyway.
        outcome = REFUSED
        codes = codes or [C.ACCEPTANCE_MISMATCH]
    elif not_checked:
        needs = {r.needs for r in results if r.status == R.NOT_CHECKED}
        if needs & BLOCKING:
            outcome = INCOMPLETE
        elif partial or needs <= {R.NEEDS_REVOCATION_LIST, R.NEEDS_PREVIOUS_RECEIPT,
                                  R.NEEDS_ANCHORING_PATH, R.NEEDS_ERA_HISTORY}:
            outcome = PARTIAL
        else:
            outcome = INCOMPLETE
    elif all(r.status == R.OK for r in results):
        outcome = ACCEPTED
    else:
        outcome = REFUSED
        codes = [C.ACCEPTANCE_MISMATCH]
    r21 = by_id["R21"]
    window = None
    required = None
    if r21.status == R.OK and isinstance(r21.facts, Mapping) and "window" in r21.facts:
        window = r21.facts["window"]
        required = window is not None
    return Verdict(outcome, results, tuple(codes), not_checked, window, required,
                   first if first is not None else (R.VERDICT_STAGE if codes else None))
