"""Offline verification of a ZTIP 2.0 receipt, as ``ztip verify-receipt`` runs it.

:func:`verify_receipt` takes everything as bytes and values (no paths, no
network, no clock of its own) and returns a :class:`Report`: the one verdict
from :func:`ztip.v2.verdict.evaluate`, with the level, the signing route, who
signed each line, the covered enforcement window, the revocation list's age,
every rule's result, and everything that was not checked, in plain words.
:func:`as_text` and :func:`as_json` render it. The command
(``ztip.v2.command``) reads the files, pins the trust anchors and maps the
verdict to an exit code.

Every value printed by :func:`as_text` that a receipt, a contract, a revocation
list, a certificate or a file name controls goes through the one output
function, :func:`ztip.v2.display.show`. The verdict is the last line, alone, one
of the four words. A reader takes the verdict from the exit code or the JSON,
never by searching the text.

The verifier must never be obtained from the party being audited: install it
from the public package index, pinned by hash (README, "Verifying a receipt").
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Mapping, Sequence

from . import keyhistory
from . import rules as R
from .display import fold, show
from .limits import (
    EXIT_ACCEPTED,
    EXIT_BAD_INPUT,
    EXIT_INCOMPLETE,
    EXIT_INTERNAL_ERROR,
    EXIT_PARTIAL,
    EXIT_REFUSED,
)
from .model import ContractHistory, ContractVersion, JudgedRepository, TrustAnchors
from .receipt import parse
from .signatures import key_id, signed_by
from .statements import (
    BINDING_CERTIFICATE,
    BINDING_ENROLLMENT,
    BINDING_WITNESSED,
    EARLY_WARNING,
    LEVEL_1,
    LEVEL_2,
)
from .verdict import ACCEPTED, INCOMPLETE, PARTIAL, REFUSED, Inputs, Verdict, evaluate

#: Exit codes of ``ztip verify-receipt``. 0 means ACCEPTED and nothing else. 2 is
#: bad input: something the auditor supplied about themselves (a flag, a path, an
#: anchor file), and also help and version. 5 is an internal error: no verdict.
EXIT_CODES = {ACCEPTED: EXIT_ACCEPTED, REFUSED: EXIT_REFUSED, INCOMPLETE: EXIT_INCOMPLETE,
              PARTIAL: EXIT_PARTIAL}

#: The level values the protocol defines; anything else is printed as unknown.
KNOWN_LEVELS = (EARLY_WARNING, LEVEL_1, LEVEL_2)

#: Rules that judge the claims of the signing certificate. On a certificate route
#: whose bundle was not verified they are "claims read, certificate NOT
#: verified", never "ok".
CLAIM_RULES = ("R7", "R26", "R27", "R28", "R29", "R30")
UNVERIFIED_CLAIMS = "claims read, certificate NOT verified"
UNVERIFIED_CLAIMS_JSON = "claims-read-not-verified"

#: What a receipt never shows, whatever the rules found: printed with every verdict.
ALWAYS_NOT_CHECKED = (
    "whether the checks test anything useful",
    "failed receipts that were never submitted to the plane, or that the holder does not have",
    "merges that bypassed the plane's check (the plane's branch audit shows those)",
)

#: The longest rule detail printed whole.
_DETAIL = 400


@dataclass(frozen=True)
class Report:
    """One verification: the verdict and what a reader needs to understand it.

    ``level`` is the level the completion claims, whatever its value; the
    renderers print anything but the three known values as unknown.
    ``claims_unverified`` is true on a certificate route whose bundle was not
    verified. ``revocation`` is the revocation list's issue time and age at the
    verifier's clock, when a list was read."""

    verdict: Verdict
    level: Any
    route: str | None
    plane_id: str
    plane_key_id: str
    time_verified: str | None
    tree: str | None
    signers: Mapping[str, str]
    not_checked: tuple[tuple[str, str], ...]
    limits: tuple[str, ...]
    claims_unverified: bool = False
    revocation: Mapping[str, Any] | None = None
    revocation_given: bool = False

    @property
    def outcome(self) -> str:
        return self.verdict.outcome

    @property
    def exit_code(self) -> int:
        return EXIT_CODES[self.verdict.outcome]


def verify_receipt(receipt: bytes, *, repository: JudgedRepository, plane_id: str,
                   anchors: TrustAnchors, contracts: Sequence[bytes] = (),
                   tree: str | None = None, commit: str | None = None,
                   revocations: bytes | None = None,
                   revocation_max_age: timedelta = R.DEFAULT_REVOCATION_MAX_AGE,
                   outputs: Mapping[str, bytes] | None = None,
                   other_receipts: Sequence[bytes] = (),
                   other_acceptances: Sequence[Any] = (), now: datetime,
                   previous_receipt: bytes | None = None,
                   key_history: bytes | Sequence[bytes] | None = None,
                   anchor_receipts: Sequence[bytes] = (),
                   partial: bool = False) -> Report:
    """Judge ``receipt`` offline. ``contracts`` are contract files' exact bytes;
    which one is current comes from the plane's signed acceptance.
    ``other_receipts`` are other receipt files for the same tree (rule R23): each
    counts only if its acceptance line verifies under the plane's acceptance key,
    and one that does not refuses the verdict. ``previous_receipt`` is the receipt
    holding the repository's previous acceptance (rule R32); without it a chain link
    above seq 0 is not checked. ``key_history`` is the plane's key history, followed
    from the pinned key: one file's bytes, or a sequence of files, one for each era (AC-17). ``anchor_receipts`` hold the anchoring path of an acceptance
    signed by a retired key (AC-7); without the whole path the verdict is at best
    PARTIAL. Never raises on the content of the receipt, the contracts, the revocation
    list, the other, previous or anchoring receipts or the key history."""
    history = ContractHistory(tuple(ContractVersion.from_bytes(c) for c in contracts))
    verdict = evaluate(Inputs(receipt=receipt, repository=repository, plane_id=plane_id,
                              contracts=history, tree=tree, commit=commit,
                              outputs=outputs, other_acceptances=tuple(other_acceptances),
                              other_receipts=tuple(other_receipts), now=now,
                              revocations=revocations, revocation_max_age=revocation_max_age,
                              anchors=anchors, previous_receipt=previous_receipt,
                              key_history=(key_history if key_history is None or
                                           isinstance(key_history, (bytes, bytearray))
                                           else tuple(key_history)),
                              anchor_receipts=tuple(anchor_receipts)),
                       partial=partial)
    parsed = parse(receipt)
    completion = parsed.statement("completion")
    acceptance = parsed.statement("acceptance")
    level = R._get(completion, "predicate", "assurance", "level")
    btype = R._get(completion, "predicate", "repository", "binding", "type")
    route = _route(completion)
    by_id = {r.rule: r for r in verdict.results}
    signers = dict((by_id["R2"].facts or {}).get("signers", {}))
    not_checked = tuple((r.rule, r.detail) for r in verdict.results
                        if r.status == R.NOT_CHECKED)
    limits = list(ALWAYS_NOT_CHECKED)
    if level == EARLY_WARNING:
        limits.append("that anyone but the developer's own account signed: at early warning "
                      "the agent can read the signing key (Early warning: not proof)")
    if btype == BINDING_ENROLLMENT:
        limits.append("whether the plane is honest: below level 2 the plane operator is a "
                      "trust root by construction")
    if btype == BINDING_WITNESSED:
        limits.append("the build's identity independently of the plane: on the "
                      "plane-witnessed route the plane checked the build's token")
    claims_unverified = btype == BINDING_CERTIFICATE and "completion" not in signers
    if btype == BINDING_CERTIFICATE:
        limits.append("revocations in the signing instance's trust root since the snapshot "
                      "the verifier was given")
        if claims_unverified:
            limits.append("the signing certificate: its claims were read and judged, but the "
                          "certificate, its chain and its timestamp were NOT verified")
    if isinstance(repository, JudgedRepository) and repository.id is None \
            and level != LEVEL_2:
        limits.append("repository not checked by its numeric id: no --repository-id was "
                      "given, so the contract's repository id was not compared (optional "
                      "below level 2)")
    r32 = by_id["R32"]
    if r32.status == R.NOT_CHECKED and r32.needs == R.NEEDS_PREVIOUS_RECEIPT:
        link = R.chain_of(acceptance)
        limits.append(f"link not checked: no previous receipt was given, so the chain link of "
                      f"{R.where(link[0]) if link else 'seq ?'} to the repository's previous "
                      "acceptance "
                      "was not compared, and acceptances taken out of the chain would not show")
    if r32.status == R.NOT_CHECKED:
        # acceptance-v1.md, AC-7: an acceptance signed by a retired key without its path.
        for part in r32.detail.split("; "):
            if part.startswith(R.NOT_ANCHORED):
                limits.append(f"{part}: give the anchoring receipts up to the acceptance the "
                              "key change's fork marker names")
            elif part.startswith(R.BEFORE_BREAK):
                limits.append(f"{part}; the receipts before a break are another chain, and "
                              "anchoring stops at a break")
    era_parts = [r.detail for r in verdict.results
                 if r.status == R.NOT_CHECKED and r.needs == R.NEEDS_ERA_HISTORY]
    if era_parts:
        # acceptance-v1.md, AC-18: one line, whatever was not checked in an era not given.
        head = era_parts[0].split(": ", 1)[0]
        limits.append(f"{head}: " + "; ".join(p.split(": ", 1)[-1] for p in era_parts)
                      + "; give the history of every era from the receipt's own era up to "
                      "the era of the key you pin")
    link = R.chain_of(acceptance)
    if key_history is not None and link is not None:
        # acceptance-v1.md, AC-13: every break of a key history weighed, whatever the verdict.
        weighed, problem = keyhistory.read(
            key_history, pinned=anchors.plane_key, witness_key=anchors.witness_key,
            plane_id=plane_id, repository_id=link[2])
        if not problem:
            held = _held_lines(parsed, link[2], weighed, previous_receipt, anchor_receipts,
                               other_receipts)
            for one in weighed.breaks():
                # AC-15: the last acceptance the break says the plane holds in the era it
                # ends, compared with the one the verifier holds there, when it holds one.
                there = held.get((one.era, one.seq - 1), set()) if one.seq > 0 else set()
                compared = "" if not there else (
                    ", last held acceptance held" if one.last in there
                    else ", last held acceptance not the one held")
                limits.append(f"chain break at era {one.era} seq {one.seq} ({one.reason})"
                              f"{compared}: a new chain starts at era {one.era + 1} seq 0 "
                              "under a key the verifier pins anew, and no path across it is "
                              "continuous")
    if key_history is None:
        # Whatever the seq, the genesis included (verifier.md, --key-history).
        limits.append("key changes not followed: no key history was given, so the pinned key "
                      f"was taken as in force at every seq ({_seq_text(link)}); a key the "
                      "plane retired would not show (pin the newest key, or give the history)")
    time_verified = R._get(acceptance, "predicate", "timeVerified")
    issued = (by_id["R3"].facts or {}).get("revocationList")
    revocation = None
    if isinstance(issued, datetime):
        age = now - issued
        revocation = {"issuedOn": _iso(issued), "ageSeconds": int(age.total_seconds()),
                      "ageDays": age.days, "maxAgeDays": revocation_max_age.days}
    return Report(
        verdict=verdict,
        level=level,
        route=route,
        plane_id=plane_id,
        plane_key_id=key_id(anchors.plane_key),
        time_verified=time_verified if R.parse_time(time_verified) else None,
        tree=R._single_tree(completion),
        signers=signers,
        not_checked=not_checked,
        limits=tuple(limits),
        claims_unverified=claims_unverified,
        revocation=revocation,
        revocation_given=revocations is not None,
    )


def _route(completion: Any) -> str | None:
    btype = R._get(completion, "predicate", "repository", "binding", "type")
    if btype == BINDING_ENROLLMENT:
        return "gate key"
    route = R._get(completion, "predicate", "issuer", "signingRoute")
    if isinstance(route, str) and R._member(route, {"github", "public-good", "plane-witnessed"}):
        return route
    return None


def acceptances_of(receipts: Sequence[bytes], anchors: TrustAnchors) -> tuple[list[Any], str]:
    """The acceptance statements of other receipts for the same tree (rule R23),
    each only if its acceptance line verifies under the plane's acceptance key.
    Returns ``(acceptances, "")`` or ``([], why)`` for the first one that does not.
    The verdict does the same itself for ``Inputs.other_receipts``."""
    found = []
    for number, data in enumerate(receipts, start=1):
        line = parse(data).line("acceptance")
        if line is None or "plane" not in signed_by(line.envelope,
                                                    {"plane": anchors.plane_key}):
            return [], (f"other receipt {number} has no acceptance line signed by the plane's "
                        "acceptance key")
        found.append(line.statement)
    return found, ""


def _level_known(report: Report) -> bool:
    return isinstance(report.level, str) and report.level in KNOWN_LEVELS


def _level_label(report: Report) -> str:
    if report.level is None:
        return "unknown (none given)"
    if not _level_known(report):
        return f'unknown "{show(report.level)}"'
    if report.level == LEVEL_2:
        if report.route == "plane-witnessed":
            return "level-2 (plane-witnessed: identity checked by the plane)"
        return f"level-2 (platform-signed, {report.route} route)" if report.route \
            else "level-2"
    if report.level == EARLY_WARNING:
        return "early-warning (Early warning: not proof)"
    return report.level


def _window(report: Report) -> dict | None:
    window = report.verdict.window
    if window is None:
        return None
    start, end = window
    return {"from": _iso(start), "to": _iso(end),
            "seconds": int((end - start).total_seconds())}


def _iso(when: datetime) -> str:
    text = when.strftime("%Y-%m-%dT%H:%M:%S")
    if when.microsecond:
        text += f".{when.microsecond:06d}".rstrip("0")
    return text + "Z"


def _enforcement(report: Report) -> str:
    if report.verdict.window is not None:
        return "covered"
    if report.verdict.enforcement_required is False:
        return "not required by the contract"
    return "not established"


def _status(report: Report, result: R.RuleResult) -> tuple[str, str]:
    """A rule's result for the text and for the JSON."""
    if result.status == R.OK and report.claims_unverified and result.rule in CLAIM_RULES:
        return UNVERIFIED_CLAIMS, UNVERIFIED_CLAIMS_JSON
    return ({R.OK: "ok", R.REFUSED: "REFUSED", R.NOT_CHECKED: "not checked"}[result.status],
            result.status)


def _signers(report: Report) -> dict:
    return {kind: signer for kind, signer in report.signers.items()}


def as_json(report: Report) -> dict:
    """The report as a JSON-ready object (``--json``)."""
    verdict = report.verdict
    known = _level_known(report)
    document = {
        "verdict": verdict.outcome,
        "exitCode": report.exit_code,
        "level": report.level if known else "unknown",
        "route": report.route,
        "certificate": (None if report.route not in ("github", "public-good")
                        else UNVERIFIED_CLAIMS_JSON if report.claims_unverified
                        else "verified"),
        "plane": {"id": report.plane_id, "acceptanceKey": report.plane_key_id},
        "timeVerified": report.time_verified,
        "tree": report.tree,
        "enforcement": _enforcement(report),
        "window": _window(report),
        "revocationList": dict(report.revocation) if report.revocation else None,
        "codes": list(verdict.codes),
        "signers": _signers(report),
        "rules": [{"id": r.rule, "result": _status(report, r)[1], "codes": list(r.codes),
                   "detail": r.detail} for r in verdict.results],
        "notChecked": [{"rule": rule, "detail": detail} for rule, detail in report.not_checked],
        "limits": list(report.limits),
    }
    if not known and report.level is not None:
        document["levelClaimed"] = show(report.level)
    return document


def as_text(report: Report, *, receipt_name: str = "") -> str:
    """The report in plain words: what was judged, one line per rule, the window,
    the revocation list's age, everything not checked, a summary, and last, alone
    on its line, the verdict (``ACCEPTED``, ``REFUSED``, ``INCOMPLETE`` or
    ``PARTIAL``). Every value is printed through :func:`ztip.v2.display.show`,
    and every line is folded to :data:`ztip.v2.display.REPORT_WIDTH` columns, so
    every line but the verdict that is longer goes on indented."""
    verdict = report.verdict
    out = []
    if receipt_name:
        out.append(f"receipt      {show(receipt_name)}")
    out.append(f"level        {_level_label(report)}")
    out.append(f"route        {show(report.route or 'unknown')}")
    if report.claims_unverified:
        out.append(f"certificate  {UNVERIFIED_CLAIMS}")
    out.append(f"plane        {show(report.plane_id)}, acceptance key "
               f"{show(report.plane_key_id)}")
    for kind in ("enrollment", "completion", "witness", "acceptance"):
        if kind in report.signers:
            out.append(f"signed       {kind}: {show(report.signers[kind])}")
    for result in verdict.results:
        status = _status(report, result)[0]
        codes = f" [{', '.join(show(c) for c in result.codes)}]" if result.codes else ""
        detail = f"  {show(result.detail, _DETAIL)}" if result.detail \
            and status != UNVERIFIED_CLAIMS else ""
        out.append(f"{show(result.rule):<14}{status}{codes}{detail}")
    window = _window(report)
    if window is not None:
        start, end = verdict.window
        out.append(f"window       enforcement covered {window['from']} to {window['to']} "
                   f"({_duration(end - start)})")
    else:
        out.append(f"window       runtime enforcement {_enforcement(report)}")
    out.append("revocations  " + _revocation_line(report))
    items = [f"{show(rule)}: {show(detail, _DETAIL)}" for rule, detail in report.not_checked]
    items.extend(report.limits)
    for i, item in enumerate(items):
        out.append(("NOT CHECKED  " if i == 0 else "             ") + item)
    if verdict.outcome == ACCEPTED:
        summary = f"{_level_label(report)}, accepted by plane {show(report.plane_id)}"
        if report.time_verified:
            summary += f" at {show(report.time_verified)}"
    elif verdict.outcome == REFUSED:
        summary = "refused: " + ", ".join(show(c) for c in verdict.codes)
    else:
        label = "partial" if verdict.outcome == PARTIAL else "not accepted"
        summary = f"{label}: not checked " + ", ".join(show(r) for r in verdict.not_checked)
    out.append(f"summary      {summary}")
    lines = [folded for line in out for folded in fold(line)]
    lines.append(_verdict_word(verdict.outcome))
    return "\n".join(lines) + "\n"


def _verdict_word(outcome: str) -> str:
    """The last line: exactly one of the four verdict words."""
    if outcome not in EXIT_CODES:
        raise ValueError("not a verdict")
    return outcome


def _revocation_line(report: Report) -> str:
    if report.revocation is not None:
        r = report.revocation
        span = timedelta(seconds=max(r["ageSeconds"], 0))
        age = (f"{r['ageDays']} days old ({_duration(span)})" if r["ageSeconds"] >= 0
               else f"dated {_duration(-timedelta(seconds=r['ageSeconds']))} after the "
                    "verifier's clock")
        return (f"list issued {r['issuedOn']}, {age} at the verifier's clock "
                f"(maximum {r['maxAgeDays']} days)")
    if not report.revocation_given:
        return "no list was given: revocation not checked"
    return "the list given could not be used (see R3)"


def _duration(span) -> str:
    seconds = int(span.total_seconds())
    if seconds < 0:
        return "negative"
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, seconds = divmod(rest, 60)
    parts = [f"{days} d" if days else "", f"{hours} h" if hours else "",
             f"{minutes} min" if minutes else "", f"{seconds} s" if seconds or not
             (days or hours or minutes) else ""]
    return " ".join(p for p in parts if p)


__all__ = ["Report", "verify_receipt", "acceptances_of", "as_json", "as_text", "EXIT_CODES",
           "EXIT_BAD_INPUT", "EXIT_INTERNAL_ERROR", "PARTIAL", "INCOMPLETE"]


def _seq_text(link) -> str:
    """This acceptance's position, for the report, or what stands in for it."""
    return f"this acceptance is {R.where(link[0])}" if link is not None \
        else "no acceptance was read"


def _held_lines(parsed: Any, repository: Any, history: keyhistory.KeyHistory,
                previous_receipt: bytes | None, anchor_receipts: Sequence[bytes],
                other_receipts: Sequence[bytes]) -> dict[tuple[int, int], set[str]]:
    """AC-15: the acceptances the verifier holds as lines for the repository, by chain
    position: this receipt's, and of the previous, anchoring and other receipts those whose
    acceptance line the key in force at its position signs."""
    from .verdict import _acceptance_of
    held: dict[tuple[int, int], set[str]] = {}

    def keep(statement: Any, digest: str | None) -> None:
        link = R.chain_of(statement)
        if link is not None and digest is not None and link[2] == repository:
            held.setdefault(link[0], set()).add(digest)

    line = parsed.line("acceptance")
    if line is not None:
        keep(line.statement, line.digest)
    files = ([previous_receipt] if previous_receipt is not None else []) \
        + list(anchor_receipts or ()) + list(other_receipts or ())
    for data in files:
        statement, digest, refused, _ = _acceptance_of(data, "a receipt", history)
        if refused is None:
            keep(statement, digest)
    return held
