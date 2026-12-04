"""Offline verification of a ZTIP 2.0 receipt, as ``ztip verify-receipt`` runs it.

:func:`verify_receipt` takes everything as bytes and values (no paths, no
network, no clock of its own) and returns a :class:`Report`: the one verdict
from :func:`ztip.v2.verdict.evaluate`, with the level, the signing route, who
signed each line, the covered enforcement window, every rule's result, and
everything that was not checked, in plain words. :func:`as_text` and
:func:`as_json` render it. The command (``ztip.cli``) reads the files, pins the
trust anchors and maps the verdict to an exit code.

The verifier must never be obtained from the party being audited: install it
from the public package index, pinned by hash (README, "Verifying a receipt").
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Mapping, Sequence

from . import rules as R
from .model import ContractHistory, ContractVersion, JudgedRepository, TrustAnchors
from .receipt import parse
from .signatures import key_id, signed_by
from .statements import (
    BINDING_CERTIFICATE,
    BINDING_ENROLLMENT,
    BINDING_WITNESSED,
    EARLY_WARNING,
    LEVEL_2,
    ROUTE_GITHUB,
)
from .verdict import ACCEPTED, INCOMPLETE, PARTIAL, REFUSED, Inputs, Verdict, evaluate

#: Exit codes of ``ztip verify-receipt``. 2 is a bad input (a file that cannot be
#: read, a key that is not the one its fingerprint names, a malformed flag).
EXIT_CODES = {ACCEPTED: 0, REFUSED: 1, INCOMPLETE: 3, PARTIAL: 4}
EXIT_BAD_INPUT = 2

#: What a receipt never shows, whatever the rules found: printed with every verdict.
ALWAYS_NOT_CHECKED = (
    "whether the checks test anything useful",
    "failed receipts that were never submitted to the plane, or that the holder does not have",
    "merges that bypassed the plane's check (the plane's branch audit shows those)",
)


@dataclass(frozen=True)
class Report:
    """One verification: the verdict and what a reader needs to understand it."""

    verdict: Verdict
    level: str | None
    route: str | None
    plane_id: str
    plane_key_id: str
    time_verified: str | None
    tree: str | None
    signers: Mapping[str, str]
    not_checked: tuple[tuple[str, str], ...]
    limits: tuple[str, ...]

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
                   outputs: Mapping[str, bytes] | None = None,
                   other_acceptances: Sequence[Any] = (), now: datetime,
                   partial: bool = False) -> Report:
    """Judge ``receipt`` offline. ``contracts`` are contract files' exact bytes;
    which one is current comes from the plane's signed acceptance. Never raises
    on the content of the receipt, the contracts or the revocation list."""
    history = ContractHistory(tuple(ContractVersion.from_bytes(c) for c in contracts))
    verdict = evaluate(Inputs(receipt=receipt, repository=repository, plane_id=plane_id,
                              contracts=history, tree=tree, commit=commit,
                              outputs=outputs, other_acceptances=tuple(other_acceptances),
                              now=now, revocations=revocations, anchors=anchors),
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
    if btype == BINDING_CERTIFICATE:
        limits.append("revocations in the signing instance's trust root since the snapshot "
                      "the verifier was given")
    time_verified = R._get(acceptance, "predicate", "timeVerified")
    return Report(
        verdict=verdict,
        level=level if isinstance(level, str) else None,
        route=route,
        plane_id=plane_id,
        plane_key_id=key_id(anchors.plane_key),
        time_verified=time_verified if R.parse_time(time_verified) else None,
        tree=R._single_tree(completion),
        signers=signers,
        not_checked=not_checked,
        limits=tuple(limits),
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
    Returns ``(acceptances, "")`` or ``([], why)`` for the first one that does not."""
    found = []
    for number, data in enumerate(receipts, start=1):
        line = parse(data).line("acceptance")
        if line is None or "plane" not in signed_by(line.envelope,
                                                    {"plane": anchors.plane_key}):
            return [], (f"other receipt {number} has no acceptance line signed by the plane's "
                        "acceptance key")
        found.append(line.statement)
    return found, ""


def _level_label(report: Report) -> str:
    if report.level is None:
        return "unknown"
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


def as_json(report: Report) -> dict:
    """The report as a JSON-ready object (``--json``)."""
    verdict = report.verdict
    return {
        "verdict": verdict.outcome,
        "exitCode": report.exit_code,
        "level": report.level,
        "route": report.route,
        "plane": {"id": report.plane_id, "acceptanceKey": report.plane_key_id},
        "timeVerified": report.time_verified,
        "tree": report.tree,
        "enforcement": _enforcement(report),
        "window": _window(report),
        "codes": list(verdict.codes),
        "signers": dict(report.signers),
        "rules": [{"id": r.rule, "result": r.status, "codes": list(r.codes),
                   "detail": r.detail} for r in verdict.results],
        "notChecked": [{"rule": rule, "detail": detail} for rule, detail in report.not_checked],
        "limits": list(report.limits),
    }


def as_text(report: Report, *, receipt_name: str = "") -> str:
    """The report in plain words, one line per rule, then the verdict and
    everything not checked."""
    verdict = report.verdict
    out = []
    if receipt_name:
        out.append(f"receipt      {_safe(receipt_name)}")
    out.append(f"level        {_level_label(report)}")
    out.append(f"route        {report.route or 'unknown'}")
    out.append(f"plane        {_safe(report.plane_id)}, acceptance key {report.plane_key_id}")
    for kind in ("enrollment", "completion", "witness", "acceptance"):
        if kind in report.signers:
            out.append(f"signed       {kind}: {report.signers[kind]}")
    for result in verdict.results:
        status = {"ok": "ok", "refused": "REFUSED", "not_checked": "not checked"}[result.status]
        codes = f" [{', '.join(result.codes)}]" if result.codes else ""
        detail = f"  {_clean(result.detail)}" if result.detail else ""
        out.append(f"{result.rule:<14}{status}{codes}{detail}")
    window = _window(report)
    if window is not None:
        start, end = verdict.window
        out.append(f"window       enforcement covered {window['from']} to {window['to']} "
                   f"({_duration(end - start)})")
    else:
        out.append(f"window       runtime enforcement {_enforcement(report)}")
    line = f"{verdict.outcome:<13}{_level_label(report)}"
    if verdict.outcome == ACCEPTED:
        line += f", accepted by plane {_safe(report.plane_id)}"
        if report.time_verified:
            line += f" at {report.time_verified}"
    elif verdict.codes:
        line += ": " + ", ".join(verdict.codes)
    out.append(line)
    items = [f"{rule}: {_clean(detail)}" for rule, detail in report.not_checked]
    if report.route == ROUTE_GITHUB and not any(
            "timestamp-capable helper" in item for item in items):
        items.append("the GitHub instance's certificate chain and signed timestamp: needs the "
                     "timestamp-capable helper")
    items.extend(report.limits)
    for i, item in enumerate(items):
        out.append(("NOT CHECKED  " if i == 0 else "             ") + item)
    return "\n".join(out) + "\n"


def _duration(span) -> str:
    seconds = int(span.total_seconds())
    if seconds < 0:
        return "negative"
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, seconds = divmod(rest, 60)
    parts = [f"{days} d" if days else "", f"{hours} h" if hours else "",
             f"{minutes} min" if minutes else "", f"{seconds} s"]
    return " ".join(p for p in parts if p)


def _clean(text: str) -> str:
    """A detail line as one printable ASCII line: anything else is escaped, so a
    value from a statement can never print a line that looks like a verdict."""
    return text if text.isprintable() and text.isascii() else json.dumps(text)[1:-1]


def _safe(value: Any) -> str:
    text = value if isinstance(value, str) else repr(value)
    return text if text.isprintable() and text.isascii() else json.dumps(text)


__all__ = ["Report", "verify_receipt", "acceptances_of", "as_json", "as_text", "EXIT_CODES",
           "EXIT_BAD_INPUT", "PARTIAL", "INCOMPLETE"]
