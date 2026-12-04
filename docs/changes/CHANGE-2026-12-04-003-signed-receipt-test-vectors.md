# Change Record

- **Date:** 2026-12-04
- **Type:** test vectors + generator
- **Scope:** ZTIP 2.0 development; nothing released

## Why

An implementer of a ZTIP verifier, and the conformance suite, need receipts with a known
answer: one that passes for each level and route, and one that is refused for each reason
code, for both git object formats.

## What changed

`vectors/v2/`, written by `scripts/build-v2-vectors.py` (`--check` fails if any file differs
or is not written by it):

- passing receipts for early warning, level 1, level 2 plane-witnessed and level 2
  public-good (ACCEPTED), and the level 2 GitHub route (INCOMPLETE: needs the
  timestamp-capable helper), each for a SHA-1 and a SHA-256 tree;
- one receipt for every one of the 45 acceptance reason codes, each for both tree sizes,
  giving exactly that code. Each starts from a passing receipt, changes one thing and is
  linked and signed again. Six codes can only be seen in the plane's records, or never
  alone offline; their vectors are receipts the plane filed FAILED with that code, and three
  companion vectors show those three detected offline with `STATEMENT_INVALID`;
- `manifest.json` with each receipt's exact `ztip verify-receipt` flags and the verdict,
  codes and exit code it must give, and `README.md`, the table from each code to its vectors.

`.gitattributes` marks `vectors/` and `examples/v2/` as never to be line-ending converted:
every digest and signature in them covers exact bytes, and one vector holds a CR on purpose.

Every key is a published test key (RFC 8032 section 7.1, and the labels in
`scripts/v2_mock_sigstore.py`). Certificate-route receipts come from the in-process stand-in
for a Sigstore instance, never from a public service.

## Validation

- `tests/test_v2_vectors.py`: the generator's `--check`; every reason code has an exact
  vector for both tree sizes; every vector, run through `ztip verify-receipt`, gives exactly
  its verdict, codes and exit code; the table lists every code and vector.
- `python -m pytest tests/` green; generators in `--check` mode; `pyflakes` clean.
