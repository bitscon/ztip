"""ZTIP 2.0: signed completion receipts (in development).

A ZTIP 2.0 receipt is up to three in-toto statements in DSSE envelopes: the
gate-key enrollment, the completion and the acceptance. This package holds the
statement names (:mod:`.statements`), the one identifier rule
(:mod:`.identifiers`), the reason codes (:mod:`.codes`), the strict JSON reader
(:mod:`.jsonio`), the receipt-file reader (:mod:`.receipt`), structural
validation against the schemas (:mod:`.schema`), the explicit inputs the
acceptance rules read (:mod:`.model`), the rules themselves (:mod:`.rules`) and
the one verdict over all of them (:mod:`.verdict`).

Signatures are verified by :mod:`.signatures` (Ed25519 over DSSE's
pre-authentication encoding, with the ``cryptography`` package), the level-2
certificate routes by :mod:`.certificates` (through the optional Sigstore
library), and the plane's revocation list by :mod:`.revocations`.
:mod:`.verify` and :mod:`.command` are the offline verifier,
``ztip verify-receipt``. The 1.0-draft reader in ``ztip.chain`` is unchanged and
stays for legacy receipts.

One runtime dependency, ``cryptography``; the Sigstore library is optional.
"""
