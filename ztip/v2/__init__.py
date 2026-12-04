"""ZTIP 2.0: signed completion receipts (in development).

A ZTIP 2.0 receipt is up to three in-toto statements in DSSE envelopes: the
gate-key enrollment, the completion and the acceptance. This package holds the
statement names (:mod:`.statements`), the one identifier rule
(:mod:`.identifiers`), the reason codes (:mod:`.codes`), the strict JSON reader
(:mod:`.jsonio`), the receipt-file reader (:mod:`.receipt`), structural
validation against the schemas (:mod:`.schema`), the explicit inputs the
acceptance rules read (:mod:`.model`), the rules themselves (:mod:`.rules`) and
the one verdict over all of them (:mod:`.verdict`).

It verifies no signature. The rules that need one are declared in :mod:`.rules`
and refuse until a signature verifier exists, so :func:`.verdict.evaluate`
accepts no receipt yet. The 1.0-draft reader in ``ztip.chain`` is unchanged and
stays for legacy receipts.

Standard library only, like the rest of the package.
"""
