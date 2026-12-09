# Security

Assertide is a private, local verifier. A verdict addresses the admissibility of a claim; even `allow` carries `action_authority: "none"`. It does not authorize a release, deployment, or change to a gate.

## Trust boundary

- Treat submitter-provided claims, receipts, artifacts, signatures, and ledger copies as untrusted. Parse strictly before canonicalizing `evidence/1` with RFC 8785 JCS. Verify OpenSSH `sshsig` with the system `ssh-keygen -Y verify`, using the `evidence/1` namespace and owner-approved principals and keys. Assertide does not implement signature cryptography.
- Supply the trust policy from outside the submission. Its mandatory `pinned_policy_digest` must match the exact bytes of the evaluation policy for a positive verdict. A submitter-provided trust root or saved attestation flag is not a substitute. Unverified observations remain `advisory`; invalid or trust-violating receipts can be `quarantined`. Neither provides positive support.
- Artifact verification opens regular files without following symlinks (`O_NOFOLLOW`) and validates the bytes read from the opened file, without a check-then-reopen race. Immutable snapshots are passed to external verifiers so the verified bytes cannot be swapped after checking.
- The append-only JSONL ledger is hash-chained. Keep a trusted checkpoint outside the ledger and pass it to `verify-ledger`: the chain alone cannot detect removal of a valid suffix. A valid chain does not authenticate the receipts it contains.

## Private reporting

Report concerns privately to `rad-ox@users.noreply.github.com`. Include the local version, affected boundary, impact, and a minimal sanitized reproduction. Do not send keys, credentials, or private artifacts, and coordinate disclosure before publishing details.
