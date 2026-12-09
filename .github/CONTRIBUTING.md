# Contributing

Keep changes small enough to review against the [protocol](../references/protocol-evidence-v1.md), and include a local check that distinguishes the intended behavior from a plausible regression.

- Keep the kernel Python 3.11+ and standard-library-only (`dependencies = []`). Use system OpenSSH for signature verification. Do not add a runtime dependency on `.drift/`, DRIFT, or Countergreen; adapters are optional and read-only.
- Preserve `action_authority: "none"` in all output. A green gate, signed statement, or admissible claim is not an operational mandate.
- Keep any frozen private benchmark inputs (`evals/FREEZE_MANIFEST.json`, when present in the private source repo) unchanged in routine work. Keep [`SKILL.md`](../SKILL.md) at 95 lines or fewer and free of benchmark markers.
- Never commit private keys. Use ephemeral keys and synthetic fixtures for local verification.

Run the local checks with Python 3.11+, GNU Make, and OpenSSH (`ssh-keygen` with `-Y` support):

```sh
make ci
```

Use `make smoke test`, `make freeze-check`, or `make svg-check demo check-no-keys` for narrower checks. No installation is required. `make install-local` is optional; it uses locally available build tooling (`setuptools>=68` and `wheel`) without fetching packages.

Contributions are licensed under the [MIT License](../LICENSE). Follow the [Code of Conduct](CODE_OF_CONDUCT.md) and report security concerns through the [private reporting process](SECURITY.md).
