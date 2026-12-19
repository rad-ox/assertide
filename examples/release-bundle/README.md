# Offline Release + BOM + Sigstore Bundle Example

Separates **online collection** from **offline epistemic judgment** with zero
hardcoded repository, organization, or workflow names in Assertide core:

1. Author an external `assertide.release_profile/1` (outside the candidate
   repository and dossier; see `release-profile.example.json`) and an external
   `assertide.trust_config/1` pinning every required obligation (`ci_workflow`,
   `release_workflow`, `build_provenance`, `bom_coherence`).
2. Collect immutable local inputs using the standalone external collector:

   ```sh
   python3 -B examples/release-bundle/collect_gh_release.py \
     --profile /outside/release-profile.json \
     --bom-source /outside/bom.json \
     --out-dir /tmp/release-bundle
   ```

   For reusable workflows, `collect_gh_release.py` invokes `gh attestation verify`
   with `--cert-identity <SAN@REF_OR_SHA>` + `--signer-digest` + `--source-digest`,
   which pins exact workflow revision and digest (mutually exclusive with and
   stricter than bare `gh --signer-workflow`).

3. Evaluate strictly offline in one step (`owner_decision: null`,
   `action_authority: "none"`):

   ```sh
   assertide release-check \
     --profile /outside/release-profile.json \
     --bundle-dir /tmp/release-bundle \
     --trust-config /outside/trust-config.json \
     --out-case /tmp/release-case \
     --sign-issuer-key org-ci=/outside/ci_key \
     --sign-issuer-key org-provenance=/outside/prov_key \
     --sign-issuer-key org-bom=/outside/bom_key \
     --format brief
   ```

4. For multi-repo release waves, run `batch_release_check.py` over an external
   `assertide.release_batch/1` manifest so every repository keeps its own
   dossier and `verdict_id`:

   ```sh
   python3 -B examples/release-bundle/batch_release_check.py \
     --batch /outside/release-batch.json \
     --out-root /tmp/release-wave-cases \
     --format md
   ```
