# Making a release

1. Make sure `internal/trust/` points at the live network (root certificate, relay address, endings).
2. Tag and push:
   ```bash
   git tag v0.1.0 && git push origin v0.1.0
   ```
   GitHub Actions tests, builds everything with `scripts/release.sh` and publishes a release with `docs/RELEASE-NOTES.md` as its text.

To build locally instead: `scripts/release.sh v0.1.0` → `release/v0.1.0/`.
