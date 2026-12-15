# Changelog

## 0.1.0 — 2026-12-15

First tagged release of the ten-PR delivery described in `PLAN.md`. **Not production-ready:**
independent cryptographic review, protected code signing, clean-machine installer evidence and a
production PostgreSQL restore drill are still outstanding (`STATUS.md`).

### Added

- Foundation, central identity and authorization (PRs 1–2).
- Desktop client with secure token storage, endpoint enrollment, offline metadata queue and
  light/dark themes (PR 3).
- Authorized TCP-connect port and service scanner (PR 4); packet capture, PCAP retention and
  explainable IDS rules (PR 5); same-origin web security scanner (PR 6); firewall rule simulator
  that never touches the host firewall (PR 7); tamper-evident file and process-metadata monitoring
  (PR 8); phishing classifier and a strictly local password-audit lab (PR 9).
- Device-controlled encrypted chat with a ciphertext-only offline relay, SPDX SBOM and checksum
  generation, portable packaging and backup/restore tooling (PR 10).

### Documentation

- `STATUS.md` and the README said PRs 1–10 were open or unmerged; they are all merged. Both now
  say so.

### Known open item

- Pull request #11 (equalize login timing for unknown emails) is open and not part of this
  release.
