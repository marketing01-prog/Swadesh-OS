# Swadesh OS v0.36.0 — verified development baseline

This is a consolidation of the exact Patch B image, not a newly compiled guest.
Guest protocol: 0.35.0. Validation revision: 0.35.5.

Cloud validation: [Run #4](https://github.com/marketing01-prog/Swadesh-OS/actions/runs/48915879170), commit e4dd78ec8683b857a79ab64b891fd03347dfa60d.
[Original evidence and exact tested candidate](https://github.com/marketing01-prog/Swadesh-OS/actions/runs/48915879170/artifacts/16591455998).

- Evidence artifact SHA256: 54ff43db0cdce45ffae7c0661218ba67e804f0a3a6f374036febe7d1bc5a970b
- Candidate archive SHA256: f232c0fa50a45bad65e2e7d6c2feb56130232183e3d699cfe7bfa8513bad1e73
- Extracted image SHA256: 2365d1b9e3fe292763c5c4de0ffaa0d5fedc5b337b43efb2ad7b2fe144345c52
- Seven of seven VM profiles PASS; evidence consistency audit PASS, 31 files.
- v0.36.0 local consolidated kit: four new verifier tests passed; total 288/290 tests passed, two skipped, zero observed failures, across two invocations (first timed out, remaining tests completed).
- No new VM run, no physical installation, no production release; general Windows/Android and ARM64 runtime support remain unverified.

Keep the exact candidate and original evidence offline because GitHub Actions artifacts expire. Do not transfer the PASS to a rebuilt or different image. The complete v0.36.0 downloadable kit is distributed separately; this repository retains the existing patch pipeline and the checkpoint reference. Next development should occur in a separate tree with all seven validation gates retained.
