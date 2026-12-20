# Plan

This file tracks the current block and outstanding tasks. The `run-block` skill defines the workflow. See `docs/` for requirements and `docs/VALIDATION.md` for measurements.

Status: `[ ]` todo, `[~]` doing, `[x]` done, `[!]` blocked (say why).

## Current

## Block 8. Device measurements and verification (owner plan)

Record device constraints, procedures and outstanding acceptance checks.

- [!] 8.1 Full-base memory and CPU measured with yggtail and swap, C7 needs a confirmed device budget (D-02)
  - do: measure the process with 30 full quotas and test the provisional cgroup limits
  - check: weak scenario and cold-start probe and workspace checks
- [x] 8.2 Operator procedures
  - do: verify enrollment, maintenance, backup and cross-build recipes
  - check: verify CLI and build instructions and workspace checks
- [x] 8.3 Final validation
  - do: record pass, failure and coverage for each acceptance target
  - check: heavy suite and stand evidence and workspace checks

**Acceptance:** All C1-C11 verified with a confirmed device budget.

## Outstanding prerequisites

- [!] 1.3 Validate overlay source rejection in a live trial. Optional Tailscale and Headscale binaries are unavailable.
- [x] 1.4 Verified the Linux ARM64 cross-build.
- [!] 7.4 Optional Tailscale stand mode needs external binaries.
- [!] 8.1 Confirm the weak device budget. A full replica exceeds the provisional limit (D-02).
