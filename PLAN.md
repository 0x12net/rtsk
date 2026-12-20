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

- [!] 1.3 Forwarding ACL namespace regression passed. Live receive-side source binding across the tunnel is outstanding.
- [x] 1.4 Verified the Linux ARM64 cross-build.
- [x] 7.4 Isolated native TUN mode with Tailscale and Headscale. Broker delivery and overlay source measurements passed.
- [!] 8.1 Confirm the weak device budget. A full replica exceeds the provisional limit (D-02).

## Follow-up work

- [x] 9.1 Handle zero expiry, P4 property overhead, terminal quota refusals and replay state.
- [x] 9.2 Make interrupted enrollment recoverable and match advertised addresses to bound sockets.
- [x] 9.3 Recheck pending MQTT deliveries after membership changes.
- [x] 10.1 Stream snapshots with shared record buffers and preserve the last good file on write failure.
- [x] 10.2 Report process, queue, assembly and snapshot metrics through local status.
- [x] 11.1 Verify payload integrity, timing, convergence and revocation on the stand.
- [!] 11.2 Run regression, resource, endurance and platform checks and record remaining prerequisites.

Physical ARM64, the deployment memory budget and sustained real-device measurements remain outstanding.

- [!] Tailscale C1 met the deadline for 89/90 publications at 5% loss. C2 passed.
- [~] A 24-hour native x86-64 process endurance trial is running. Check the endurance-final result before closing 11.2.
