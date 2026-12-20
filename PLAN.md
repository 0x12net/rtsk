# Plan

The only task list: the open block and the backlog. How blocks are planned,
executed and closed: the `run-block` skill. Requirements: `docs/` (written
in block 1); until then the owner's plan in `.local/PLAN.ru.md`, whose
sections are named below as "plan N".

Status: `[ ]` todo, `[~]` doing, `[x]` done, `[!]` blocked (say why).

## Current

## Block 1. Preconditions (owner plan)

- [x] 1.2 Write requirements, protocol, MQTT and operator docs
  - do: resolve references and translate
  - check: lint and review
- [!] 1.3 Overlay measurements pending the namespace stand
  - do: run isolated overlay trials
  - check: RSS, CPU, latency and source filtering
- [!] 1.4 ARM builds passed, MIPS needs a sysroot (D-01)
  - do: compile ARM and MIPS binaries
  - check: inspect ELF targets

**Acceptance:** checks, measurement table and cross builds.

## Backlog

Blocks in order; each is planned in detail from the plan sections it names
when it starts.

1. **Docs and preconditions** (plan 1, 17 block 1): docs from the plan
   (`REQUIREMENTS.md`: plan 0, 2, 4, 5; `PROTOCOL.md`: plan 5.2, 6, 7;
   `MQTT.md`: plan 10; `README.md`); overlay measurements on the mb stand
   (yggtail and tailscaled under the weak device's limits, `OVERLAY.md`);
   cross builds for aarch64, armv7 and MIPS musl.
2. **Records, base, manifest** (plan 3, 4, 5, 8): ids and signatures,
   record format, manifest, base with checks, quotas, TTL, watermarks,
   snapshot.
3. **Protocol and delivery** (plan 6, 7, 8, 9, 13): wire messages,
   per-peer reliability and fragments, direct push, anti-entropy,
   addresses, start, P4, core log events.
4. **Simulator** (plan 15): `rtsk-sim`, determinism, heavy scenarios,
   traffic table.
5. **MQTT** (plan 10): MQTT 5.0 from `mb-mqtt`, topic and name mapping,
   properties in records.
6. **Node** (plan 4.4, 4.5, 11, 12, 13): config, CLI, I/O, `_node`,
   JSON log, admin commands, invites.
7. **Stand** (plan 16): stand in namespaces, modes plain, yggtail,
   Tailscale; criteria via `rtsk-bench`.
8. **Weak device and release** (plan 18): measurements under the weak
   device's limits, operator procedures, final check.

Open owner decisions: the memory budget of the weak device (criterion C7).
