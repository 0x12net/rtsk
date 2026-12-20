# Defects

Known bugs found but not fixed in the task that found them.
`[ ]` open, `[x]` fixed, `[-]` won't fix (say why). Newest first.
Fixing a defect is a task in `PLAN.md` that names its id; every fix gets a
regression test.

Format:

```
## D-NN [ ] crate: one-line summary
- found: YYYY-MM-DD, task N.M | repro: minimal input, command or test name
- expected / actual: ...
- fix: task N.M, regression test name (when fixed)
```

---

## D-01 [-] build: MIPS sysroot unavailable
- Closed by owner decision. MIPS and ARMv7 are outside the supported platform set.

## D-02 [ ] node: full database exceeds the provisional 64 MiB budget
- found: 2026-12-20, task 8.1 | repro: full_snapshot in rtsk-node/tests/footprint.rs
- expected / actual: C7 needs the owner's device budget. A 120 MiB base needs 129200 KiB RSS and 251316 KiB peak on the test host, excluding the overlay.
- constrained trial: completed with yggtail and paging, peak sampled swap 126996480 bytes. See docs/VALIDATION.md for CPU and memory figures.
