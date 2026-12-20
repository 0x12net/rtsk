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

## D-01 [ ] build: MIPS sysroot unavailable
- found: 2026-12-20, task 1.4 | repro: MIPS command in README with rust-lld
- expected / actual: nightly builds std, link fails without target libc and libgcc_s
