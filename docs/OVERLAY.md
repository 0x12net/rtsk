# Overlay measurements

Run `STAND_RUN=$(mktemp -d) YGGTAIL=/absolute/path/to/yggtail python3 stand/measure.py`.
One pair in network namespaces with the same host clock. CPU cap 20% of one core per daemon, receiver memory limit 64 MiB (provisional). RSS is the receiver's final process reading. CPU uses the cgroup counter delta divided by elapsed time. Idle window 12 s. The 3 Hz window includes startup and socket drain time.

| Receiver | Idle RSS KiB | Idle CPU | 3 Hz RSS KiB | 3 Hz CPU |
|---|---:|---:|---:|---:|
| yggtail | 25140 | 0.81% | 25304 | 1.00% |

One-way UDP latency in milliseconds. Separate burst trial of 2000 datagrams of 512 bytes spaced 5 ms apart, netem on receiver ingress below the overlay. Includes process scheduling. Each 99.9th percentile represents only two tail samples.

| Overlay | Loss setting | Received | p50 | p99 | p99.9 |
|---|---:|---:|---:|---:|---:|
| yggtail | 0% | 2000 | 0.54 | 4.15 | 6.08 |
| yggtail | 5% | 2000 | 0.46 | 531.35 | 624.02 |

The yggtail receive path checks the sender key against membership and compares the IPv6 source to the address or subnet associated with that key. The ipv6rwc tests passed. The namespace latency trial did not independently exercise forged sources. Tailscale measurements require separate binaries and are pending. These tests cover only the overlay, excluding the broker and database.
