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

The yggtail namespace regression TestACLForwardSpoof passed on Linux at yggtail revision a44c4a4 (7.48 s). The test sends traffic through a forwarding node, installs its manifest-derived nftables rules and checks delivery at a receiver. It covers the LAN-to-overlay boundary with a veth standing in for the tunnel. The receive-side check binding an authenticated overlay peer to its inner source address remains a separate coverage gap.

The isolated Tailscale 1.106.6 and Headscale 0.29.8 stand used native TUN interfaces. The receiver verified the overlay IPv6 source on each delivered datagram. With zero injected loss it received 2000/2000, with p50/p99/p99.9 of 0.447/1.356/2.174 ms. With 5% loss it received 1901/2000, with 0.373/1.532/3.974 ms. Idle RSS was 44932 KiB and CPU 0.037% of one core. At 3 Hz RSS was 44952 KiB and CPU 0.093%.
