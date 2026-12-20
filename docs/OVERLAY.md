# Network transport

Each node needs a reachable UDP endpoint. The operator supplies a network that encrypts traffic between peers, authenticates peers and binds each incoming source address to its authorized peer. Forwarding rules must preserve that binding when a node also routes traffic from another network.

## Historical transport measurements

Two configurations were measured on the same host in separate network namespaces. Each trial sent 2000 UDP datagrams of 512 bytes at 5 ms intervals. Loss was injected below the transport at the receiver. CPU scheduling contributes to these one-way latency measurements.

| Configuration | Injected loss | Received | Median (ms) | p99 (ms) |
|---|---:|---:|---:|---:|
| First | 0% | 2000 | 0.54 | 4.15 |
| First | 5% | 2000 | 0.46 | 531.35 |
| Second (native TUN) | 0% | 2000 | 0.447 | 1.356 |
| Second (native TUN) | 5% | 1901 | 0.373 | 1.532 |

A separate Linux namespace test exercised forwarding rules with a virtual Ethernet interface standing in for the tunnel. It did not verify live tunnel source binding. Broker-level measurements are recorded in [Verification and limits](VALIDATION.md).
