# Network transport

Each node needs a reachable UDP endpoint. rtsk authenticates every datagram between members itself ([datagram authentication](PROTOCOL.md#datagram-authentication)): the network does not have to authenticate peers or bind source addresses, and members may change addresses. The protocol does not encrypt, so values, record metadata and membership are readable on the path. Where they must stay confidential, run rtsk over a private network or an overlay that encrypts traffic between peers. Such an overlay adds confidentiality only.
