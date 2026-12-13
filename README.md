# iroh-address-lookups

> **This is a fork of
> [`n0-computer/iroh-address-lookups`](https://github.com/n0-computer/iroh-address-lookups).**
>
> It differs from upstream in 3 ways:
>
> - The `iroh`, `iroh-base` and `iroh-dns` lines of the 2 member manifests
>   point at [`agent-habilis/iroh`](https://github.com/agent-habilis/iroh).
> - `iroh-mainline-address-lookup` tries a failed DHT publish again after 5 s.
>   Upstream waits 1 hour.
> - `iroh-mdns-address-lookup` sends `Discovered` to the subscribers for every
>   sighting of a peer. Upstream sends it only when the data of the peer changes,
>   so a late subscriber, a full subscriber channel, or a pending resolve loses
>   the peer. A subscriber must expect repeats. A peer that a pending resolve
>   waits for reaches the subscribers only after that resolve ends, at least
>   10 s later.
>
> **Why the pins exist.** These 2 crates sit between
> [`habilis-network`](https://github.com/agent-habilis/habilis-network) and iroh.
> habilis-network needs a forked iroh. If these crates name the crates.io one,
> the graph gets 2 irohs, and the `AddressLookup` impls do not satisfy the trait
> of the forked `Endpoint` (`E0308` on types that look identical). Cargo obeys
> `[patch.crates-io]` only in a workspace root, so every consumer would have to
> restate the patch by hand.
>
> **Delete this fork** when the iroh patches and the 2 fixes are upstream.

Optional Address Lookup services for [iroh](https://github.com/n0-computer/iroh).

- [`iroh-mainline-address-lookup`](./iroh-mainline-address-lookup/README.md) — pkarr-based publish/lookup over the BitTorrent Mainline DHT.
- [`iroh-mdns-address-lookup`](./iroh-mdns-address-lookup/README.md) — mDNS-based discovery for endpoints on the local network.

## License

Copyright 2025 N0, INC.

This project is licensed under either of

 * Apache License, Version 2.0, ([LICENSE-APACHE](LICENSE-APACHE) or
   http://www.apache.org/licenses/LICENSE-2.0)
 * MIT license ([LICENSE-MIT](LICENSE-MIT) or
   http://opensource.org/licenses/MIT)

at your option.

## Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
