# Bugs found while porting TAYGA to Rust

Notes on defects and surprising behaviors discovered while translating the C
sources (`tayga-rs/`).  Each entry: where it was found, what the C does,
what the port got wrong (or what the C itself does), and how it was caught.

---

## BUG-001 — Generated `ipv6-addr` was not written into the self map entry

**Status:** port bug, fixed during the port (phase 4).
**Caught by:** `tayga-rs/tests/addrmap.rs` (`static_map_translation` et al.,
via the address returning `::` instead of the mapped value).

### C behavior

`config_validate()` (conffile.c) allocates the self map entry with
`alloc_map_static(0)` and inserts only its **map4** half:

```c
m = alloc_map_static(0);
m->map4.addr = gcfg.local_addr4;
m->origin = MAP_ORIGIN_SELF;
if (insert_map4(&m->map4, &m4) < 0) { ... }
```

When `ipv6-addr` is *not* configured, the IPv6 self address is generated
from the NAT64 prefix, and the C then writes the generated address into the
entry's **uninserted map6 half**:

```c
} else {
    m6 = list_entry(gcfg.map6_list.prev, struct map6, list);
    if (m6->type != MAP_TYPE_RFC6052) { ... }
    if (append_to_prefix(&gcfg.local_addr6, &gcfg.local_addr4,
                &m6->addr, m6->prefix_len)) { ... }
    m->map6.addr = gcfg.local_addr6;      /* <-- the line in question */
}
```

The map6 half is never inserted into `map6_list`, but the *entry* it belongs
to is live: `map_ip4_to_ip6()` on Tayga's own IPv4 address resolves through
`find_map4` to this static entry and returns `s->map6.addr`.  Because the C
set `m->map6.addr = gcfg.local_addr6`, Tayga's own address (e.g.
`64:ff9b::c0a8:ff01` for ipv4-addr `192.168.255.1` under `64:ff9b::/96`)
correctly translates back to itself via the self entry.

### Port bug

The Rust port allocated the arena entry and inserted the map4 slot, but in
the generated-address branch only assigned `self.local_addr6` and never
updated the arena entry's `map6` half, which stayed `::`.  Translating
Tayga's own IPv4 address then produced `::` instead of the generated IPv6
address.  Packets to/from Tayga's own address (ICMP echo, TTL-exceeded
messages sourcing from it) would have been mis-mapped.

### Fix

`Config::validate` (tayga-rs/src/types.rs), generated-address branch, now
mirrors the C:

```rust
Ok(a6) => {
    self.local_addr6 = Some(a6);
    // The C sets `m->map6.addr = gcfg.local_addr6` on the
    // (uninserted) map6 half here, so Tayga's own address
    // translates through its self entry.
    self_map.map6.addr = a6;
    self.maps.entries[self_id as usize] = MapEntry::Static(self_map);
}
```

### Why the C is easy to misread

The assignment sits in the branch that does *not* insert the map6 half, and
the entry only participates in the map6 list in the other branch.  The
port's first implementation treated "not inserted" as "not needed" — the
arena update is semantically load-bearing even though the list insertion is
not.

---

## BUG-002 — TUNSETQUEUE takes a `struct ifreq` pointer, not a value

**Status:** port bug, fixed during the port (phase 2 spike).
**Caught by:** `tayga-rs/tests/tun_spike.rs::spike_queue_detach`
(failed with `EFAULT` / "Bad address" when run as root).

### C behavior

`tun_setup()` (tun.c) detaches the main queue of a multi-queue tun device
with:

```c
memset(&ifr, 0, sizeof(ifr));
ifr.ifr_flags = IFF_DETACH_QUEUE;
if (ioctl(gcfg.tun_fd, TUNSETQUEUE, (void *)&ifr)) ...
```

The kernel's `tun_set_queue()` reads `ifr->ifr_flags` out of a full
`struct ifreq` copied from userspace — the ioctl takes a **pointer**, and
the copy covers the whole (40-byte) struct.

### Port bug

The first Rust shim passed the flag **by value**:

```c
ioctl(fd, TUNSETQUEUE, flags)   /* flags as c_int */
```

The kernel treated the small integer as a userspace pointer and failed the
`copy_from_user` with `EFAULT`.  The spike test caught it immediately.

### Fix

`tayga-rs/src/sys.rs::tun_set_queue` now builds a fully initialized
40-byte `#[repr(C)]` struct (`16-byte name + short flags + 22 bytes of
unread union padding`, with a `const` size assertion) and passes a pointer,
matching the C exactly.

---

## BUG-003 — `netlink-packet-route` route messages are 44 bytes, not 40

**Status:** test-expectation error (not a code bug); documented here because
the initial golden-byte expectation was wrong in an instructive way.
**Caught by:** `tayga-rs/tests/netlink.rs::golden_route_add_v4`.

`struct rtmsg` includes a trailing `unsigned rtm_flags` — it is **12** bytes,
not 8.  The C builders therefore produce
`nlmsg_len = 16 (nlmsghdr) + 12 (rtmsg) + 8 (RTA_DST) + 8 (RTA_OIF) = 44`
for a v4 route, with `rtm_flags` zeroed by the enclosing `memset`.  An
initial hand-derived golden expectation of 40 bytes assumed an 8-byte
`rtmsg` and "explained" the crate's extra 4 bytes as a padding bug.  The
dumped bytes matched the C layout exactly once the 12-byte header was
accounted for.  Attribute order also matters for byte-fidelity with the C
(`RTA_DST` before `RTA_OIF`).

---

## Observations (C behaviors the port had to encode, not bugs)

These are C behaviors that look like bugs but are intentional, recorded so
future changes don't "fix" them:

1. **Hosts inside the NAT64 prefix are IPv4-translatable.**
   `map_ip6_to_ip4` resolves an address under the configured prefix through
   `extract_from_prefix` (with hairpin and WKPF-strict checks), *not*
   through the dynamic pool.  Dynamic assignment only serves IPv6 hosts
   outside the prefix.  The dynamic-pool tests initially used addresses
   inside the prefix and correctly failed.
2. **TEST-NET ranges count as non-global.**
   `is_private_ip4_addr` includes 192.0.2.0/24, 198.51.100.0/24 and
   203.0.113.0/24 (RFC 5737) alongside RFC 1918 etc., so `ipv4-addr
   192.0.2.1` with `prefix 64:ff9b::/96` and no `ipv6-addr` is refused at
   validation time (`append_to_prefix` rejects a non-global address under
   the WKPF when `wkpf-strict` is on).
3. **A conf file with only `map-file` cannot start.**
   `config_validate` requires a non-empty map6 list; the map file is loaded
   after validation.  The map-file lifecycle tests need a real `map` (or
   `prefix`) directive to pass validation, mirroring C startup behavior.
4. **`atoi`-based parsing quirks (port deviates, deliberately stricter).**
   `config_map` parses prefix lengths with bare `atoi`, so
   `map 192.168.0.0/hello` silently becomes a `/0` map in C; the port uses
   strict parsing and rejects it.  `config_tun_ip`/`config_tun_route` check
   only the first character after `/`, so `/1x` parses as `/1` in C; the
   port rejects it.
5. **Cache-eviction vs dynamic links.**
   `cache_evict_map4/6` (used by map deletion) recycle cache entries without
   running `report_ageout`, leaving a stale `d->cache_entry` pointer on
   dynamic maps when a static map overlaps dynamic addresses.  The Rust
   port clears the link on eviction (small, deliberate hardening); C
   behavior is otherwise reproduced.

---

## BUG-004 — `validate_ip6_addr` accepts any address starting `64:ff9b:`, not just the /96

**Status:** port bug, fixed during the port (phase 5).
**Caught by:** the differential fuzz corpus (`cdiff/`) — the first C/Rust
output divergence, input #355.

### C behavior

`validate_ip6_addr` (addrmap.c) short-circuits on the well-known prefix by
comparing **only the first 32 bits**:

```c
/* Well-known prefix for NAT64, plus Local-Use Space */
if (a->s6_addr32[0] == WKPF)
    return ERROR_NONE;
```

So an address such as `64:ff9b::a018:b44d:8f0d:d1b9` (which is *not* inside
the 64:ff9b::/96 well-known prefix -- bytes 8..11 are nonzero) validates
fine.  It then fails `find_map6` (not in any configured map) and packets to
it are **rejected** with an ICMP destination-unreachable.

### Port bug

The port had a single `is_wkpf()` helper that required bytes 4..12 to be
zero (the true /96 form) and used it in `validate_ip6_addr`.  Addresses like
the above therefore failed validation as "Reserved per RFC 2373" (first
octet zero) and packets to them were **silently dropped** instead of
rejected with an ICMP error.

### Fix

`validate_ip6_addr` now compares only the first four bytes, mirroring the C.
The /96-shaped `is_wkpf()` remains in use where the C also checks bytes
4..12 (the WKPF-strict guards in `append_to_prefix`, `map_ip6_to_ip4`,
`config_validate`), which compare `s6_addr32[0] == WKPF && [1] == 0 &&
[2] == 0`.

---

## BUG-005 — `append_to_prefix` must map *any* `validate_ip4_addr` error to `ERROR_DROP`

**Status:** port bug, fixed during the port (phase 5).
**Caught by:** the Rust fuzzer (before the differential harness existed) —
`unreachable!("map_ip4_to_ip6 never returns Local")` fired.

### C behavior

```c
/* Do not allow invalid addresses to be appended to prefix */
if (validate_ip4_addr(addr4)) return ERROR_DROP;
```

`validate_ip4_addr` returns `ERROR_DROP` for invalid addresses but also
`ERROR_LOCAL` for link-local (169.254.0.0/16) source addresses; the
`if (nonzero)` treats both as `ERROR_DROP`.

### Port bug

The port used `validate_ip4_addr(addr4)?`, propagating `TranslateError::Local`
verbatim.  `map_ip4_to_ip6` then returned `Local`, and the translation core
-- which (like the C) only expects `Reject`/`Drop` -- hit an `unreachable!()`.

### Fix

`append_to_prefix` maps any validation error to `TranslateError::Drop`.
(The `ERROR_LOCAL` distinction still matters where the C checks it
explicitly, e.g. in `config_validate`; those call sites match on the exact
variant.)

---

## BUG-006 — ICMP error packets embed the *translated* original, including its header

**Status:** port bug, fixed during the port (phase 5).
**Caught by:** the differential harness — the C's ICMP error quotes carried
40 (v6-side) / 20 (v4-side) extra bytes the port omitted.

### C behavior

`xlate_4to6_icmp_error` / `xlate_6to4_icmp_error` build `struct ip6_error` /
`struct ip4_error` -- a *single contiguous* header block containing the new
outer IP header, the ICMP header, **and a fully translated copy of the
embedded packet's IP header** (`ip6_em` / `ip4_em`).  `writev` writes that
whole struct as the first iovec followed by the embedded payload:

```c
struct ip6_error {
    struct tun_pi pi;
    struct ip6_hdr ip6;
    struct icmp6_hdr icmp;
    struct ip6_hdr ip6_em;   /* the embedded packet, already translated */
};
...
iov[0].iov_base = &header;
iov[0].iov_len = sizeof(header);
iov[1].iov_base = p_em.data;
iov[1].iov_len = p_em.data_len;
```

The embedded header is built with `xlate_header_4to6`/`6to4` over the parsed
embedded packet (including its checksum adjustments via
`xlate_payload_*to*` with `em = 1`), so the quoted packet is the *translated*
datagram, not the raw original.

### Port bug

The port emitted `pi + outer header + icmp + embedded payload`, omitting the
translated embedded header.  Every ICMP error quoting a packet was 40 (or
20) bytes short and semantically wrong; the embedded payload checksum
adjustments were also computed against a header the receiver never saw.

### Fix

Both error emitters now include the translated embedded header in the output
slice list.

---

## Observation — the checksum domain (nat64.c)

The C checksum helpers read packet words with native-order loads and store
results back with plain stores, while all other header access goes through
`ntohs`/`htons`.  On the little-endian reference build the checksum algebra
therefore lives in a byte-swapped domain relative to the wire.  The port
reproduces this exactly (`ip_checksum`, `ones_add`, `ip4_checksum`,
`ip6_checksum`, `convert_cksum` operate on little-endian words of the
wire bytes; fields that participate get `*_native` accessors), so every
emitted byte matches the C on x86-64/aarch64.  The mathematically equivalent
big-endian formulation differs only in degenerate all-ones cases, which the
byte-exact approach avoids entirely.

## Observation — `unit_nat64.c` design notes carried into the port

* The Rust fuzzer (`tests/nat64.rs`) is a byte-exact port of the C test's
  xorshift RNG, packet generators, mutation pass and scenario table, so a
  corpus generated by one implementation replays bit-identically through the
  other (`cdiff/run.sh` drives the comparison; `cdiff/dump_nat64.c` replays
  a corpus through the C core with the same exact-size-buffer discipline the
  C test uses for AddressSanitizer).
* The 6to4 identification generator (`static uint32_t ident` inside
  `xlate_header_6to4`) is process-global state in the C; the port carries it
  on the `Nat64` instance and the harness threads it across scenarios, as
  the C static would.

---

## BUG-007 — `ipv6-addr` duplicate detection misses addresses with a zero first octet

**Status:** port divergence, deliberately kept stricter (phase 7 review).
**Caught by:** RFC-conformance review of the config parser.

### C behavior

`config_ipv6_addr` (conffile.c) detects a duplicate directive with:

```c
if (gcfg.local_addr6.s6_addr[0]) { ... duplicate error ... }
```

Any address whose first byte is zero therefore bypasses the check: a second
`ipv6-addr ::2` or `ipv6-addr 64:ff9b::1` silently **overwrites** the first
instead of erroring (64:ff9b:: addresses pass `validate_ip6_addr` first, so
they reach the check with `s6_addr[0] == 0`).

### Port behavior

`config.rs` rejects *all* duplicate `ipv6-addr` directives
(`self.local_addr6.is_some()`).  This is consistent with the port's
established stance of parsing config more strictly than the C (see
observation 4); the C behavior is a silent-misconfiguration bug, not a
feature to preserve.  No packet-path effect either way.

---

## C-vs-RFC conformance review (phase 7): inherited deviations

An RFC-by-RFC review (RFC 7915, 4443, 1812, 4884, 6052, 768, 8200, 7739,
8021) of both implementations found the ICMP type/code tables, both
parameter problem pointer tables, the RFC 4884 length-field encodings, the
quote-size caps, the checksum algebra, the fragmentation mechanics (offset/
M/identification layout, the 1280 clamp that prevents atomic fragments) and
all six RFC 6052 prefix layouts **conformant and byte-identical** between C
and Rust -- with **zero Rust-vs-C divergences** in the packet path.  The
deviations below are in the C and deliberately reproduced by the port;
recorded so a future change does not "fix" them accidentally (and as
candidate upstream improvements):

1. **No ICMP rate limiting** — the most significant gap.  RFC 4443 §2.4(f):
   "an IPv6 node MUST limit the rate of ICMPv6 error messages it
   originates"; RFC 1812 §4.3.2.8 (SHOULD for ICMPv4); RFC 7915 §4.4/§5.4
   (SHOULD be configurable).  Neither implementation rate-limits or can
   disable error generation, so a stream of untranslatable packets yields
   one ICMP per packet.
2. **Generated-error type/code differ from the RFC 7915 defaults** (§4.4:
   Type 3 Code 13 unless otherwise specified; §5.4: Type 1 Code 1).  The
   code uses: v4 dest-unmap → Code 1, v4 src-unmap → Code 10, v6
   dest-unmap → Code 0, v6 src-unmap → Code 5.  All valid codes;
   informative difference only.
3. **PTB with MTU < 68 is dropped on 6→4** where §5.2 prescribes only the
   min() formula; the 4→6 side applies the RFC 1191 plateau estimate for
   any MTU < 68 where §4.2 applies it only to MTU == 0.  Negligible (such
   PTBs are malformed; the 1280 floor itself is conformant).
4. **ICMPv6 errors are sent in response to untranslatable Echo Requests**
   (§5.4 exempts only "unless the discarded packet is itself an ICMPv6
   message"; the v4 direction's error-only exemption *is* conformant).
5. **Non-zero RFC 6052 suffix bits cause a drop** where §2.2 says
   translators SHOULD ignore them and proceed with the embedded /96.  (The
   *u*-octet MUST-zero check is correctly a drop.)
6. **WKPF non-global list is incomplete**: 240.0.0.0/4 (accepted as "Class
   E") and 192.88.99.0/24 (deprecated 6to4 relay, RFC 7526) are translatable
   under 64:ff9b::/96 although RFC 6052 §3.1 says non-global addresses MUST
   NOT be represented by the WKPF.  The covered list (RFC 1918, 6598
   100.64/10, 5737 test nets, 198.18/15) is otherwise a faithful port.
   Also note the whole restriction is behind `wkpf-strict`, whose default
   (on) is the conforming configuration.
7. **No IPv4 fragmentation of translated ≤1280-byte IPv6 packets**
   (§5.1.1 MUST fragment when the v4 result exceeds the next-hop MTU;
   the code sends Packet Too Big instead).  Only visible with an IPv4-side
   MTU < 1260 -- and on Linux the tun MTU ≥ 1280 check in `tun_setup` makes
   it unreachable.  On FreeBSD (no MTU check in the C's `tun_setup`), a
   sub-1280 MTU would additionally produce PTB messages advertising MTU
   < 1280, against RFC 8021 §4.  The port inherits the same shape.
8. **No administratively-configurable TOS/TC override** -- RFC 7915 §4.1/§5.1
   SHOULD provide "ignore the IPv4 TOS and always set TC to zero" (and the
   mirror); both implementations copy TOS↔TC unconditionally.
9. **Already-fragmented IPv4 datagrams are re-split**, not translated
   fragment-for-fragment: the 4→6 fragmentation loop chops any packet into
   `min(ipv6_offlink_mtu, mtu) − 48` chunks regardless of incoming fragment
   boundaries (§4.1 envisions per-fragment translation).  Reassembly works
   (same identification, contiguous offsets); boundaries differ.
10. **The IPv4 Identification generator is a predictable LFSR**
    (`ident ^= 0x6464beef; ident >>= 1`) -- RFC 7739 §5 recommends
    PRNG/per-destination counters because linear sequences let an off-path
    observer predict IDs of subsequent DF-clear packets (fragment-injection
    DoS surface).  The C's own comment admits it.  The port reproduces the
    exact sequence for byte parity.
11. **Extension headers after a Fragment Header are skipped, not dropped**
    (§5.1.1: SHOULD drop when the fragment's next header is another
    extension header).  Relatedly, the "Fragment Reassembly exceeds max
    size" bound check mixes units (offset term in 8-octet units + byte
    count), making it ~8× looser than intended -- the v4-side equivalent
    multiplies by 8 correctly.
12. **The `udp-cksum-mode fwd` extension forwards zero-checksum UDP into
    IPv6** beyond §4.5's enumerated drop/calc options; RFC 8200 §8.1 makes
    such packets undeliverable at the IPv6 receiver -- a config-gated
    silent black hole (6→4 direction is fine; zero checksum is legal in
    IPv4).
13. **ICMP extension structures (RFC 4884) are dropped, not carried across
    with an adjusted length attribute** (§4.2/§5.2 assume extensions
    survive translation).  MPLS-style quote extensions are lost.
14. **Illegal source addresses inside ICMP error quotes abort the whole
    error translation** -- §4.1 explicitly notes the "illegal" source
    should be translated anyway for troubleshooting.  Debuggability loss
    only.
15. **IPv4 packets carrying IPv6-only protocol numbers (0/43/44/58/60) are
    dropped** where §4.1 says the protocol field MUST be copied (the
    mirrored 6→4 check for proto 1 likewise).  Copying protocol 58 into an
    IPv6 next-header field would create a bogus ICMPv6 packet, so the drop
    is the defensible reading -- but it is a literal-MUST deviation.


## Bug found in the port itself (post-parity, by the e2e topology VM test)

**PORT-BUG-001 -- netlink replies were read from the wrong buffer offset.**
`send_and_wait` (`tayga-rs/src/netlink.rs`) passed a fully-initialized
`vec![0u8; 4096]` to `netlink-sys`'s `Socket::recv`, which takes a
`bytes::BufMut` and writes into the buffer's *spare capacity* (starting at
`len`), then advances `len` by the byte count.  The kernel's valid reply
therefore landed at offset 4096 while the code parsed `reply[..len]` --
the zero-filled prefix -- and failed with `length field says 0 but netlink
packets are at least 36 bytes`.  Every tun-setup netlink operation
(`tun-up`, `tun-ip`, `tun-route` -- bringing the interface up, assigning
addresses, installing the prefix/pool routes) failed at startup.  Not
caught earlier because no prior run configured those directives: the
phase-6 host run and the upstream suite never exercised the netlink reply
path, and the golden-byte tests only verified request bytes.  Fix: hand
the socket a `Vec::with_capacity(4096)`; `parse_reply()` was split out and
is covered by four regression tests, including a real 60-byte kernel
NLMSG_ERROR reply captured by `tayga-rs/examples/nl_probe.rs`.
