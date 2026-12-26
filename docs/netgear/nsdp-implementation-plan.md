# Implementation plan: generic Netgear NSDP backend (`DEVICE_BACKEND=netgear_nsdp`)

This is the execution plan for a fresh agent session on a Linux host with a checkout of the dragoman repo.
Read `docs/netgear/nsdp-design.md` completely first — it is the authoritative design and contains the full
protocol/evidence tables. This plan tells you exactly what to build, in what order, and how to prove it.

Repo root assumed: the dragoman checkout (contains `agent/`, `tests/`, `docs/`, `tools/`).
Run unit tests from the repo root:
`python -W ignore -m unittest discover -s tests -t . -v`
and after settings changes: `python tools/env-table.py --check`.

No new Python packages are allowed (stdlib only: `socket`, `struct`, `os`, `time`, `logging`, `uuid`,
`hashlib` if needed).

---

## 0. Lab environment and hard constraints

Lab switches (reachable from the Linux host over the switch management network):

| Model | Address | MAC | Firmware | Ports | Max VLANs | VLAN mode | Plus Utility | Auth scheme | Password source |
|---|---|---:|---|---:|---:|---|---|---|---|
| `GS108PEv2` | `192.0.2.10` | `02:11:22:33:44:55` | `1.00.12` | 8 | 32 | `0` initially (must be set to `4` via the Windows ProSAFE Plus Utility before config tests) | no web UI / no gate | `0x0014 = 0x00000001` (XOR v1, TLV `0x000a`) | env/secret; lab default is `password` |
| `GS116Ev2` | `192.0.2.3` | `02:aa:bb:cc:dd:ee` | `2.6.0.50` | 16 | 100 | `4` (Advanced 802.1Q) | enabled (`0xF800 = 00`) | `0x0014 = 0x00000011` (auth v2, salt `0x0017` -> token `0x001a`) | env/secret — supplied out of band, **not** the word "password" |

- **Never hardcode passwords/tokens in the repo, logs, fixtures, or docs.** Read `NETGEAR_NSDP_PW` from the
  environment. Use the lab password only via a local env file outside version control.
- On the GS108PEv2 only port 8 has a link (uplink). For write tests attach a second client to a spare port
  (or accept that a bad VLAN change cuts your only link).
- Hardware validation included **full lab write testing** on both switches (see §1). Still run all
  fake-server/unit tests before any live `op=3` request.
- **The test harness never sends reboot/factory-reset/firmware-upgrade/password/IP/DHCP/VLAN-mode TLVs**
  except the reboot persistence check, which used TLV `0x0013` only in a test script outside the backend.
  Do not touch unrelated backends or docs.
- Do not run broadcast/host scans outside the lab; only talk to the two lab IPs above.

---

## 1. Binding user decisions

1. **Hardware write tests are authorised** on both lab switches: enable 802.1Q Advanced on the GS108PEv2
   via the Windows ProSAFE Plus Utility (operator action), disposable-VLAN/PVID writes on both switches,
   one wrong-password attempt, reboot-persistence tests.
2. **VLAN 1 policy:** refuse any controller config that would leave VLAN 1 with no member ports. Never
   empty or delete VLAN 1 (no `[1][0][0]` writes).
3. **Unreferenced controller VLANs:** a VLAN defined in the controller (`want.vlans`) that no port
   references must be created on the switch as an empty VLAN (`0x2800 [vid][0x00 * B][0x00 * B]`),
   gated by hardware verification. `target(want)` therefore includes all `want.vlans`.
4. **Auth failure policy:** on result `0x0700`, `0x0d00` or `0x0e00`, set a backend flag that blocks all
   further writes until the agent restarts (no confirmation writes, no rollback writes, no automatic drift
   retries). `refusals()` reports the block.
5. **Unknown models:** read-only fallback (identity + port state) for a model string not in `PROFILES`;
   never `read_config()` or write for unknown models.
6. **Multiple agents per host:** primary target is several containers each with its own macvlan/ipvlan IP
   on the management VLAN, each binding UDP 63321 in its own namespace. `NETGEAR_NSDP_CLIENT_PORT` must
   remain configurable.
7. **VLAN boundary fact:** user verified with libnsdp `nsdp_client` from a non-management VLAN on the
   GS116Ev2 (Plus Utility on) that discovery + TLV reads work. The switch does not enforce VLAN boundaries
   for NSDP. Treat an attacker with the admin password as able to write from any port.
8. **`NETGEAR_NSDP_PW` is required always** (including read-only/dry-run runs).
9. **Port admin:** implement GS116Ev2 port enable/disable through TLV `0x9400` (read + write). The
   GS108PEv2 has no NSDP write path for it and keeps `fit()` forcing `enabled=True`.
10. **Container docs:** document all three network modes (macvlan/ipvlan, bridge + published UDP port,
    `network_mode: host`) equally, with their caveats.

---

## 2. Protocol reference (what you implement)

### 2.1 NSDP header (32 bytes, big-endian)

```
offset 0  u8  version = 1
offset 1  u8  op: 1 = read request, 2 = read response, 3 = write request, 4 = write response
offset 2  u16 result (0 = OK)
offset 4  u16 blamed TLV tag (for 0x0300/0x0400/0x0500 errors)
offset 6  u8[2] reserved = 0
offset 8  u8[6] host/manager MAC
offset 14 u8[6] switch MAC (all zero for first request / broadcast discovery)
offset 20 u16 reserved = 0
offset 22 u16 sequence number (unique, incrementing)
offset 24 u8[4] b"NSDP"
offset 28 u8[4] reserved = 0
offset 32 TLVs: repeated (u16 tag, u16 length, value[length]), end marker (u16 0xffff, u16 0x0000)
```

Ports: host binds local UDP **63321** (`NETGEAR_NSDP_CLIENT_PORT`), sends to switch UDP **63322**
(`NETGEAR_NSDP_PORT`); the switch replies from 63322 to the host's source port. Do **not** set
`SO_REUSEADDR`. `SO_BROADCAST` only for optional discovery. `TIMEOUT = 1.0` s, `READ_RETRIES = 2` for
reads; one attempt for writes followed by readback. Stop reading a reply once the `ffff 0000` terminator is
seen.

### 2.2 Result codes (raise; never ignore)

| Result | Meaning / handling |
|---|---|
| `0x0000` | OK |
| `0x0100` | bad protocol version -> `ValueError("protocol version not supported")` |
| `0x0200` | command/op not supported in current state (e.g. GS116Ev2 `0x2400` in 802.1Q mode) -> `ValueError` |
| `0x0300` | TLV type not supported; blamed tag at header bytes 4-5; no TLVs -> `ValueError(f"TLV 0x{blamed:04x} not supported by this switch")`, do not retry same request |
| `0x0400` | TLV length error -> `ValueError("TLV length error")` |
| `0x0500` | TLV value error -> `ValueError("TLV value error")` |
| `0x0600` | GS116Ev2 write not prefixed by `0x001a` -> `ValueError` |
| `0x0700` | wrong password -> `PermissionError`, set auth-blocked state (stop all further writes until restart) |
| `0x0d00` | GS116Ev2 wrong auth-v2 token -> `PermissionError`, set auth-blocked state |
| `0x0e00` | GS116Ev2 auth lockout -> `PermissionError`, set auth-blocked state |
| `0x0f00` | Plus Utility disabled on GS116Ev2 -> `ValueError("NSDP management is disabled on the switch; enable Plus Utility in its web UI")` |

Timeout / no reply -> `TimeoutError`/`OSError` naming the host and tag list (never the password or encoded
credential).

### 2.3 TLV parser quirks (must implement exactly)

`parse_tlvs(body, type_only_tags=frozenset()) -> list[(tag, bytes)]`, preserving order and duplicates:

1. While >= 2 bytes remain: read `tag = u16 BE`; if `tag == 0xffff`: require next two bytes `0000`, mark
   terminated, stop.
2. If < 2 bytes remain before a terminator: raise `ValueError("truncated TLV")`.
3. If `tag in type_only_tags` and (< 4 bytes remain or next two bytes != `0000`): append `(tag, b"")`,
   advance 2 bytes (type-only zero-length quirk).
4. Else read `length = u16 BE`; if `offset + 4 + length > len(body)`: raise `ValueError`; append value;
   advance `4 + length`.
5. If no terminator was seen: raise `ValueError("missing NSDP end marker")`.

`TYPE_ONLY_EMPTY_TAGS` for `GS108PEv2`:
`{0x0009, 0x000a, 0x0010, 0x0011, 0x0012, 0x0800, 0x3c00, 0x4000, 0x4400, 0x4800, 0x8000, 0x8400, 0x8800,
0x8c00}`. `GS116Ev2` uses ordinary explicit lengths (including `0000`); for unknown models query one tag per
request and pass `type_only_tags=frozenset()`.

### 2.4 Models/profiles

```python
@dataclass(frozen=True)
class ModelProfile:
    model: str
    ports: int
    max_vlans: int
    auth: str                   # "xor-v1" or "auth-v2"
    plus_utility_gate: bool
    port_admin: bool
    lag: bool
    type_only_empty_tags: frozenset


PROFILES = {
    "GS108PEv2": ModelProfile("GS108PEv2", 8, 32, "xor-v1", False, False, False, frozenset({...14 tags...})),
    "GS116Ev2": ModelProfile("GS116Ev2", 16, 100, "auth-v2", True, True, True, frozenset()),
}
```

Identity read (`_identify()`, cached):
- First request: switch MAC all zero, host MAC fixed locally administered e.g. `02:4e:53:44:50:01`.
- Common identity batch: `[0x0001, 0x0004, 0x000d, 0x000e, 0x000c, 0x000f, 0x0014, 0x6000, 0x6400,
  0x7400, 0x7800]`. If the batch fails (`0x0300`, timeout, `0x0f00`), query each tag separately and keep
  the ones that answer. Required: `0x0001` model, `0x0004` MAC, `0x000d` firmware, `0x6000` port count
  (1..64). Store `self.ports = [f"port{i}" for i in range(1, ports + 1)]`.
- Known model: require `ports == profile.ports`; require `0x6400` present with
  `1 <= max_vlans <= profile.max_vlans`; set `self.limits["max_vlan_count"] = max_vlans` (log if different
  from profile).
- Unknown model: `self.profile = None`; read-only fallback (read_state works, read_config raises
  `ValueError("no NSDP profile for model 'X' (supported: GS108PEv2, GS116Ev2); read-only")`, no writes).
- Plus Utility gate: if profile.plus_utility_gate, read `0xF800` (`00` = enabled; anything else -> raise
  the "enable Plus Utility" error). Map any `0x0f00` to the same error.
- Auth flags `flags = u32(0x0014)`: `0x10` set + profile auth `"auth-v2"` -> `AuthV2`; `flags == 0x1` +
  profile auth `"xor-v1"` -> `XorV1`; anything else -> `self.auth = None` (reads still work; refusals block
  writes with "unsupported NSDP password scheme 0x%08x for model %s; writes are disabled").
- Validate `NETGEAR_NSDP_UPLINK` and every `NETGEAR_NSDP_PROTECT` port in `1..ports`.

### 2.5 Authentication (writes only)

- **XOR v1** (`GS108PEv2`): password ASCII/latin-1, max 19 bytes; TLV `0x000a` = each byte XOR
  `XOR_KEY[i % 19]`, `XOR_KEY = b"NtgrSmartSwitchRock"`. Test vectors:
  `"password" -> 3e15140124021316`, `"admin" -> 2f100a1b3d`.
- **Auth v2** (`GS116Ev2`): before **each** write request read salt via op=1 TLV `0x0017` (4 bytes; changes
  every read and the switch caches the expected token until the next `0x0017` read). Compute the 8-byte token
  and send TLV `0x001a` **first** in the op=3 request, then the config TLV(s).

  ```
  k = password padded with NULs to 20 bytes; m = 6-byte switch MAC; s = 4-byte salt
  T0 = k0^k1^k2 ^ m1^m5 ^ s2^s3       T4 = k12^k13^k14 ^ m1^m5 ^ s2^s3
  T1 = k3^k4^k5 ^ m0^m4 ^ s1^s3       T5 = k15^k16^k17 ^ m0^m4 ^ s1^s3
  T2 = k6^k7^k8 ^ m2^m3 ^ s0^s2       T6 = k18^k19^k0 ^ m2^m3 ^ s0^s2
  T3 = k9^k10^k11 ^ m4^m5 ^ s0^s1     T7 = k1^k3^k5   ^ m4^m5 ^ s0^s1
  ```

  Test vectors: `password`, MAC `001122334455`, salt `01020304` -> `212905124342636f`;
  placeholder MAC `02:11:22:33:44:55`, salt `11223344` -> `514b25223320435f`;
  placeholder MAC `02:aa:bb:cc:dd:ee`, salt `11223344` -> `51d2430033b9257d`.
  Reject non-ASCII or > 19 bytes with `ValueError`.
- Every op=3 request = credential TLV first + one config TLV + end marker.

### 2.6 Read TLVs used

| Tag | Layout | Notes |
|---|---|---|
| `0x0001` | model string | `GS108PEv2` / `GS116Ev2` |
| `0x0004` | 6-byte MAC | |
| `0x000d` / `0x000e` | firmware slot 1/2 strings | `1.00.12` / empty; `2.6.0.50` / `2.6.0.43` |
| `0x0014` | 4-byte auth flags | `00000001` / `00000011` |
| `0x0017` | 4-byte salt | GS116Ev2 only (GS108PEv2 returns `0x0300`) |
| `0x0c00` | per port: `[port][speed code][flow byte]` | speed 0=down,1=10h,2=10f,3=100h,4=100f,5=1000M,6=10G; ignore the 3rd byte for v1 |
| `0x1000` | per port: `[port][rx u64][tx u64][packets u64][bcast u64][mcast u64][crc u64]` | `rx_bytes=c[0]`, `tx_bytes=c[1]`, `rx_errors=c[5]`; hardware gate verifies c[5] vs c[2] |
| `0x2000` | 1 byte VLAN mode | require `4` (802.1Q Advanced); never write |
| `0x2800` | per VLAN: `[vid u16][member bitmap B][tagged bitmap B]`, `B=ceil(ports/8)` | 4-byte records for 8 ports, 6-byte for 16; MSB-first (port 1 = `0x80` of first byte); only answered in 802.1Q modes |
| `0x3000` | per port: `[port][pvid u16]` | |
| `0x6000` | 1 byte port count | `08` / `10` |
| `0x6400` | 2 bytes max 802.1Q VLAN groups | `0020` (32) / `0064` (100) |
| `0x6800` | 4 bytes `[enabled u16][vid u16]` | `00010001` both; IGMP-used VLAN must not be deleted |
| `0x7400` | 8-byte supported-TLV bitmap | hint only: bit N (1-based) = tag family `N*0x400`; GS108PEv2 `000000087ffcffff`, GS116Ev2 `2000021fffff7ffd` |
| `0x7800` | 21-byte factory/serial blob | informational only; GS108PEv2 `015445535453455249414c30303100001c201000a2`, GS116Ev2 `015445535453455249414c30303100000000000000` |
| `0x8800` | LAG records `[id][enabled][member bitmap B]` | GS116Ev2 only: 8 x `01000000`..`08000000` live, all disabled; any enabled/member bits -> refuse all writes |
| `0x9000` | 1 byte loop detection | `00` live both |
| `0x9400` | per port: `[port][speed code][flow]` | GS116Ev2 only (GS108PEv2 `0x0300`): live 16 x `[port][01][00]`; `0` = Disable, `1` = Auto, `2..6` forced speeds; flow `0..1` |

### 2.7 Write TLVs used

Every op=3 request: credential TLV first, then exactly one config TLV, then `ffff 0000`.

- `0x2800` VLAN membership create/update:
  `[vid u16 BE][member bitmap B][tagged bitmap B]`, `member = untagged | tagged`, MSB-first.
  Empty VLAN = `[vid][0x00*B][0x00*B]` and is sent even if `vid` is not in the switch's old VLAN table
  (this is the create operation).
- `0x3000` PVID: `[port u8][vid u16 BE]`.
- `0x2c00` delete VLAN: `[vid u16 BE]` (only after emptying it; never VLAN 1).
- `0x9400` port admin (GS116Ev2 only): `[port u8][speed_code u8][flow u8]`. To disable: speed `0`; to
  enable: keep current non-zero speed code else `1` (Auto); always preserve current flow byte. Never send on
  GS108PEv2.

Never send `0x2000` (VLAN mode), `0x0010` (upgrade), `0x0013` (reboot), `0x0400` (factory reset),
`0x1400` (reset counters), `0x1800` (cable test), `0x0009` (new password), `0x0003`/`0x0005` (name),
`0x0004`/`0x0006`-`0x0008` (MAC/IP), `0x000b` (DHCP), `0x000c`/`0x000f` (image), or anything `>= 0x9400`
except `0x9400` itself on GS116Ev2. Writes to unhandled groups are silently ignored by the firmware
(result `0x0000`), so only send allowlisted TLVs and always confirm by readback.

### 2.8 Planner / push rules

- `target(want)`: for every vid in `want.vlans` plus all port `native`/`tagged` values, return
  `(untagged set, tagged set)`; unreferenced VLANs -> `(set(), set())`.
- Refusals (all before any write): auth blocked; auth None; uplink disabled (if port_admin) or uplink
  native changed; `portcfg.protected`; port with `native is None`; VLAN 1 absent or empty in target;
  `len(set(raw.vlans) | set(target)) > max_vlans`; IGMP-used VLAN deletion (if != 1); active LAG on
  GS116Ev2; mode != 4.
- `moves(old, old_pvids, new, new_pvids, ports)`:
  1. **Widen:** for each vid in sorted(new): `U1 = U_new | U_old`; `T1 = (T_new | T_old) - U1`; if
     `vid not in old` emit create write unconditionally, elif `(U1, T1) != old[vid]` emit widen write.
  2. **Move PVIDs** where changed.
  3. **Narrow/finalize** for each vid in `old | new`: emit final membership if different; for obsolete
     vid != 1 emit empty `[vid][0][0]` before deletion; never empty VLAN 1.
  4. **Delete** obsolete VLANs (vid != 1) via `0x2c00`.
  5. **Port admin** (GS116Ev2 only): for each port whose `want.enabled != live.enabled`, emit `0x9400`.
- `push(want, live)`:
  - refuse if `refusals` non-empty; take immutable snapshot `before = self._raw`;
  - send operations in order; on auth failure (`0x0700`/`0x0d00`/`0x0e00`): mark auth-blocked and stop
    immediately — no confirmation writes, no rollback writes; return `None` if a write was accepted earlier,
    else `False`;
  - on other failure/timeout: stop sending and go to confirmation;
  - confirm with fresh `read_config()` (new sequence numbers; never overwrite `before`), polling every 2 s up
    to `CONFIRM = 20` s until `portcfg.diff(want, live_after)` is empty -> return `True`;
  - if confirmation fails: re-read current raw, plan rollback from it to `before`, send, confirm again ->
    `False` if rollback confirmed, else `None` with a clear warning;
  - no save step is known; writes are expected to persist (GS116Ev2 is write-through; GS108PEv2 needs the
    reboot test).

---

## 3. Implementation tasks (in order)

### Task 1 — `agent/netgear_nsdp.py`: pure protocol layer

Create the module with:

- Constants: `HOST_PORT=63321`, `SWITCH_PORT=63322`, `TIMEOUT=1.0`, `READ_RETRIES=2`, `CONFIRM=20`,
  `READ_EVERY=30`, `XOR_KEY=b"NtgrSmartSwitchRock"`, `HOST_MAC=bytes.fromhex("024e53445001")`,
  `RESULT_*` codes, `SPEED_MBPS`, result messages.
- Pure functions:
  - `pack_header(op, seq, host_mac=HOST_MAC, switch_mac=b"\0"*6) -> bytes` (32 bytes, version 1).
  - `parse_reply(data) -> dict` with `version, op, result, blamed, host_mac, switch_mac, seq, signature`.
  - `build_tlv(tag, value=b"") -> bytes`.
  - `parse_tlvs(body, type_only_tags=frozenset()) -> list[tuple[int, bytes]]` exactly as §2.3.
  - `xor_password(password: str) -> bytes` and `auth_v2_token(password: str, mac: bytes, salt: bytes) -> bytes`
    exactly as §2.5; both validate ASCII/latin-1 and `len <= 19`.
  - `bitmap_to_ports(bitmap: bytes) -> set[int]` / `ports_to_bitmap(ports, port_count) -> bytes` MSB-first
    (`port 1 = 0x80` of byte 0, `port 9 = 0x80` of byte 1).
  - `decode_link(records, ports) -> list[dict]` (validate N records, 3 bytes each, ports 1..N in order;
    unknown speed code raises `ValueError`).
  - `decode_stats(records, ports) -> list[dict]` (validate N records, 49 bytes each, ports 1..N; return
    `rx_bytes`, `tx_bytes`, `rx_packets`? — only map `rx_bytes=c[0]`, `tx_bytes=c[1]`, `rx_errors=c[5]`).
  - `decode_vlans(records, ports) -> dict[int, tuple[frozenset, frozenset]]` (validate record length
    `2 + 2 * B`, tagged subset of member, VLAN 1 present).
  - `decode_pvids(records, ports) -> dict[int, int]` (validate N records, 3 bytes, ports 1..N).
  - `decode_lag(records, ports) -> list[tuple[int, int, frozenset]]` (validate record length `2 + B`).
  - `decode_admin(records, ports) -> dict[int, tuple[int, int]]` (GS116Ev2 `0x9400`: `[port][speed][flow]`).
  - `decode_tlv_bitmap(raw8) -> set[int]` (bit N set if `raw8` big-endian integer has bit N-1).
- `ModelProfile` + `PROFILES` as §2.4.

**Unit tests (Task 1)**: write `tests/test_netgear_nsdp.py` with pure tests for every function, the exact
vectors in §2.3/§2.5, all type-only cases, GS108PEv2/GS116Ev2 fixtures from §5 below, truncated/missing
terminator errors, unknown speed code, bitmap round trips for 8 and 16 ports.

### Task 2 — `NsdpClient`

In `agent/netgear_nsdp.py`:

```python
class NsdpClient:
    def __init__(self, host, port=SWITCH_PORT, client_port=HOST_PORT, password="",
                 timeout=TIMEOUT, read_retries=READ_RETRIES, type_only_tags=frozenset()):
        self.host, self.port, self.client_port = host, port, client_port
        self.password = password
        self.timeout, self.read_retries = timeout, read_retries
        self.type_only_tags = type_only_tags
        self._seq = int.from_bytes(os.urandom(2), "big") or 1
```

- `_next_seq()` increments modulo 0xffff skipping 0.
- `_socket()` creates UDP socket, **no SO_REUSEADDR**, binds `("", client_port)`; on `OSError` raise
  `OSError(f"cannot bind UDP {client_port}: {exc} (is another agent or the ProSAFE Plus Utility running?)")`.
- `read(tags)`: op=1, request TLV for each tag with length 0 + end marker; send; collect replies matching
  `sig NSDP`, `op == 2`, `seq`, source IP == host; parse TLVs; retry up to `read_retries` on timeout with a
  new sequence and 0.1 s sleep; return ordered `(tag, value)` list (or raise on non-zero result via
  §2.2).
- `write(config_tlvs)`: builds credential TLV via the backend's selected auth (see below), sends op=3 once,
  expects op=4; maps results via §2.2. No automatic retry.
- `read_salt()`: reads tag `0x0017` and returns 4 bytes.
- Host MAC fixed constant; first request all-zero switch MAC, later requests use `self.switch_mac` once set.
- Add a pure `discover_nsdp(broadcast="255.255.255.255", client_port=HOST_PORT, timeout=...)` helper that
  broadcasts the discovery tag list and returns parsed records (used by optional tooling/HTTP backend).

**Unit tests (Task 2)**: a fake UDP NSDP responder on loopback (dynamic ports; pass `port`/`client_port`
to the client). It must emulate both models:
- unique-sequence enforcement (drop repeated seq),
- GS108PEv2 type-only replies for `TYPE_ONLY_EMPTY_TAGS`,
- GS108PEv2 `0x0300` blamed tag,
- GS116Ev2 `0x0f00` when Plus Utility disabled, `0x0200` for `0x2400` in mode 4, `0x0017` fresh salt,
- write gate: GS108PEv2 requires/accepts `0x000a` XOR credential; GS116Ev2 requires `0x001a` first and
  validates the token against the last salt; wrong token -> `0x0d00`; are 3 wrong tokens -> `0x0e00`,
- assert request sequences, credential TLV first, no write retries, no rollback after auth failure,
- second bind to the same loopback port fails (no `SO_REUSEADDR`).

### Task 3 — `NetgearNsdpBackend` in `agent/netgear_nsdp.py`

```python
class NetgearNsdpBackend(PolledBackend):
    label, docs = "netgear_nsdp", "docs/netgear-nsdp.md"
    read_every = READ_EVERY
    features = frozenset({"device-ssh", "vlan-access", "vlan-tagging"})

    def __init__(self, state_dir, mac=None):
        super().__init__(state_dir, mac, os.environ["NETGEAR_NSDP_HOST"], [], int(os.environ["NETGEAR_NSDP_UPLINK"]),
                         os.environ.get("NETGEAR_NSDP_APPLY", "0") == "1", False, "")
        self.protect = portcfg.port_numbers(os.environ.get("NETGEAR_NSDP_PROTECT", ""))
        self.client = NsdpClient(os.environ["NETGEAR_NSDP_HOST"],
                                  int(os.environ.get("NETGEAR_NSDP_PORT", "63322")),
                                  int(os.environ.get("NETGEAR_NSDP_CLIENT_PORT", "63321")),
                                  password=os.environ["NETGEAR_NSDP_PW"])
        self.limits["max_vlan_count"] = 1000  # overwritten from live 0x6400 by _identify()
        self._profile = None; self._model = None; self._auth = None
        self._auth_blocked = False; self._identified = False; self._raw = None
```

Implement:
- `_identify()` per §2.4; propagate `type_only_tags` to `self.client.type_only_tags`; validate uplink/protect.
- `read_state()` per design §2.6 (batch `[0x0c00, 0x1000]` + `0x9400` for GS116Ev2; unknown model one tag
  at a time). Use `polled.row(i, f"Port {i}", up, speed, False, full_duplex=..., enable=enabled,
  counters=counters)`.
- `read_config()` per design §2.6: require mode 4; batch `[0x2800, 0x3000, 0x6800]` (+ `[0x8800]` when
  profile.lag, + `[0x9400]` when profile.port_admin); build `Raw` and `portcfg.Config`; cache `self._raw`.
- `fit(want, notes)`: force `enabled=True` + note when `not profile or not profile.port_admin`; force
  `name=None` + note; neutralize `edge="auto"`, `guard=False`, `stp=True`, `lag=None`, `loop=False`;
  return `want._replace(priority=None, igmp=None, ports=...)`.
- `refused(want, live)` -> `refusals(...)` list from design §2.7.
- `push(want, live)` per §2.8, including auth-block handling, fresh confirmation, rollback to `before`.
- Logging: log model/profile/limits on identify; log each planned TLV operation with `tag`, `vid`, `member`,
  `tagged`, `port`, `pvid`, `speed`, `flow`; never log `NETGEAR_NSDP_PW`, XOR output, salt/token, or full
  packets. On `push()` start log `translator: %d writes for %s` similar to tplink.

**Unit tests (Task 3)**: use the fake responder:
- read_state/read_config for GS108PEv2 and GS116Ev2;
- mode 0/1/2/3 refusal;
- planner order & invariants (widen -> PVID -> narrow -> delete), access->trunk case, unreferenced VLAN
  creation, VLAN 1 empty refusal, protection/uplink/IGMP/peak 32/100 refusals, active LAG refusal on
  GS116Ev2, unknown model read-only fallback, auth None read-only;
- push success, confirmation failure -> rollback, rollback failure -> None;
- auth failure on first/mid write -> exactly one failed write, no rollback, auth blocked, subsequent push
  sends nothing;
- GS116Ev2 port admin disable/enable writes `0x9400` preserving flow; GS108PEv2 never sends `0x9400`;
- settings/backends tests.

### Task 4 — register backend, settings, docs

1. `agent/dragoman.py`: in `main()` add a lazy branch (mirror the `tplink` branch):
   ```python
   elif kind == "netgear_nsdp":
       from netgear_nsdp import NetgearNsdpBackend
       ports = NetgearNsdpBackend(STATE_DIR, mac=MAC)
   ```
   Also update the module docstring backend list.
2. `agent/settings.py`:
   - `PREFIXES` add `"NETGEAR_"`.
   - `DEVICE_BACKEND` choice add `"netgear_nsdp"` with a short description and doc link.
   - Add settings (after TP-Link block):
     ```python
     # Netgear NSDP backend (GS108PEv2, GS116Ev2)
     Setting("NETGEAR_NSDP_HOST", None, "netgear_nsdp", host, "The switch's management address.", required=True),
     Setting("NETGEAR_NSDP_PORT", "63322", "netgear_nsdp", integer(1, 65535), "The switch's NSDP UDP port (63322)."),
     Setting("NETGEAR_NSDP_CLIENT_PORT", "63321", "netgear_nsdp", integer(1, 65535),
             "The local UDP port bound for NSDP requests/replies (63321). One agent per host/port."),
     Setting("NETGEAR_NSDP_PW", None, "netgear_nsdp", None,
             "The switch's admin password (read-only runs require it too). It is XOR-obfuscated on the wire; keep it in an env file.",
             secret=True, required=True),
     Setting("NETGEAR_NSDP_UPLINK", None, "netgear_nsdp", integer(1, 48),
             "Port number of the uplink: its link and untagged VLAN are never changed.", required=True),
     Setting("NETGEAR_NSDP_PROTECT", None, "netgear_nsdp", port_numbers,
             "Ports the agent must never change, e.g. `3,5-7`: a config that would change anything on one is refused whole.",
             empty_ok=True),
     Setting("NETGEAR_NSDP_APPLY", "0", "netgear_nsdp", flag, "`1` applies the translated config; `0` only logs what differs."),
     ```
   - `SCOPES` add `"netgear_nsdp": "netgear_nsdp"`.
   - In `validate()` add `"netgear_nsdp"` to the `DEVICE_FEATURES_OFF` check tuple
     (`if backend in ("routeros", "swos", "tplink", "junos", "fastiron", "snmp", "netgear_nsdp"):`) so
     any `DEVICE_FEATURES_OFF` is rejected ("cannot withhold ...; it can withhold nothing").
   - Ensure no `DEVICE_BACKEND`-specific `NETGEAR_*` other than these are read (tests enforce).
3. `tests/test_settings.py`: update hardcoded backend choice string/order (currently expected
   `sim, cisco, routeros, swos, tplink, junos, fastiron, snmp`), add `NETGEAR_NSDP` env test cases and
   `DEVICE_FEATURES_OFF` rejection.
4. `tests/test_adopt_guard.py`: add `"NETGEAR_NSDP": (netgear_nsdp.NetgearNsdpBackend, {...})` or follow
   the existing WRITING map pattern.
5. `docs/deploy.md`: run `python tools/env-table.py` after settings changes; manually update the static
   "Networking" paragraph to mention `NETGEAR_NSDP_HOST`: UDP 63322 (out) / local UDP 63321 (replies,
   bind) and that NSDP is not VLAN-isolated on the switch (keep the agent on the management VLAN to protect
   its own traffic).
6. `docs/backends.md`: add the new backend to the list ("Eight exist" -> update count/text) and mention
   `agent/netgear_nsdp.py` + `docs/netgear-nsdp.md`.
7. `README.md`: mention backend + docs link if it lists backends.
8. Do **not** create `docs/netgear-nsdp.md` until hardware gates are passed? Create it as part of final
   deliverables (phase 4) with "Proven, and not" section following `docs/tplink.md`; `docs/netgear/nsdp-design.md`
   already exists and is the design.

### Task 5 — sanitized fixtures

Create `tests/fixtures/netgear_nsdp/` JSON or Python fixtures derived from the raw captures in §5 of
this plan. **Sanitize**: replace lab MACs (`02:11:22:33:44:55`, `02:aa:bb:cc:dd:ee`), serial
(`TESTSERIAL001`, `TESTSERIAL001`), hostname (`sanitized-switch-001`) and IPs with stable placeholders
(e.g. `02:11:22:33:44:55`, `02:aa:bb:cc:dd:ee`, `TESTSERIAL0001`, `test-switch`, `192.0.2.x`). Never put
the GS116Ev2 config backup's `0x0009` password blob in the repo. Keep the structure/lengths identical to
the raw data. Include:
- GS108PEv2: identity TLVs, `0x0c00` (8 ports), `0x1000` (8 x 49 bytes), `0x2000`, `0x2400`, `0x2800`
  no-reply, `0x3000`, `0x6000`, `0x6400`, `0x6800`, `0x7400`, `0x7800`, `0x0300` example, all type-only
  examples in §2.3.
- GS116Ev2: identity TLVs, `0x0014=00000011`, `0x0017` salt examples, `0x0c00` (16 ports), `0x1000`
  (16 x 49 bytes), `0x2000=04`, `0x2400` result `0x0200`, `0x2800` (6 records), `0x3000` (16 records),
  `0x6400=0064`, `0x6800`, `0x7400`, `0x7800`, `0x8800` (8 LAG records), `0x9400` (16 x `[port][01][00]`),
  `0xf800=00`.

Raw capture excerpts you can use (all read-only live NSDP op=1 captures; full bodies in §5).

---

## 4. Live hardware validation gates (GS108PEv2 + GS116Ev2)

Run these only after all unit tests pass. Pass conditions in design §5.2. Record outputs under `work/` or
logs (not in repo). Use one wrong-password attempt max.

1. Read-only backend run on both switches (`NETGEAR_NSDP_APPLY=0`): identity/model guard, port table,
   counters, mode checks. GS108PEv2 mode 0 -> read_config refuses.
2. GS108PEv2: operator enables **802.1Q Advanced** via Windows ProSAFE Plus Utility (resets VLAN
   membership; confirm management link survives). Re-read: `0x2800` must return 4-byte records; batch
   `[0x2800, 0x3000, 0x6800]` works. Capture raw hex.
3. GS116Ev2: batched read `[0x0c00, 0x1000]` works.
4. CRC counter check: induce a CRC error if practical and compare HTTP vs `0x1000` `c[5]` vs `c[2]`
   (document which one matched in `docs/netgear-nsdp.md` or a note; adjust the single mapping if needed).
5. Client source port: send a read from a source port != 63321 (e.g. 63331) to confirm the switch replies
   (only needed for bridge multi-container mode; macvlan can use 63321).
6. GS116Ev2 auth: auth-v2 token computed from fresh `0x0017` salt; a correct password write succeeds;
   one wrong token returns `0x0d00` and triggers auth-block; do not make 3 consecutive wrong attempts.
7. GS108PEv2 auth: XOR TLV `0x000a`; one wrong password returns `0x0700` and auth-blocks; check whether a
   write without credential is rejected (documents the write-auth enforcement).
8. Disposable VLAN test on both: create VLAN 123 on an unused port, change PVID, read back, narrow, empty,
   delete. Verify empty VLAN creation via `0x2800 [vid][0][0]` persists/reads back. On GS108PEv2 attach a
   second client on a spare port (only port 8 is linked).
9. GS116Ev2 port admin: read `0x9400`; disable a spare port then re-enable; confirm readback and link change.
10. Reboot persistence on both models after a confirmed write.
11. Rollback/failure injection on a harmless VLAN.

If any gate fails, record exact raw request/response hex, expected vs actual, and stop claiming that
feature; update docs.

---

## 5. Raw fixtures and expected values

### 5.1 GS108PEv2 V1.00.12 live NSDP read responses (result 0x0000 unless noted; body = bytes after 32-byte header)

```
0x0001 00010009475331303850457632ffff0000
0x0002 000200020000ffff0000
0x0003 00030000ffff0000
0x0004 00040006021122334455ffff0000
0x0005 00050000ffff0000
0x0006 00060004c000020affff0000
0x0007 00070004ffffff00ffff0000
0x0008 00080004c0000201ffff0000
0x0009 0009ffff0000
0x000a 000affff0000
0x000b 000b000101ffff0000
0x000c 000c000101ffff0000
0x000d 000d0007312e30302e3132ffff0000
0x000e 000e0000ffff0000
0x000f 000f000101ffff0000
0x0010 0010ffff0000
0x0011 0011ffff0000
0x0012 0012ffff0000
0x0014 0014000400000001ffff0000
0x0015 result 0x0300 body ffff0000 (blamed tag 0x0015)
0x0c00 0c0000030100010c0000030200010c0000030300010c0000030400010c0000030500010c0000030600010c0000030700010c000003080501ffff0000
0x1000 1000003101000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000003102000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000031030000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000003104000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000310500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000031060000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000003107000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000310800000000008142fb0000000000004eb10000000000000000000000000000000000000000000000000000000000000000ffff0000
0x2000 2000000100ffff0000
0x2400 240000030001ff2400000300020024000003000300240000030004002400000300050024000003000600240000030007002400000300080024000003000900ffff0000
0x2800 NO REPLY in VLAN mode 0
0x3000 3000000301000130000003020001300000030300013000000304000130000003050001300000030600013000000307000130000003080001ffff0000
0x3400 3400000102ffff0000
0x3800 380000020104380000020204380000020304380000020404380000020504380000020604380000020704380000020804ffff0000
0x4c00 4c00000501000000004c00000502000000004c00000503000000004c00000504000000004c00000505000000004c00000506000000004c00000507000000004c0000050800000000ffff0000
0x5400 5400000100ffff0000
0x5c00 5c000003000000ffff0000
0x6000 6000000108ffff0000
0x6400 640000020020ffff0000
0x6800 6800000400010001ffff0000
0x6c00 6c00000100ffff0000
0x7000 7000000100ffff0000
0x7400 74000008000000087ffcffffffff0000
0x7800 78000015015445535453455249414c30303100001c201000a2ffff0000
0x7c00 7c00000101ffff0000
0x8000 8000ffff0000
```

Other observed GS108PEv2 responses:
- `0x0016`-`0x001f`: result `0x0300`, body `ffff0000`, blamed tag = requested tag.
- `0x0800` / `0x0a00` request: result `0x0000`, body `0800ffff0000` (response tag `0x0800`, type-only).
- `0x8400`/`0x8800`/`0x8c00`: result `0x0000`, body `ttttffff0000` (type-only empty).
- `0x9000`: result `0x0000`, body `9000000100ffff0000`.
- `0x9400`, `0x9800`, ..., `0xc000`, `0xa800`, `0xf800`: result `0x0300`, blamed tag = requested tag.
- Batched empty-TLV examples:
  - request `[0x09,0x0a,0x10,0x11,0x12,0x0e]` -> `0009000a001000110012000e0000ffff0000`
  - request `[0x0e,0x0a,0x0b]` -> `000e0000000a000b000101ffff0000`
  - request `[0x03,0x05,0x09,0x0a,0x10,0x11,0x12,0x14]` -> `00030000000500000009000a0010001100120014000400000001ffff0000`
  - request `[0x01,0x0a,0x0d,0x10,0x0c00]` -> `00010009475331303850457632000a000d0007312e30302e313200100c000003010001...` (full: `00010009475331303850457632000a000d0007312e30302e313200100c0000030100010c0000030200010c0000030300010c0000030400010c0000030500010c0000030600010c0000030700010c000003080501ffff0000`)

### 5.2 GS116Ev2 V2.6.0.50 live NSDP read responses (Plus Utility enabled)

```
0x0001 4753313136457632
0x0002 0000
0x0003 73616e6974697a65642d7377697463682d303031
0x0004 02aabbccddee
0x0005 (explicit length 0: body 00050000ffff0000)
0x0006 c0000203
0x0007 ffffff00
0x0008 c0000201
0x000b 00
0x000c 02
0x000d 322e362e302e3530
0x000e 322e362e302e3433
0x000f 01
0x0014 00000011
0x0017 <fresh 4-byte salt per read, e.g. e4b9d26a / 4dc31542>
0x001a result 0x0300 (write-only)
0x0c00 010500 | 020000 | 030000 | 040400 | 050400 | 060500 | 070000 | 080000 | 090000 | 0a0000 | 0b0000 | 0c0000 | 0d0000 | 0e0000 | 0f0000 | 100500
0x1000 (16 records; e.g. port 1 = 01000000115a608d4d0000000074fd9faf00000000036bbc3d000000000001202c0000000000083b8a0000000000000000)
0x1c00 (16 records; e.g. 010000000000000001, 020000000000000000, 030000000300000000, ...)
0x2000 04
0x2400 result 0x0200, body empty (not applicable in 802.1Q mode)
0x2800 0001bfb90000 | 0002f000b000 | 0003b000b000 | 0004b006b000 | 0005b000b000 | 000a80428000
0x3000 010001 | 020002 | 030001 | 040001 | 050001 | 060001 | 070001 | 080001 | 090001 | 0a000a | 0b0001 | 0c0001 | 0d0001 | 0e0004 | 0f0004 | 100001
0x3400 02
0x3800 0103 | 0203 | 0303 | 0403 | 0503 | 0603 | 0703 | 0803 | 0903 | 0a03 | 0b03 | 0c03 | 0d03 | 0e03 | 0f03 | 1003
0x3c00 0003 | 0104 | 0204 | 0303 | 0402 | 0502 | 0601
0x4400 ff
0x4800 ff
0x4c00 16 records [port]00000000
0x5000 16 records [port]00000000
0x5400 00
0x5800 16 records [port]00000001
0x5c00 00000000
0x6000 6000000110ffff0000 (port count 0x10 = 16)
0x6400 0064
0x6800 00010001
0x6c00 00
0x7000 00
0x7400 2000021fffff7ffd
0x7800 015445535453455249414c30303100000000000000
0x7c00 00
0x8000 0000
0x8400 01
0x8800 01000000 | 02000000 | 03000000 | 04000000 | 05000000 | 06000000 | 07000000 | 08000000
0x8c00 08
0x9000 00
0x9400 94000003010100 | 94000003020100 | ... | 94000003100100 (16 records [port][01][00])
0xa800 01
0xf800 00
```

Extra GS116Ev2 probe results: `0x0017` works; `0x001a` read `0x0300`; `0x0800`/`0x4000` read `0x0300`;
`0x9800`/`0x9c00`/`0xa000`/`0xa400`/`0xac00`/`0xb000`/`0xb400`/`0xf000`/`0xf400`/`0xfc00` read `0x0300`
(blamed tag echoed); `0xa800 = 01`; `0xf800 = 00`.

Approval of the batch: a 12-tag request
`[0x0001, 0x0c00, 0x1000, 0x2000, 0x2400, 0x3000, 0x3400, 0x3800, 0x6000, 0x6400, 0x6800, 0x9000]`
returned 730 bytes with all groups in request order on GS108PEv2.

---

### 5.3 Machine-readable fixture bodies (raw, before sanitization)

These are exact live capture bodies (hex of the bytes after the 32-byte NSDP header). They include
lab MACs/serials/IPs — **sanitize them before committing** into `tests/fixtures/netgear_nsdp/`
(replace MACs, serial, hostname, IPs with stable placeholders of the same length; keep all TLVs and
lengths identical). `GS116EV2_FULL_BODIES` was reconstructed from the raw TLV values captured by
`nsdp_inventory.py` (one record per tag; multi-record tags are concatenated); `GS116EV2_EXTRA_BODIES`
and `GS108PEV2_FULL_BODIES` are full bodies from our probes; `None` means no reply (GS108PEv2 0x2800
in VLAN mode 0).

```python
GS116EV2_FULL_BODIES = {

    0x0001: (0x0000, '000100084753313136457632ffff0000'),

    0x0002: (0x0000, '000200020000ffff0000'),

    0x0003: (0x0000, '0003001473616e6974697a65642d7377697463682d303031ffff0000'),

    0x0004: (0x0000, '0004000602aabbccddeeffff0000'),

    0x0005: (0x0000, '00050000ffff0000'),

    0x0006: (0x0000, '00060004c0000203ffff0000'),

    0x0007: (0x0000, '00070004ffffff00ffff0000'),

    0x0008: (0x0000, '00080004c0000201ffff0000'),

    0x000b: (0x0000, '000b000100ffff0000'),

    0x000c: (0x0000, '000c000102ffff0000'),

    0x000d: (0x0000, '000d0008322e362e302e3530ffff0000'),

    0x000e: (0x0000, '000e0008322e362e302e3433ffff0000'),

    0x000f: (0x0000, '000f000101ffff0000'),

    0x0014: (0x0000, '0014000400000011ffff0000'),

    0x0c00: (0x0000, '0c0000030105000c0000030200000c0000030300000c0000030404000c0000030504000c0000030605000c0000030700000c0000030800000c0000030900000c0000030a00000c0000030b00000c0000030c00000c0000030d00000c0000030e00000c0000030f00000c000003100500ffff0000'),

    0x1000: (0x0000, '1000003101000000115a608d4d0000000074fd9faf00000000036bbc3d000000000001202c0000000000083b8a0000000000000000100000310200000000001417760000000000000919000000000000152500000000000003670000000000000dc8000000000000000010000031030000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000003104000000000033312d0000000005c6b7510000000000009b5400000000000000a90000000000000104000000000000000010000031050000000001cdd3e40000000006788ada0000000000029c2200000000000000b600000000000005b8000000000000000010000031060000000003aff5d2000000000b56249d000000000005249c00000000000003a500000000000018eb0000000000000000100000310700000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000031080000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000003109000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000310a000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000310b000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000310c000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000310d000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000310e000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000310f000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000311000000000718c7228000000114bc92a110000000001aedef5000000000000159c00000000000004d90000000000000000ffff0000'),

    0x1c00: (0x0000, '1c0000090100000000000000011c0000090200000000000000001c0000090300000003000000001c0000090400000000000000011c0000090500000000000000011c0000090600000000000000011c0000090700000003000000001c0000090800000003000000001c0000090900000003000000001c0000090a00000003000000001c0000090b00000003000000001c0000090c00000003000000001c0000090d00000003000000001c0000090e00000003000000001c0000090f00000003000000001c000009100000000000000001ffff0000'),

    0x2000: (0x0000, '2000000104ffff0000'),

    0x2400: (0x0200, ''),

    0x2800: (0x0000, '280000060001bfb90000280000060002f000b000280000060003b000b000280000060004b006b000280000060005b000b00028000006000a80428000ffff0000'),

    0x3000: (0x0000, '300000030100013000000302000230000003030001300000030400013000000305000130000003060001300000030700013000000308000130000003090001300000030a000a300000030b0001300000030c0001300000030d0001300000030e0004300000030f000430000003100001ffff0000'),

    0x3400: (0x0000, '3400000102ffff0000'),

    0x3800: (0x0000, '380000020103380000020203380000020303380000020403380000020503380000020603380000020703380000020803380000020903380000020a03380000020b03380000020c03380000020d03380000020e03380000020f03380000021003ffff0000'),

    0x3c00: (0x0000, '3c00000200033c00000201043c00000202043c00000203033c00000204023c00000205023c0000020601ffff0000'),

    0x4400: (0x0000, '44000001ffffff0000'),

    0x4800: (0x0000, '48000001ffffff0000'),

    0x4c00: (0x0000, '4c00000501000000004c00000502000000004c00000503000000004c00000504000000004c00000505000000004c00000506000000004c00000507000000004c00000508000000004c00000509000000004c0000050a000000004c0000050b000000004c0000050c000000004c0000050d000000004c0000050e000000004c0000050f000000004c0000051000000000ffff0000'),

    0x5000: (0x0000, '500000050100000000500000050200000000500000050300000000500000050400000000500000050500000000500000050600000000500000050700000000500000050800000000500000050900000000500000050a00000000500000050b00000000500000050c00000000500000050d00000000500000050e00000000500000050f00000000500000051000000000ffff0000'),

    0x5400: (0x0000, '5400000100ffff0000'),

    0x5800: (0x0000, '580000050100000001580000050200000001580000050300000001580000050400000001580000050500000001580000050600000001580000050700000001580000050800000001580000050900000001580000050a00000001580000050b00000001580000050c00000001580000050d00000001580000050e00000001580000050f00000001580000051000000001ffff0000'),

    0x5c00: (0x0000, '5c00000400000000ffff0000'),

    0x6400: (0x0000, '640000020064ffff0000'),

    0x6800: (0x0000, '6800000400010001ffff0000'),

    0x6c00: (0x0000, '6c00000100ffff0000'),

    0x7000: (0x0000, '7000000100ffff0000'),

    0x7400: (0x0000, '740000082000021fffff7ffdffff0000'),

    0x7800: (0x0000, '78000015015445535453455249414c30303100000000000000ffff0000'),

    0x7c00: (0x0000, '7c00000100ffff0000'),

    0x8000: (0x0000, '800000020000ffff0000'),

    0x8400: (0x0000, '8400000101ffff0000'),

    0x8800: (0x0000, '88000004010000008800000402000000880000040300000088000004040000008800000405000000880000040600000088000004070000008800000408000000ffff0000'),

    0x8c00: (0x0000, '8c00000108ffff0000'),

    0x9000: (0x0000, '9000000100ffff0000'),

    0xa800: (0x0000, 'a800000101ffff0000'),

    0xf800: (0x0000, 'f800000100ffff0000'),

}

GS116EV2_EXTRA_BODIES = {

    0x0017: (0x0000, '00170004e4b9d26affff0000'),

    0x001a: (0x0300, 'ffff0000'),

    0x017b: (0x0000, '001700044dc31542ffff0000'),

    0x6000: (0x0000, '6000000110ffff0000'),

    0x9400: (0x0000, '940000030101009400000302010094000003030100940000030401009400000305010094000003060100940000030701009400000308010094000003090100940000030a0100940000030b0100940000030c0100940000030d0100940000030e0100940000030f010094000003100100ffff0000'),

    0x9800: (0x0300, 'ffff0000'),

    0x9c00: (0x0300, 'ffff0000'),

    0xa000: (0x0300, 'ffff0000'),

    0xa400: (0x0300, 'ffff0000'),

    0xac00: (0x0300, 'ffff0000'),

    0xb000: (0x0300, 'ffff0000'),

    0xb400: (0x0300, 'ffff0000'),

    0xf000: (0x0300, 'ffff0000'),

    0xf400: (0x0300, 'ffff0000'),

    0xfc00: (0x0300, 'ffff0000'),

}

GS108PEV2_FULL_BODIES = {

    0x0000: None,  # NO REPLY

    0x0001: (0x0000, '00010009475331303850457632ffff0000'),

    0x0002: (0x0000, '000200020000ffff0000'),

    0x0003: (0x0000, '00030000ffff0000'),

    0x0004: (0x0000, '00040006021122334455ffff0000'),

    0x0005: (0x0000, '00050000ffff0000'),

    0x0006: (0x0000, '00060004c000020affff0000'),

    0x0007: (0x0000, '00070004ffffff00ffff0000'),

    0x0008: (0x0000, '00080004c0000201ffff0000'),

    0x0009: (0x0000, '0009ffff0000'),

    0x000a: (0x0000, '000affff0000'),

    0x000b: (0x0000, '000b000101ffff0000'),

    0x000c: (0x0000, '000c000101ffff0000'),

    0x000d: (0x0000, '000d0007312e30302e3132ffff0000'),

    0x000e: (0x0000, '000e0000ffff0000'),

    0x000f: (0x0000, '000f000101ffff0000'),

    0x0010: (0x0000, '0010ffff0000'),

    0x0011: (0x0000, '0011ffff0000'),

    0x0012: (0x0000, '0012ffff0000'),

    0x0013: None,  # NO REPLY

    0x0014: (0x0000, '0014000400000001ffff0000'),

    0x0015: (0x0300, 'ffff0000'),

    0x0016: (0x0300, 'ffff0000'),

    0x0017: (0x0300, 'ffff0000'),

    0x0018: (0x0300, 'ffff0000'),

    0x0019: (0x0300, 'ffff0000'),

    0x001a: (0x0300, 'ffff0000'),

    0x001b: (0x0300, 'ffff0000'),

    0x001c: (0x0300, 'ffff0000'),

    0x001d: (0x0300, 'ffff0000'),

    0x001e: (0x0300, 'ffff0000'),

    0x001f: (0x0300, 'ffff0000'),

    0x0c00: (0x0000, '0c0000030100010c0000030200010c0000030300010c0000030400010c0000030500010c0000030600010c0000030700010c000003080501ffff0000'),

    0x1000: (0x0000, '1000003101000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000310200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000031030000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000003104000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000310500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000031060000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000003107000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000100000310800000000008142fb0000000000004eb10000000000000000000000000000000000000000000000000000000000000000ffff0000'),

    0x1400: None,  # NO REPLY

    0x1800: None,  # NO REPLY

    0x1c00: (0x0000, '1c0000090000000000d9d9d9fbffff0000'),

    0x2000: (0x0000, '2000000100ffff0000'),

    0x2400: (0x0000, '240000030001ff2400000300020024000003000300240000030004002400000300050024000003000600240000030007002400000300080024000003000900ffff0000'),

    0x2800: None,  # NO REPLY

    0x2c00: None,  # NO REPLY

    0x3000: (0x0000, '3000000301000130000003020001300000030300013000000304000130000003050001300000030600013000000307000130000003080001ffff0000'),

    0x3400: (0x0000, '3400000102ffff0000'),

    0x3800: (0x0000, '380000020104380000020204380000020304380000020404380000020504380000020604380000020704380000020804ffff0000'),

    0x3c00: (0x0000, '3c00ffff0000'),

    0x4000: (0x0000, '4000ffff0000'),

    0x4400: (0x0000, '4400ffff0000'),

    0x4800: (0x0000, '4800ffff0000'),

    0x4c00: (0x0000, '4c00000501000000004c00000502000000004c00000503000000004c00000504000000004c00000505000000004c00000506000000004c00000507000000004c0000050800000000ffff0000'),

    0x5000: (0x0000, '500000050100000000500000050200000000500000050300000000500000050400000000500000050500000000500000050600000000500000050700000000500000050800000000ffff0000'),

    0x5400: (0x0000, '5400000100ffff0000'),

    0x5800: (0x0000, '580000050100000000580000050200000000580000050300000000580000050400000000580000050500000000580000050600000000580000050700000000580000050800000000ffff0000'),

    0x5c00: (0x0000, '5c000003000000ffff0000'),

    0x6000: (0x0000, '6000000108ffff0000'),

    0x6400: (0x0000, '640000020020ffff0000'),

    0x6800: (0x0000, '6800000400010001ffff0000'),

    0x6c00: (0x0000, '6c00000100ffff0000'),

    0x7000: (0x0000, '7000000100ffff0000'),

    0x7400: (0x0000, '74000008000000087ffcffffffff0000'),

    0x7800: (0x0000, '78000015015445535453455249414c30303100001c201000a2ffff0000'),

    0x7c00: (0x0000, '7c00000101ffff0000'),

    0x8000: (0x0000, '8000ffff0000'),

    0x8400: (0x0000, '8400ffff0000'),

    0x8800: (0x0000, '8800ffff0000'),

    0x8c00: (0x0000, '8c00ffff0000'),

    0x9000: (0x0000, '9000000100ffff0000'),

    0x9400: (0x0300, 'ffff0000'),

    0x9800: (0x0300, 'ffff0000'),

    0x9c00: (0x0300, 'ffff0000'),

    0xa000: (0x0300, 'ffff0000'),

    0xa400: (0x0300, 'ffff0000'),

    0xa800: (0x0300, 'ffff0000'),

    0xac00: (0x0300, 'ffff0000'),

    0xb000: (0x0300, 'ffff0000'),

    0xb400: (0x0300, 'ffff0000'),

    0xb800: (0x0300, 'ffff0000'),

    0xbc00: (0x0300, 'ffff0000'),

    0xc000: (0x0300, 'ffff0000'),

    0x0800: (0x0000, '0800ffff0000'),

    0x0a00: (0x0000, '0800ffff0000'),

}

```

## 6. Definition of done

- `python -W ignore -m unittest discover -s tests -t . -v` passes (including new tests).
- `python tools/env-table.py --check` passes.
- Docker import check from `.github/workflows/ci.yml` still passes (`python -c "import dragoman, cisco,
  routeros, swos, tplink, junos, fastiron, snmp, healthcheck, netgear_nsdp"` in the agent dir).
- Read-only run against both lab switches parses identity, ports, counters and config; GS108PEv2 in mode 0
  refuses config with a clear error; GS116Ev2 reads config in mode 4.
- All hardware gates in §4 that the lab permits are executed and recorded; any failing gate is documented
  as unsupported rather than claimed.
- Docs updated: `docs/netgear/nsdp-design.md` (already the design), `docs/netgear-nsdp.md` (user doc),
  `docs/backends.md`, `docs/deploy.md` (env table + networking paragraph), `docs/netgear/design.md`
  cross-link, `examples/netgear_nsdp.env`, `README.md` if applicable.
- No secrets or live MAC/serial/IP in repo fixtures or docs.
