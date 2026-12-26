# Design: generic Netgear NSDP backend for dragoman (`DEVICE_BACKEND=netgear_nsdp`)

Status: **implemented and hardware-validated** in `agent/netgear_nsdp.py` (`DEVICE_BACKEND=netgear_nsdp`); see
`docs/netgear-nsdp.md` for the user guide and "Proven, and not". Based on read-only live NSDP inventories of a
**GS108PEv2 V1.00.12** (`192.0.2.10`) and a **GS116Ev2 V2.6.0.50** (`192.0.2.3`, Plus Utility enabled),
static analysis of the GS108PEv2 firmware, static analysis of ProSAFE Plus Utility 2.7.8, and NSDP prior
art.

Related documents:
- `docs/netgear/gs108pev2-design.md` — the GS108PEv2-specific analysis and first version of this design.
- `docs/netgear/design.md` — the GS116Ev2/JGS516PE **HTTP web-UI** backend design.
- `docs/netgear/firmware-api-design.md` — on-device/companion clean API options.
- `docs/netgear/nsdp-implementation-plan.md` — the execution plan for a fresh session implementing this design.
- `work/gs108/review/REPORT.md` — independent critical review of this design (P0/P1/P2 findings and questions).
- Evidence: `work/gs108/ANALYSIS_GS108PEV2.md`, `work/gs108/{live,protocol,utility,priorart}/REPORT.md`,
  `work/live/NSDP_FULL_INVENTORY.md`, `work/live/nsdp_inventory_raw.json`,
  `work/gs108/live/compare_models.txt`.

## 0. Recommendation

Build **one generic NSDP backend**: `DEVICE_BACKEND=netgear_nsdp`, implemented as a `PolledBackend` in
`agent/netgear_nsdp.py` that speaks **NSDP v1 over UDP (host 63321 -> switch 63322)** and selects a small
**`ModelProfile`** from the model string in TLV `0x0001`.

- **Initial supported models (allowlist):**
  - `GS108PEv2` (8 ports, max 32 VLANs, password scheme `0x0014 = 0x00000001`, i.e. v1 XOR only)
  - `GS116Ev2` (16 ports, max 100 VLANs, password scheme `0x0014 = 0x00000011`, i.e. v1 XOR + auth-v2)
- **Unknown models:** identity and read-only port state can still be parsed if they answer the common TLVs,
  but `read_config()` / writes are refused with a clear "no profile for model X" error. Adding a model is a
  new `ModelProfile` entry plus fixtures.
- **v1 capabilities:** `{"device-ssh", "vlan-access", "vlan-tagging"}`; `limits["max_vlan_count"]` is
  taken from live TLV `0x6400` (32 on GS108PEv2, 100 on GS116Ev2).
- **Reads are unauthenticated** on both models and provide: model/MAC/firmware/serial/auth flags/port
  count/max VLANs/supported-TLV bitmap, per-port link+speed (`0x0c00`), 6 port counters (`0x1000`), VLAN
  engine mode (`0x2000`), 802.1Q VLAN table (`0x2800`), PVIDs (`0x3000`) and the IGMP-snooping VLAN
  (`0x6800`).
- **Writes (VLANs only):** credential TLV first, then one config TLV per write request:
  - `0x2800` `[vid u16][member bitmap][tagged bitmap]` (create/update)
  - `0x2c00` `[vid u16]` (delete)
  - `0x3000` `[port u8][vid u16]` (PVID)
  - bitmap length is `ceil(port_count / 8)` bytes (1 byte for 8-port, 2 bytes for 16-port), MSB-first
    (port 1 = bit 7 of byte 0).
- **Authentication is selected at runtime from TLV `0x0014`:**
  - `bit0` only (`0x01`) -> **XOR v1**: TLV `0x000a` = password XOR repeating 19-byte key
    `NtgrSmartSwitchRock` (GS108PEv2).
  - `bit4` (`0x10`) -> **auth v2** (GS116Ev2, `0x0014 = 0x11`): read the 4-byte salt with TLV `0x0017`,
    compute the 8-byte token (XOR fold of the 20-byte NUL-padded password, the 6-byte switch MAC and the
    salt) and send it as TLV `0x001a`, first in the write request. The salt is regenerated on every
    `0x0017` read (`e4b9d26a` -> `4dc31542` live), and only the most recent salt's token is valid.
  - `bit3` (`0x08`, 4-byte hash) -> not implemented; writes are refused.
  - Any other value -> writes are refused.
  - GS116Ev2 write gate (firmware): first TLV must be `0x001a`; missing it returns `0x0600` (except a
    lone `0x000b` DHCP-mode write); a legacy `0x000a` first TLV returns `0x0200`; a wrong token returns
    `0x0d00`, and 3 failures start a lockout that returns `0x0e00`. GS108PEv2 uses `0x000a` XOR and has
    no lockout evidence (be conservative anyway).
- **VLAN safety:** require the switch to already be in **802.1Q Advanced VLAN mode (TLV `0x2000 = 4`)**.
  Never write `0x2000`: a mode change resets all VLAN membership and can cut management off. If the mode is
  0 (live GS108PEv2 default) or a port-based/basic mode, `read_config()` raises a clear error and nothing is
  written.
- **Plus Utility gate (GS116Ev2):** non-discovery NSDP reads only work when "Plus Utility" is enabled on
  the switch (`0xF800` reads `00` = enabled; when disabled non-discovery reads return result `0x0f00`).
  The backend detects this and raises a clear error telling the operator to enable Plus Utility in the web
  UI. (GS108PEv2 has no web UI and no `0xF800` tag; its reads always work.)
- **Never managed by this backend:** STP, LAG, IGMP snooping settings, QoS, mirroring, loop detection,
  PoE (fixed hardware, no NSDP TLVs), LLDP, MAC table, port descriptions/names, **port enable/disable,
  speed/duplex/flow control** (GS108PEv2 has no NSDP write path at all; GS116Ev2's `0x9400` exists but is
  not used by v1). `fit()` forces `enabled=True` and `name=None` and notes it.

## 1. Evidence: two live models side by side

### 1.1 Live units observed (read-only)

| Item | GS108PEv2 | GS116Ev2 |
|---|---|---|
| Address | `192.0.2.10` | `192.0.2.3` |
| Model (`0x0001`) | `GS108PEv2` | `GS116Ev2` |
| MAC (`0x0004`) | `02:11:22:33:44:55` | `02:aa:bb:cc:dd:ee` |
| Firmware (`0x000d` / `0x000e`) | `1.00.12` / empty | `2.6.0.50` / `2.6.0.43` |
| Image fields (`0x000c` / `0x000f`) | `01` / `01` | `02` / `01` (GS116Ev2 inventory decodes `0x000c` = image count 2, `0x000f` = active image 1; ProSAFE utility TLV names are active image / next active image — raw values preserved) |
| IP / mask / gateway (`0x0006`-`0x0008`) | `192.0.2.10` / `255.255.255.0` / `192.0.2.1` | `192.0.2.3` / `255.255.255.0` / `192.0.2.1` |
| Name (`0x0003`) | empty | `sanitized-switch-001` |
| DHCP (`0x000b`) | `01` (DHCP) | `00` (static) |
| Serial (`0x7800`) | `01` + ASCII `TESTSERIAL001` + 7 trailing bytes `00001c201000a2` | `01` + ASCII `TESTSERIAL001` + NUL padding (21 bytes) |
| Ports (`0x6000`) | `08` (8) | `10` (16) |
| Max 802.1Q VLANs (`0x6400`) | `0020` = **32** | `0064` = **100** |
| Auth flags (`0x0014`) | `00000001` (v1 XOR) | `00000011` (v1 XOR + auth v2) |
| Salt (`0x0017`) | `0x0300` unsupported | 4 bytes, fresh per read (`e4b9d26a`, then `4dc31542`) |
| Auth v2 token (`0x001a`) | `0x0300` unsupported | `0x0300` on read (write-only) |
| Plus Utility state (`0xF800`) | `0x0300` unsupported | `00` = enabled (1 = disabled per HTTP semantics) |
| Supported-TLV bitmap (`0x7400`) | `000000087ffcffff` | `2000021fffff7ffd` |
| VLAN mode (`0x2000`) | `00` (disabled) | `04` (802.1Q Advanced) |
| Port-based VLAN (`0x2400`) | read table: VLAN 1 = `ff`, VLANs 2-9 empty | result `0x0200` (not applicable in 802.1Q mode) |
| 802.1Q VLAN (`0x2800`) | no reply while VLAN mode 0 | 6 records of 6 bytes (`vid + member u16 + tagged u16`) |
| PVIDs (`0x3000`) | 8 records, all PVID 1 | 16 records; `1,2,1,1,1,1,1,1,1,10,1,1,1,4,4,1` |
| Port mirror (`0x5c00`) | `000000` (3 bytes, 8 ports) | `00000000` (4 bytes, 16 ports) |
| IGMP snooping (`0x6800`) | `00010001` (enabled, VLAN 1) | `00010001` (enabled, VLAN 1) |
| QoS mode (`0x3400`) / priority (`0x3800`) | `02` / 8 records priority `04` | `02` / 16 records priority `03` |
| Queue map (`0x3c00`) | type-only (empty) | 7 records `00:03 01:04 02:04 03:03 04:02 05:02 06:01` |
| Rate modes (`0x4400`/`0x4800`) | type-only (empty) | `ff` / `ff` |
| Ingress/egress rate (`0x4c00`/`0x5000`) | 8 records, rate 0 | 16 records, rate 0 |
| Storm filter (`0x5400`) / rate (`0x5800`) | `00` / 8 records rate 0 | `00` / 16 records rate 1 |
| LAG (`0x8400`/`0x8800`/`0x8c00`) | empty | `01` / 8 groups (all disabled) / `08` |
| Loop detection (`0x9000`) | `00` | `00` |
| Port admin (`0x9400`) | `0x0300` unsupported | 16 records `[port][01][00]` (Auto, flow disabled) |
| Power saving (`0xa800`) | `0x0300` | `01` (enabled) |
| Plus Utility (`0xf800`) | `0x0300` | `00` (enabled) |
| Port description (`0xb000`) | `0x0300` | `0x0300` |
| Registration (`0x7c00`) | `01` | `00` |

Port state: on the GS108PEv2 only port 8 is linked (1000M); its `0x1000` counters increment. On the
GS116Ev2 ports 1, 4, 5, 6 and 16 are linked (1000M/100M/100M/1000M/1000M) and the 6 counters per port are
populated. Both `0x0c00` record format is `[port][speed code][flow byte]`:
GS108PEv2 has third byte `01` on all ports, GS116Ev2 has `00` on all ports (HTTP flow control is Disable on
all GS116Ev2 ports). **Do not interpret the third byte for v1**; keep it in raw only.

Macro differences relevant to implementers:

| Behavior | GS108PEv2 | GS116Ev2 |
|---|---|---|
| Non-discovery read with Plus Utility disabled | n/a (always enabled) | result `0x0f00`, no TLVs |
| Unsupported TLV read | `0x0300` + blamed tag, no TLVs | `0x0300` + blamed tag, no TLVs (e.g. `0x0800`, `0x4000`, `0x001a`, `0x9800`, `0xb000`) |
| Inapplicable read | `0x2800` -> **no reply** in VLAN mode 0 | `0x2400` -> result `0x0200` in 802.1Q mode |
| Tags `>= 0x9400` | always `0x0300` (no handlers) | supported selectively: `0x9400`, `0xa800`, `0xf800` OK; `0x9800`+ `0x0300` |
| Empty TLV encoding | some tags type-only with no length field (see §1.2) | ordinary `type,len=0` |
| Password auth | XOR v1 only | auth v2 preferred (`0x0014 = 0x11`) |
| Port count / VLANs | 8 / 32 | 16 / 100 |
| VLAN mode out of the box | 0 (disabled) | 4 (Advanced 802.1Q) |

### 1.2 Protocol facts common to both models

- **Transport:** UDP. Host binds local port **63321** and sends to switch port **63322**; the switch replies
  from 63322 to the host's source port. Broadcast discovery to `192.0.2.255:63322` (or `255.255.255.255`)
  is answered by both switches and does not cross routers (use the subnet broadcast address on the switch's
  own L2 segment). Unicast NSDP to the switch IP is ordinary UDP and can be routed unless filtered; the
  switch itself does not filter by source IP or VLAN (confirmed: reads work from a non-management VLAN, see
  §4.3).
- **Header (32 bytes, big-endian):** version `1`; op (`1` read request, `2` read response, `3` write request,
  `4` write response); result u16; blamed tag u16 at bytes 4-5; reserved 4 bytes; host MAC 6; switch MAC 6;
  reserved 2; sequence u16 at 22; signature `NSDP` at 24; reserved 4. TLVs after byte 32, terminated by
  `ffff 0000`.
- **Result codes:** `0x0000` OK; `0x0100` version not supported; `0x0200` command/op not supported (or
  not applicable in current mode); `0x0300` TLV type not supported (blamed tag in header bytes 4-5, no
  TLVs); `0x0400` TLV length error; `0x0500` TLV value error; `0x0600` GS116Ev2 write not prefixed by
  `0x001a` (auth required); `0x0700` password validate mismatch; `0x0d00` GS116Ev2 wrong `0x001a` token;
  `0x0e00` GS116Ev2 auth lockout; `0x0f00` GS116Ev2 Plus Utility disabled ("NSDP excepting discovery are
  disabled"). GS116Ev2 firmware never produces `0x0800`. Result is the firmware return code in the high
  byte (`0xRR00`).
- **Sequence numbers must change.** Both switches ignore repeated sequence numbers after the first request.
  The ProSAFE Plus Utility uses a global counter seeded from the clock and incremented per command. The
  8051-based GS108PEv2 also drops requests if polled too quickly; send one request at a time and pace them.
- **TLV format:** `type u16`, `length u16`, `value[length]`; read request TLVs have length 0.
- **GS108PEv2 type-only quirk:** empty values for tags `0x0009`, `0x000a`, `0x0010`, `0x0011`, `0x0012`,
  `0x0800`, `0x3c00`, `0x4000`, `0x4400`, `0x4800`, `0x8000`, `0x8400`, `0x8800`, `0x8c00` are emitted as the
  2-byte tag **without a length field**. Tags `0x0003`, `0x0005`, `0x000e` use an explicit `0000` length.
  A parser that always reads a u16 length desynchronizes (e.g. `000a` followed by `000b`). GS116Ev2 uses
  ordinary length-0 TLVs. The generic parser handles both (see §3.4).
- **Batched reads** work on both models when all requested tags are supported by that model (e.g. GS116Ev2
  and GS108PEv2 both answer `[0x0c00, 0x1000]` and, in mode 4, `[0x2800, 0x3000, 0x6800]`).
  Because one unsupported tag fails the entire request with `0x0300`, **only batch tags known to be
  supported by the detected model**; probe unknown tags one by one.
- **Port bitmaps are MSB-first:** port 1 = bit 7 of byte 0 (`0x80`), port 2 = `0x40`, ..., port 8 =
  `0x01`; port 9 = bit 7 of the second byte (`0x8000` as a 16-bit BE value), ..., port 16 = `0x0001`.
- **Link speed codes** (`0x0c00` byte 1): `0` down, `1` 10M half, `2` 10M full, `3` 100M half, `4` 100M
  full, `5` 1000M full, `6` 10G (not seen on these two models). GS116Ev2 live: port 1/6/16 = `05`,
  port 4/5 = `04`, down ports = `00`. GS108PEv2 live: port 8 = `05`, others `00`.
- **Port statistics** (`0x1000`): one TLV per port, `[port u8][6 x u64 BE]` = rx bytes, tx bytes, packets,
  broadcast, multicast, CRC errors (NCC advisory order; matches HTTP on GS116Ev2: bytes received, bytes
  sent, CRC errors). 49-byte values on both models.
- **VLAN engine mode** (`0x2000`, 1 byte): `0` disabled, `1` port-based basic, `2` port-based advanced,
  `3` 802.1Q basic, `4` 802.1Q advanced. Writing it resets all VLAN membership.
- **802.1Q VLAN table** (`0x2800`): one record per VLAN, `[vid u16][member bitmap][tagged bitmap]`, with
  each bitmap `ceil(port_count/8)` bytes: 4-byte record on GS108PEv2 (e.g. `0001 ff 00`), 6-byte record on
  GS116Ev2 (e.g. `0002 f000 b000` = VLAN 2, members ports 1-4, tagged ports 1,3,4). `tagged` is a subset of
  `member`; untagged = `member - tagged`. Only answered in 802.1Q modes (3/4); silent in mode 0 on
  GS108PEv2.
  **Note:** some public docs describe the second mask as tagged and the third as untagged; the live data
  proves the order is member bitmap then tagged bitmap (GS116Ev2 VLAN 2 = `f000 b000`, consistent with HTTP:
  members 1,2,3,4; tagged 1,3,4).
- **PVID** (`0x3000`): one TLV per port, `[port u8][vid u16]`.
- **Delete VLAN** (`0x2c00`): `[vid u16]`, write-only.
- **IGMP snooping** (`0x6800`): 4 bytes `[enabled u16][vid u16]`; live `00010001` on both (enabled,
  VLAN 1).
- **Supported-TLV bitmap** (`0x7400`, 8 bytes): see §1.3.

### 1.3 Supported-TLV bitmap (`0x7400`)

The 8-byte value is a 64-bit big-endian bitmap where **bit N (1-based) corresponds to the TLV family
`N * 0x400`** (bit 1 = `0x0400`, bit 2 = `0x0800`, ..., bit 36 = `0x9000`, bit 37 = `0x9400`, bit 42 =
`0xa800`, bit 62 = `0xf800`). The ProSAFE Plus Utility SWF (`myGetFunctionBit`) uses the same bit numbering
and maps the bits to UI feature names; those names are UI-level and do not always match the underlying tag's
meaning (e.g. UI bit 62 = loop prevention, while NSDP tag `0xf800` is the Plus Utility setting on GS116Ev2).
Live cross-checks:

- GS108PEv2 `000000087ffcffff` sets bits 1-16, 19-31, 36 (i.e. families `0x0400`-`0x4000`,
  `0x4c00`-`0x7c00`, `0x9000`): bit 13 (`0x3400` QoS) works, bit 36 (`0x9000` loop detection) works;
  bits 32-35 (`0x8000`-`0x8c00`) are clear and those reads return type-only empty; bits 17-18
  (`0x4400`/`0x4800`) are clear and those reads return type-only empty; bit 16 (`0x4000`) is set but the read
  returns type-only empty; `>=0x9400` is rejected by the firmware's `tag>>10 > 0x24` check.
- GS116Ev2 `2000021fffff7ffd` sets bits 1, 3-15, 17-37, 42, 62: bit 37 (`0x9400`) set and `0x9400` read
  works; bit 16 (`0x4000`) clear and `0x4000` returns `0x0300`; bit 42 (`0xa800`) set and `0xa800` reads
  `01`; bit 62 (`0xf800`) set and `0xf800` reads `00`; bit 34 (`0x8800`) set and 8 LAG records come back.

Use the bitmap for diagnostics/logging and as a hint for which optional probes to try; **never** as the only
security gate for writes (write support is gated by the model profile and firmware analysis; the bitmap bit
for `0x9400` is set on GS116Ev2 but v1 still does not write port admin).

### 1.4 Password / authentication evidence

- **GS108PEv2 (`0x0014 = 00000001`):** v1 XOR only. Key `NtgrSmartSwitchRock` (19 ASCII bytes, stored
  NUL-terminated at common offset `0x2FF6`; firmware routine `0xB957`, called from TLV `0x0009` and
  `0x000a` handlers). Password TLV length must be `< 0x14` (max 19 bytes). Utility test vector: `"password"`
  -> `3e15140124021316`. No MD5/SHA, no salt/auth-v2 path in this firmware (`0x0017`, `0x0018`, `0x001a`
  all return `0x0300`).
- **GS116Ev2 (`0x0014 = 00000011`):** firmware hard-codes `0x0014 = 0x11` (NSDP init `0xc0043eec`), i.e.
  bit 0 (legacy XOR capability) and bit 4 (auth v2). TLV `0x0017` returns a fresh 4-byte salt per read;
  TLV `0x001a` is the 8-byte auth-v2 token (write-only). The firmware's expected token is recomputed and
  cached whenever `0x0017` is read, so read the salt immediately before each write request and do not
  interleave other `0x0017` reads (from any client). The exact firmware-derived formula (verified by
  emulating the instruction sequence, 200/200 random cases; `work/gs108/gs116ev2_fw/nsdp_auth_ref.py`):

  ```
  k = password padded with NULs to 20 bytes, m = 6-byte switch MAC, s = 4-byte salt
  T0 = k0^k1^k2 ^ m1^m5 ^ s2^s3      T4 = k12^k13^k14 ^ m1^m5 ^ s2^s3
  T1 = k3^k4^k5 ^ m0^m4 ^ s1^s3      T5 = k15^k16^k17 ^ m0^m4 ^ s1^s3
  T2 = k6^k7^k8 ^ m2^m3 ^ s0^s2      T6 = k18^k19^k0 ^ m2^m3 ^ s0^s2
  T3 = k9^k10^k11 ^ m4^m5 ^ s0^s1    T7 = k1^k3^k5   ^ m4^m5 ^ s0^s1
  ```

  Test vectors: password `password`, MAC `001122334455`, salt `01020304` -> `212905124342636f`; with
  placeholder MAC `02:11:22:33:44:55` and salt `11223344` -> `514b25223320435f`; with placeholder MAC
  `02:aa:bb:cc:dd:ee` and salt `11223344` -> `51d2430033b9257d` (the auth-v2 formula matches the utility
  binary and firmware). Write
  gating in the firmware (`0xc0043bb8`-`0xc0043dd8`): the **first TLV must be
  `0x001a`**; otherwise result `0x0600` (a lone `0x000b` DHCP-mode write is the only exception; a first
  `0x000a` returns `0x0200` because bit 4 is set). A wrong token returns `0x0d00` and increments a failure
  counter; at 3 failures a lockout timer starts and further attempts return `0x0e00`. The legacy `0x000a`
  credential path is present in the handlers but unreachable on this image. ProSAFE Plus Utility 2.7.8 reads
  `0x0014` with precedence **bit3 (auth-v1) > bit4 (auth-v2) > bit0 (XOR) > plaintext**; for `0x11` it
  therefore uses auth-v2 with no fallback to XOR. The utility's auth-v2 formula was independently recovered
  and verified by Unicorn emulation of `NsdpManager.exe` (`work/gs108/utility_hash/REPORT.md`,
  `auth_ref.py`), matching the firmware formula. The utility's auth-v1 (bit3, TLV `0x0018`, 4 bytes) is
  implemented in prior art (`assimilat` `Hash4Password`) but does not exist in the GS116Ev2 firmware; the
  dragoman backend does not implement it and refuses writes when bit3 is set. See
  `work/gs108/gs116ev2_fw/REPORT.md`.

### 1.5 Firmware facts behind the GS108PEv2 profile

(from `work/gs108/ANALYSIS_GS108PEV2.md`; detailed reports under `work/gs108/{fw_structure,protocol,utility,priorart}/`)

- 8051/BCM53128 platform, four 64 KiB `UMHD` code banks, bank 1 contains uIP + NSDP; hidden `P1=0xff`
  bank (likely ROM). No HTTP/web/TCP/SNMP/TFTP/PoE in the image.
- NSDP engine: init `0xC678`, UDP demux `0xCC29` (port `0xF75A` -> `0xC5FE`), request handler `0x883A`,
  TLV parser `0x53C5-0x6478`, response builder `0x4000-0x53C4`.
- Write dispatch supports `0x2400`, `0x2800`, `0x2c00`, `0x3000`, `0x2000`, `0x3400`, `0x3800`,
  `0x4c00`, `0x5000`, `0x5400`, `0x5800`, `0x5c00`, `0x6800`, `0x6c00`, `0x7000`, `0x7800`, `0x7c00`,
  `0x9000`, and small tags; **no write handler for `0x0800`/`0x0c00`**; tags `>= 0x9400` rejected.
  Unhandled write groups are silently ignored (`result=0x0000`).
- Config section registry: `qos, rate, storm, mirror, vlan, pvid, mcast, igmpsnoop, ethconfig,
  password, name, registration, loopdetect`; FMv2 flash manager; persistence timing uncertain (hardware
  test).
- The utility 2.7.8 has no GS108PEv2 model profile; feature gating is by `0x7400`; no PoE operations.

## 2. Architecture

### 2.1 Files and registration

| File | Purpose |
|---|---|
| `agent/netgear_nsdp.py` | Generic NSDP backend: protocol constants, pure codec/codecs (`parse_tlvs`, `build_tlv`, `xor_password`, auth token), `ModelProfile` + `PROFILES`, `NsdpClient`, `Raw`, `config()`, `target()`, `moves()`, `refusals()`, `restore()`, `table()`, `NetgearNsdpBackend(PolledBackend)`. |
| `tests/test_netgear_nsdp.py` | Pure parser/encoder/planner tests and fake UDP responder tests for both models. No hardware. |
| `tests/fixtures/netgear_nsdp/GS108PEv2.json`, `GS116Ev2.json` | Raw NSDP response hex captured live (MAC/serial/hostname sanitized): identity, link, stats, VLANs, error cases, type-only cases. |
| `docs/netgear-nsdp.md` | User-facing doc after implementation ("Proven, and not", safety, management network warning). |
| `examples/netgear_nsdp.env` | Example settings. |

Touchpoints in existing dragoman files:

1. `agent/dragoman.py` `main()` backend selection: lazy `from netgear_nsdp import NetgearNsdpBackend` and
   `elif kind == "netgear_nsdp": ports = NetgearNsdpBackend(STATE_DIR, mac=MAC)`.
2. `agent/settings.py`: add `"NETGEAR_"` to `PREFIXES`; add `"netgear_nsdp"` to the `DEVICE_BACKEND` choice
   and `SCOPES`; add the settings below; update the backend description and cross-field validation.
3. `docs/backends.md`, root `README.md`, `examples/`; regenerate `docs/deploy.md` with `tools/env-table.py`.
4. `tests/test_settings.py` (hardcoded choice list/assertions) and `tests/test_adopt_guard.py` (add
   `netgear_nsdp` to writing-backend coverage).

No new Python packages: stdlib `socket`, `struct`, `os`, `time`, `logging` only.

### 2.2 Settings

| Setting | Default | Scope | Purpose |
|---|---|---|---|
| `NETGEAR_NSDP_HOST` | — (required) | netgear_nsdp | Management IPv4 address of the switch. |
| `NETGEAR_NSDP_PORT` | `63322` | netgear_nsdp | Switch UDP port (override for tests/fake server). |
| `NETGEAR_NSDP_CLIENT_PORT` | `63321` | netgear_nsdp | Local UDP port bound to receive replies. One agent per host/port. |
| `NETGEAR_NSDP_PW` | — (required, secret) | netgear_nsdp | Admin password used only in write requests (XOR or auth-v2). Never logged. |
| `NETGEAR_NSDP_UPLINK` | — (required) | netgear_nsdp | Uplink port number. Validated at runtime against the detected port count (1-8 or 1-16). Never disabled or re-PVIDed. |
| `NETGEAR_NSDP_PROTECT` | empty | netgear_nsdp | Ports never changed, e.g. `3,5-7`; parsed with `portcfg.port_numbers`. |
| `NETGEAR_NSDP_APPLY` | `0` | netgear_nsdp | `0` = dry run, `1` = send writes. |

Validation rules: backend choice/scope; ports 1-65535; uplink 1-48 at parse time then `1..port_count`
at runtime; `NETGEAR_NSDP_PROTECT` via `portcfg.port_numbers`; `NETGEAR_NSDP_APPLY=1` requires
`NETGEAR_NSDP_UPLINK` (already required). Nothing is withholdable via `DEVICE_FEATURES_OFF` in v1.

Naming: the generic NSDP backend owns `agent/netgear_nsdp.py` and the `NETGEAR_NSDP_*` settings. The GS116Ev2
HTTP design's earlier optional NSDP discovery module (its `agent/netgear_nsdp.py` idea and `NETGEAR_NSDP=1`
toggle) is superseded: `docs/netgear/design.md` should point at this backend's pure discovery helpers
(`discover_nsdp()` in `agent/netgear_nsdp.py`) instead of defining a competing module or a bare
`NETGEAR_NSDP` flag.

Backend constants for determinism: `label = "netgear_nsdp"`, `docs = "docs/netgear-nsdp.md"`, applied
record `STATE_DIR/netgear_nsdp-applied.json` (`PolledBackend` derives the file from `label`), `read_every =
30` seconds (same as TP-Link; avoid hammering the 8051 GS108PEv2).

### 2.3 `ModelProfile`, identity and unknown-model fallback

```python
@dataclass(frozen=True)
class ModelProfile:
    model: str                    # TLV 0x0001 value
    ports: int                    # expected TLV 0x6000 value
    max_vlans: int                # upper bound for live TLV 0x6400
    auth: str                     # "xor-v1" or "auth-v2": the only scheme writes may use
    plus_utility_gate: bool      # GS116Ev2 True, GS108PEv2 False
    port_admin: bool             # TLV 0x9400 read/write exists (GS116Ev2 only)
    lag: bool                     # TLV 0x8800 LAG records exist (GS116Ev2 only)
    type_only_empty_tags: frozenset  # tags emitted type-only when empty (GS108PEv2 quirk)


PROFILES = {
    "GS108PEv2": ModelProfile("GS108PEv2", 8, 32, "xor-v1", False, False, False, frozenset({
        0x0009, 0x000a, 0x0010, 0x0011, 0x0012, 0x0800, 0x3c00, 0x4000, 0x4400, 0x4800,
        0x8000, 0x8400, 0x8800, 0x8c00})),
    "GS116Ev2": ModelProfile("GS116Ev2", 16, 100, "auth-v2", True, True, True, frozenset()),
}
```

`_identify()` is called from `read_state()`, `read_config()` and `push()` until it succeeds and caches its
result on the backend:

1. The first request uses an all-zero switch MAC (the switch MAC is unknown yet); every later request puts
   the discovered `0x0004` in header bytes 14-19.
2. Read the **common identity batch** `[0x0001, 0x0004, 0x000d, 0x000e, 0x000c, 0x000f, 0x0014, 0x6000,
   0x6400, 0x7400, 0x7800]` (all verified supported on both models). If the batch returns `0x0300`, times
   out, or returns `0x0f00`, fall back to one request per tag and keep only the tags that answer.
   Required: `0x0001` (model), `0x0004` (MAC), `0x000d` (firmware), `0x6000` (port count); the rest are
   optional (`None` when unsupported).
3. `ports = 0x6000[0]` (1..64); set `self.ports = [f"port{i}" for i in range(1, ports + 1)]` so
   `PolledBackend._reconcile()`'s `len(self.ports)` works.
4. If `model in PROFILES`: `self.profile = PROFILES[model]`; require `ports == profile.ports`;
   `max_vlans = u16(0x6400)` must be present and satisfy `1 <= max_vlans <= profile.max_vlans` (else raise
   `ValueError` naming the value and model) and becomes `self.limits["max_vlan_count"]` (log if it differs
   from `profile.max_vlans`).
5. If `model not in PROFILES`: **read-only fallback** (user decision). `self.profile = None`;
   `ports` from `0x6000` (1..64); `read_state()` works (every tag is queried in its own request, so the
   type-only quirk is unambiguous — a reply is the tag followed by `0000` or directly by the end marker);
   `read_config()` raises `ValueError(f"no NSDP profile for model {model!r} (supported: GS108PEv2,
   GS116Ev2); read-only")`; no writes. `max_vlan_count` is only advertised if `0x6400` parsed.
6. `NETGEAR_NSDP_UPLINK` and all protected ports must be within `1..ports`, else raise `ValueError`.
7. Plus Utility gate: if `self.profile and self.profile.plus_utility_gate`: read `0xF800`; `0x00` =
   enabled, `0x01` = disabled -> raise `ValueError("Plus Utility is disabled on the switch; enable it in the
   switch's web UI so NSDP reads work")`. Any read result `0x0f00` from any switch maps to the same error.
8. Password scheme (never raises in `_identify`, so reads stay usable):
   `flags = u32(0x0014)` if present. `self.auth` becomes:
   - `AuthV2` when `flags & 0x10` and `profile.auth == "auth-v2"` (GS116Ev2, `0x11`);
   - `XorV1` when `flags == 0x00000001` and `profile.auth == "xor-v1"` (GS108PEv2);
   - otherwise `None` (e.g. `0x08` auth-v1, `0x18`, `0x00`, or a scheme that does not match the profile).
     `refusals()` then reports `"unsupported NSDP password scheme 0x%08x for model %s; writes are
     disabled"` and no write is sent. Reads still work.
9. TOFU fingerprint: out of v1 core; optional phase 5 (store `{model, mac, firmware}` in `STATE_DIR` and
   compare on later reads).

### 2.4 `NsdpClient`: transport, sequencing, request/response

```python
class NsdpClient:
    def __init__(self, host, port=63322, client_port=63321, timeout=1.0, read_retries=2,
                 password="", auth=None, type_only_tags=frozenset()):
```

- **Socket:** `socket(AF_INET, SOCK_DGRAM)`, `bind(("", client_port))`; `sendto((host, port))`. **Do not set
  `SO_REUSEADDR`**: on Linux two processes can then bind UDP 63321 and the last one silently steals all
  replies (the official utility also binds 63321). A second agent must fail at bind with a clear
  `OSError(f"cannot bind UDP {client_port}: ...")` (e.g. "another agent or the ProSAFE utility is running").
  Validate that the reply source IP equals `host`. `SO_BROADCAST` is used for discovery only.
- **Header builder:** version `1`; op; result `0`; bytes 4-5 zero; host MAC = a fixed locally administered
  MAC (e.g. `02:4e:53:44:50:01`; do **not** use `uuid.getnode()`, which can be random in containers);
  switch MAC (all-zero for the first request and broadcast discovery, the discovered `0x0004` afterwards);
  bytes 20-21 zero; unique sequence at 22; `b"NSDP"` at 24; bytes 28-31 zero.
- **Sequence:** start from a random non-zero 16-bit value (`os.urandom(2)`), increment for every request
  (`(seq + 1) & 0xffff`, skip 0). Never reuse a sequence, not even for a retry (repeated sequences are
  dropped by both switches).
- **Request pacing:** one outstanding request at a time; `TIMEOUT = 1.0` s; reads retried up to 2 times
  with the next sequence and a 50-100 ms pause; writes are sent once and then verified by readback (never
  blindly retried). Stop collecting a reply as soon as its `ffff 0000` terminator has been seen; use an idle
  timeout (0.45 s) only for replies lacking the terminator.
- **Reply validation:** `len >= 32`, `data[24:28] == b"NSDP"`, `op == request_op + 1`, `seq == sent seq`.
  Any non-zero result (including unknown codes) is an error, not ignored. Non-matching datagrams are
  ignored until timeout.
- **Error mapping:**
  - `0x0000`: OK.
  - `0x0100`: `ValueError("protocol version not supported")`.
  - `0x0200`: `ValueError("TLV/command not supported in current state")` (GS116Ev2 returns this for
    `0x2400` while in 802.1Q mode).
  - `0x0300`: `ValueError(f"TLV 0x{blamed:04x} not supported by this switch")`; blamed tag is header
    bytes 4-5; do not retry the same request.
  - `0x0400` / `0x0500`: `ValueError("TLV length error")` / `ValueError("TLV value error")`.
  - `0x0600`: `ValueError("write rejected: authentication TLV (0x001a) is required first")` (GS116Ev2).
  - `0x0700`, `0x0d00`, `0x0e00`: **fatal authentication failures.** Raise `PermissionError` naming
    `NETGEAR_NSDP_PW`, set `self._auth_blocked = True` on the backend, and send **no more writes** until the
    agent is restarted (or the password setting changes): no confirmation, no rollback writes, no automatic
    drift retry. `0x0700` = wrong password (GS108PEv2), `0x0d00` = wrong auth-v2 token, `0x0e00` = lockout
    (3 wrong tokens on GS116Ev2). `refusals()` reports the block ("previous NSDP authentication failure;
    fix NETGEAR_NSDP_PW and restart").
  - `0x0f00`: `ValueError("NSDP management is disabled on the switch; enable Plus Utility in its web UI")`.
  - timeout: `TimeoutError` / `OSError` naming the host and tags (never the password/encoded bytes).
- **Credential encoding (`AuthScheme`):**
  - Password encoding: `password.encode("latin-1")`; reject non-ASCII or `len > 19` (`ValueError`) for
    both schemes — the firmware stores the password as a 20-byte NUL-terminated string and caps the TLV at
    `< 0x14` bytes.
  - `XorV1`: TLV `0x000a` = `bytes(c ^ KEY[i % 19] for i, c in enumerate(pw))`, `KEY =
    b"NtgrSmartSwitchRock"` (19 bytes, no trailing NUL).
  - `AuthV2`: read TLV `0x0017` (4-byte salt, fresh per read; the switch caches the expected token for that
    salt) immediately before **each** write request, then build TLV `0x001a` with the 8-byte token from
    the formula in §1.4 and send it first in that write request. Do not cache the token across operations:
    the switch keeps only the expected token of the most recent `0x0017` read (from any client).
  - `AuthHash4` (`0x0014 & 0x08`): not implemented; writes are refused.
- **Batching:** `read(tags)` sends one op=1 request with all tags (each length 0) plus `ffff 0000`, returns
  the ordered list of `(tag, value)` pairs preserving duplicates. For unknown models, request one tag at a
  time.

### 2.5 TLV parsing (both empty-TLV encodings)

`parse_tlvs(body, type_only_tags=frozenset()) -> list[tuple[int, bytes]]`:

1. Loop while at least 2 bytes remain; read `tag = u16 BE`; if `tag == 0xffff`: require the next two
   bytes to be `0000` (end marker), drop them, mark terminated, and stop.
2. If fewer than 2 bytes remain before a terminator: raise `ValueError("truncated TLV")`.
3. If `tag in type_only_tags` and (fewer than 4 bytes remain or the next two bytes are not `0000`): append
   `(tag, b"")`, advance 2 bytes (the type-only quirk).
4. Else read `length = u16 BE`; if `offset + 4 + length > len(body)`: raise `ValueError("truncated TLV
   0x%04x")` (never silently desynchronize); append `(tag, body[offset+4:offset+4+length])`, advance
   `4 + length`.
5. At the end, if no terminator was seen, raise `ValueError("missing NSDP end marker")`.
6. Return the list (preserve order and duplicates, e.g. 16 x `0x0c00`, 16 x `0x1000`).

Explicit zero-length TLVs (`0x0003`, `0x0005`, `0x000e` on GS108PEv2; all zero-length TLVs on GS116Ev2)
parse through step 4. For unknown models (no profile, so `type_only_tags=frozenset()`), every tag is
requested in its own request and the reply is parsed single-tag, so a type-only empty reply (`tag ffff 0000`)
is unambiguous. Tests must include the exact live bodies from §5.1.

### 2.6 Read path

**`read_state()` -> `(rows, {}, [], {})`:**

1. Ensure identity was read (`_identify()`), including `self.ports`.
2. Read batch `[0x0c00, 0x1000]` plus `0x9400` when `profile and profile.port_admin` (GS116Ev2) for
   profiled models; for an unknown model (no profile) request the tags one at a time. `0x9400` records are
   `[port][speed_code][flow]` (16 x `[port][01][00]` live = Auto, flow disabled).
3. `0x0c00`: require exactly `ports` records, each length 3, port numbers 1..ports in order.
   - `speed_code` -> Mbps: `{0: 0, 1: 10, 2: 10, 3: 100, 4: 100, 5: 1000, 6: 10000}`. Any other code
     raises `ValueError(f"port {p}: unknown link speed code {code}")`.
   - `up = speed_code != 0`; `full_duplex = speed_code not in (1, 3)`; `enabled = admin_speed_code != 0`
     from `0x9400` when the profile supports it (`profile.port_admin`, GS116Ev2; 0 = Disable), else `True`;
     `autoneg = True` (not exposed).
4. `0x1000`: require exactly `ports` records, each length 49, port numbers in order; counters
   `rx_bytes = c[0]`, `tx_bytes = c[1]`, `rx_errors = c[5]` (see the c[5] vs c[2] verification item in
   §5.2; if `c[5]` is later disproved, change this one mapping). Do not map `c[3]`/`c[4]` yet.
5. Rows via
   `polled.row(i, f"Port {i}", up, speed, False, full_duplex=full_duplex, enable=enabled, counters=counters)`
   (`macs=()` is the default); `is_uplink` is set by `PolledBackend._read()`.

**`read_config()` -> `portcfg.Config`** (cache `self._raw` for the push):

0. Call `_identify()` first. If `self.profile is None`: raise `ValueError(f"no NSDP profile for model
   {self.model!r} (supported: GS108PEv2, GS116Ev2); read-only")`.
1. Read `0x2000` (VLAN mode). Require `4` (802.1Q Advanced). For `0`: raise `ValueError("VLAN is disabled
   on the switch; set it to 802.1Q Advanced mode there first (changing the VLAN mode resets all VLAN
   membership)")`; `1`/`2`: raise port-based-mode error; `3`: raise basic-802.1Q error; other: raise unknown
   mode.
2. Read batch `[0x2800, 0x3000, 0x6800]` (GS108PEv2 mode-4 support is a hardware gate, see §5.2),
   plus `0x8800` when `profile.lag` and `0x9400` when `profile.port_admin` (GS116Ev2).
   - `0x2800` records: length must be `2 + 2 * ceil(ports/8)` (4 bytes for 8 ports, 6 for 16); decode
     `vid`, `members`, `tagged`; `tagged` must be a subset of `members`; `untagged = members - tagged`;
     VLAN 1 must be present (`ValueError` if not).
   - `0x3000` records: exactly `ports` records `[port][vid u16]`, port numbers 1..ports; each PVID should
     exist in `vlans` (else port odd note).
   - `0x6800`: 4 bytes `[enabled u16][vid u16]`; if enabled, `igmp_used_vid = vid`.
   - `0x8800` (when `profile.lag`): records `[lag id u8][enabled u8][member bitmap B bytes]` (4 bytes for
     16 ports); store LAG state for `refusals()`.
3. For each port p: `native = pvid[p]`; `tagged = {vid where p in tagged}`; `odd` parts:
   - `native` not in `vlans` or p not in untagged members of `native`: `"its PVID {n} is not an untagged
     VLAN of the port"`;
   - extra untagged memberships: `"also untagged in VLAN {sorted}"` (GS116Ev2 port 15 live: untagged in
     VLAN 4 and 10 while PVID 4 -> odd);
   - active LAG membership -> handled as a whole-config refusal (§2.7).
4. Return `portcfg.Config({p: Port(enabled=..., name=None, native=pvid[p], tagged=frozenset(tagged),
   odd="; ".join(odd)) for p in 1..ports}, vlans=frozenset(vlans))` where `enabled` is from the `0x9400`
   read on GS116Ev2 (`[port][speed_code][flow]`, speed code 0 = Disable) and `True` on GS108PEv2.

**`fit(want, notes)`:**

- If `not profile or not profile.port_admin`: if any port has `enabled=False`, note `f"port {i}: this switch
  cannot disable ports over NSDP; left enabled"` and set `enabled=True`. (On GS116Ev2, `0x9400` supports
  port enable/disable, so `enabled` is preserved and written.)
- If any port has `name`: note `f"port {i}: NSDP has no port description on this model; the name is in
  UniFi only"` and set `name=None`.
- Neutralize `edge="auto"`, `guard=False`, `stp=True`, `lag=None`, `loop=False`; return
  `want._replace(priority=None, igmp=None, ports=...)`.

### 2.7 Write path

**Capabilities/limits:**

```python
features = frozenset({"device-ssh", "vlan-access", "vlan-tagging"})
limits = {"max_vlan_count": <live 0x6400>}   # 32 GS108PEv2, 100 GS116Ev2
```

Never claim `stp`, `lacp`, `storm-control`, `igmp-snooping`, `loop-protection`, `jumbo`, PoE or port
speed. Port enable/disable is translated only on profiles with `port_admin=True` (GS116Ev2 via `0x9400`);
GS108PEv2 has no NSDP write path for it.

**`target(want)`:** `{vid: (untagged_ports, tagged_ports)}` for every VLAN in `want.vlans` plus every port's
`native` and `tagged`: ports contribute `native` to untagged and each `tagged` vid to tagged. A VLAN
defined in the controller (`want.vlans`) but not referenced by any port is included as `(set(), set())` and
is created empty on the switch (user decision; requires the hardware gate in §5.2 that `0x2800 [vid][0][0]`
creates and retains an empty VLAN). VLAN 1 is never deleted and must keep at least one member.

**`refusals(want, live)`:**

1. `self._auth_blocked` -> `"a previous NSDP authentication failure blocks writes; fix NETGEAR_NSDP_PW and
   restart the agent"`.
2. `self.auth is None` -> `"unsupported NSDP password scheme 0x%08x for model %s; writes are disabled"`.
3. `want.ports[uplink].enabled == False` -> `"port {u} is the uplink and would be disabled"` (possible only
   when the profile supports port admin; GS108PEv2's `fit()` forces enabled=True).
4. `want.ports[uplink].native != live.ports[uplink].native` -> `"port {u} is the uplink and its untagged
   VLAN would change from X to Y"`.
5. `portcfg.protected(want, live, self.protect, "NETGEAR_NSDP_PROTECT")`.
6. Any port with `native is None` -> `"ports {..}: this switch has no port without an untagged VLAN"`.
7. **VLAN 1 would be empty:** `1 not in target(want)` or `target(want)[1] == (set(), set())` -> `"VLAN 1
   would have no member ports; this backend never empties or deletes VLAN 1"`. VLAN 1 is never written to
   remove its last member.
8. Peak VLAN count: `len(set(raw.vlans) | set(target(want)) | {1}) > max_vlans` -> `"more than
   {max_vlans} VLANs"` (use live 0x6400: 32 or 100).
9. IGMP-used VLAN deletion: if `raw.igmp_used_vid` is in `raw.vlans`, not in `target(want)`, and != 1 ->
   `"VLAN {vid} is enabled for IGMP Snooping and cannot be deleted"`.
10. Active LAG (when `profile.lag`): any `0x8800` record with `enabled == 1` or any member bits ->
    `"LAG group {id} is enabled on the switch; disable it on the switch first (the agent does not manage
    LAG)"`.
11. `raw.mode != 4` -> `"the switch is not in 802.1Q Advanced VLAN mode"` (already raised in `read_config`).

**Write request layout:** every op=3 request is:

```
<credential TLV: 0x000a XOR(password) OR 0x001a auth-v2 token>
<one config TLV>
```

with result `0x0000` required in the op=4 reply (`0x0300` -> unsupported tag; `0x0400`/`0x0500` ->
length/value error; `0x0600` -> GS116Ev2 missing leading `0x001a`; `0x0700` -> wrong password;
`0x0d00` -> GS116Ev2 wrong auth-v2 token; `0x0e00` -> GS116Ev2 auth lockout; `0x0f00` -> Plus Utility
disabled). Never batch unvalidated TLVs.

Config TLVs (identical on both models, bitmap size `B = ceil(ports/8)`):

- VLAN membership create/update: `0x2800`, value `[vid u16 BE][member bitmap B bytes][tagged bitmap B
  bytes]`, `member = U | T`, `tagged = T`, MSB-first. For an empty VLAN (`(set(), set())`) the value is
  `[vid][0x00 * B][0x00 * B]` (4 bytes for 8 ports, 6 for 16) and is sent even if the VLAN is not yet in
  `old` (it is the create operation). Hardware gate: verify on both models that this creates and keeps an
  empty VLAN.
- PVID: `0x3000`, value `[port u8][vid u16 BE]`.
- Delete VLAN: `0x2c00`, value `[vid u16 BE]`; only after emptying it and never VLAN 1.
- Port admin (GS116Ev2 only, `profile.port_admin`): TLV `0x9400`, value `[port u8][speed_code u8][flow u8]`.
  Code values: `0` Disable, `1` Auto, `2` 10M half, `3` 10M full, `4` 100M half, `5` 100M full,
  `6` 1000M full (firmware validates `0..6` and flow `0..1`). When disabling a port send `speed=0` and the
  current flow byte; when enabling a disabled port send the current speed code if non-zero, else `1`
  (Auto), and the current flow byte. Never send `0x9400` on GS108PEv2 (firmware rejects `>= 0x9400`).

The GS116Ev2 firmware validates `1 <= VID <= 4094` for `0x2800` and `1 <= PVID <= 4094` for `0x3000`; the
planner rejects VLAN ids outside 1..4094 up front (`portcfg` already limits them to 1..4094).

Never send: `0x2000` (VLAN mode), `0x0010` (upgrade), `0x0013` (reboot), `0x0400` (factory reset),
`0x1400` (reset counters), `0x1800` (cable test), `0x0009` (new password), `0x0003`/`0x0005` (name),
`0x0004`, `0x0006`-`0x0008` (IP), `0x000b` (DHCP), `0x000c`/`0x000f` (images), `0x0800`, `0x0c00`, or
`0x9400` on GS108PEv2. The complete write allowlist is `{0x2800, 0x2c00, 0x3000}` plus `{0x9400}` when
`profile.port_admin`; nothing else is ever written.

**Planner phases (`moves(old, old_pvids, new, new_pvids)`):**

Notation: `old[vid] = (U_old, T_old)`, `new[vid] = (U_new, T_new)`. Never use `~` on Python sets; use
set difference `-` or integer bitmasks.

1. **Widen / prepare memberships.** For each `vid` in `sorted(new)`:
   - `U1 = U_new | U_old`
   - `T1 = (T_new | T_old) - U1`
   - If `vid not in old`: emit `("vlan", vid, U1, T1)` unconditionally — this creates the VLAN, including an
     empty VLAN `(set(), set())`.
   - Else if `(U1, T1) != old[vid]`: emit `("vlan", vid, U1, T1)`.
   - Properties: no current member is removed; no current untagged member is retagged (the old native VLAN
     stays untagged on the port until its PVID has moved); every future native VLAN is made untagged before
     the PVID move. Verified by the review's simulation for access->trunk, trunk->access, VLAN add/remove
     cases (0 transient "PVID not untagged" states).
2. **Move PVIDs.** For each port p with `new_pvids[p] != old_pvids[p]`: emit `("pvid", p, new_pvids[p])`.
   Only after phase 1 made p an untagged member of its new native VLAN.
3. **Narrow / finalize memberships.** For each `vid` in `sorted(set(old) | set(new))`:
   - if `vid in new` and current interim membership != `new[vid]`: emit `("vlan", vid, *new[vid])`;
   - if `vid not in new` and `vid != 1`: emit `("vlan", vid, set(), set())` to empty it before deletion;
   - never emit a VLAN 1 update that leaves VLAN 1 with no members (refusal 7 prevents that case).
4. **Delete obsolete VLANs.** For each `vid` in `sorted(set(old) - set(new))` with `vid != 1`: emit
   `("vlan_delete", vid)`.
5. **Port admin changes** (only when `profile.port_admin`, GS116Ev2): for each port p where
   `want.ports[p].enabled != live.ports[p].enabled`, emit `("port_admin", p, speed_code, flow)` as
   described above.

Log each operation's non-secret fields (`tag`, `vid`, `member`, `tagged`, `port`, `pvid`). Never log the
password or encoded credential.

**`push(want, live)`:**

1. If `refused(want, live)` is non-empty: log and return `False` without sending.
2. Take an immutable snapshot of the current raw state (`before = self._raw`, fresh from the preceding
   `read_config`) and compute operations from it. Confirmation reads must not overwrite `before`.
3. Send operations in order, one op=3 request per operation (credential TLV first).
   - On an **authentication failure** (`0x0700`, `0x0d00`, `0x0e00`): set `self._auth_blocked = True`,
     log, and **stop immediately** — no confirmation writes, no rollback writes, no further requests.
     Return `None` if any earlier write in this push was accepted (partial state), else `False`. Subsequent
     `push()` calls are refused by `refusals()` until the agent restarts.
   - On any other timeout or non-zero result: stop sending and go to confirmation.
4. Confirm with a fresh read (`read_config()` with new sequence numbers, never reusing `before`), every
   2 s for up to `CONFIRM = 20` s, until `portcfg.diff(want, live_after)` is empty. Only then return
   `True`.
5. If confirmation fails/times out: re-read the current raw state and plan rollback from it to `before`
   (same planner), send those operations, confirm again. Confirmed rollback -> log and return `False`;
   unconfirmed rollback -> log a clear warning and return `None`. Never report success without a fresh
   readback.
6. No save step: on GS116Ev2 the NSDP set handlers write config items through `0xc004ca0c`, which
   immediately calls the per-block flash erase/program callbacks (synchronous write-through); no save/commit
   TLV exists (`0x0011` is a no-op stub). GS108PEv2 config hooks (`0xCC78` -> section apply) are assumed to
   persist immediately as well, but that is not yet proven; verify both models with a reboot test. If a
   model is found not to persist, add a save mechanism only after finding a supported one.

First push, drift repair and seeding are inherited from `PolledBackend` (`FIRST_PUSH`, `seed.py`).

## 3. Mapping table (UniFi <-> NSDP)

| UniFi / dragoman concept | NSDP representation | v1 behavior |
|---|---|---|
| Port link / speed | `0x0c00` records `[port][speed code][flow byte]` | Read only; speed code 0/1-2/3-4/5/6 -> 0/10/100/1000/10000 Mbps; up = nonzero |
| Port counters | `0x1000` records `[port][6 x u64]` | `rx_bytes`, `tx_bytes`, `rx_errors` (CRC); no synthetic packet/drop counters |
| Port enabled | GS108PEv2: not supported (no NSDP write handler; `0x9400` rejected `0x0300`); GS116Ev2: TLV `0x9400` read/write `[port][speed code 0..6][flow 0..1]` (`0` = Disable, `1` = Auto; config item `0x3e8`) | GS116Ev2: read (enabled = speed code != 0) and write enable/disable while preserving speed/flow; GS108PEv2: `fit()` forces `enabled=True` with a note |
| Port speed / autoneg / flow | Not translated on either model | `autoneg=True`; full duplex from link speed code; speed/flow values preserved on GS116Ev2 enable/disable writes |
| Port native VLAN | PVID TLV `0x3000` `[port][vid u16]` | Read/write in 802.1Q Advanced mode; widen membership first |
| Port tagged VLANs | TLV `0x2800` `[vid][member bitmap][tagged bitmap]` | Read/write; bitmap width = ceil(ports/8) |
| VLAN exists / add / delete | `0x2800` records; create/update by writing `0x2800`; delete `0x2c00` `[vid]` | Read/write, `max_vlan_count` = live `0x6400` (32 / 100); controller VLANs with no member ports are created empty; never delete VLAN 1 or IGMP-used VLAN; never leave VLAN 1 with no members |
| VLAN mode | `0x2000` (0 off, 1/2 port-based, 3/4 802.1Q basic/advanced) | Requires 4; never writes `0x2000` |
| Capability bitmap | `0x7400` 8 bytes (bit N = tag family N*0x400) | Used for diagnostics/probe hints only |
| Port name | No NSDP port description (`0xB000` unsupported on both) | `fit()` name=None; row `Port N` |
| STP / edge / BPDU guard / priority | Not supported | `fit()` neutralizes; not claimed |
| LAG | GS108PEv2 none; GS116Ev2 8 groups present but all disabled (`0x8800` `[id][enabled][bitmap]`); not managed | Not claimed; any enabled LAG group refuses all writes |
| IGMP snooping | `0x6800` `[enabled u16][vid u16]`; `0x6c00`, `0x7000` | Not managed; IGMP-used VLAN protected from deletion |
| QoS / rate / storm / mirror / loop detection | `0x3400`, `0x3800`, `0x4c00`, `0x5000`, `0x5400`, `0x5800`, `0x5c00`, `0x9000` | Not managed; left alone |
| PoE | Fixed hardware on GS108PEv2 (ports 1-4, 802.3af, 45 W, priority 1>2>3>4); no NSDP TLVs | Not read/claimed |
| MAC table / LLDP / uptime / environment | Not exposed over NSDP | Not reported |
| Password / auth | `0x0014` flags; `0x0017` salt; `0x000a` XOR or `0x001a` auth-v2 token | Used internally; never logged |

## 4. Security caveats, exposure model and operational requirements

### 4.1 What NSDP exposes

- **NSDP is plaintext UDP with no encryption, integrity or session.** Reads are unauthenticated on both
  models. Any device that can send a UDP datagram to the switch's UDP 63322 in the same layer-2 broadcast
  domain can send a read request and receive an answer. **Confirmed on hardware (2026-12-24): the switch
  does not enforce VLAN boundaries for NSDP — reads work from a host on a non-management VLAN** (see §4.3).
- **Unauthenticated read exposure (observed live on both models, no password needed):**
  - Always, even on GS116Ev2 with Plus Utility disabled (allowed read list `0x0001`-`0x0008`,
    `0x000b`-`0x000f`, `0x7400`, `0x7800`): model, product type, system name, MAC, location, IP/mask/gateway,
    DHCP mode, image/firmware versions, supported-TLV bitmap and serial number (`0x7800`).
  - When full NSDP is available (GS108PEv2 always; GS116Ev2 with Plus Utility enabled): per-port link/speed,
    six counters per port, VLAN engine mode, VLAN member/tagged bitmaps, PVIDs, QoS mode/priorities, rate
    limits, storm control, mirroring, IGMP settings, LAG state, loop detection, power saving, port admin
    (GS116Ev2) and cable test results. That is a full reconnaissance snapshot (serial, firmware, IP plan,
    VLAN topology, traffic counters).
- **Credential exposure on writes.** Every write request carries the credential TLV:
  - GS108PEv2: `0x000a` = admin password XOR the fixed public 19-byte key `NtgrSmartSwitchRock`. One
    captured write packet reveals the password directly.
  - GS116Ev2: `0x001a` = 8-byte token, an XOR fold of the 20-byte padded password, switch MAC and the
    4-byte `0x0017` salt. The switch caches the expected token for the most recent salt, so a captured
    token is replayable until another `0x0017` read or password change. Three wrong tokens trigger a lockout
    (`0x0e00`).
  - The XOR/auth-v2 schemes are not cryptographic protection (CVE-2020-35221 family; see the NCC Group
    advisory and `work/gs108/utility_hash/REPORT.md`).
- **Write exposure without a password:**
  - GS116Ev2 firmware explicitly allows a lone TLV `0x000b` (DHCP mode) write **without** `0x001a`
    (firmware `0xc0043bb8`-`0xc0043dd8`, confirmed statically). All other writes require `0x001a` first
    (`0x0600` if missing). Consequence: any L2-reachable client can set DHCP mode to 1 with a lone `0x000b`
    write, which can move the switch to a different address and take it away from the agent/operator — the
    cheapest denial-of-service/foot-gun on the GS116Ev2.
  - GS108PEv2: no equivalent leading-auth gate was found in the TLV dispatcher; password handling lives in
    the `0x000a` handler and validation helpers (`0x4c53`/`0x1538`). Hardware validation showed writes with no
    credential and with a wrong password both returned `0x0700`, so V1.00.12 enforces auth, but the XOR
    credential is still trivially recoverable from one captured write, so do not treat it as a barrier.
  - Enabling Plus Utility on GS116Ev2 turns full read/write NSDP on; when disabled non-discovery reads and
    all writes return `0x0f00`. The web UI's IP ACL protects HTTP only, not UDP NSDP.
- **Other exposed management surfaces:**
  - The GS116Ev2 HTTP UI remains on the same management VLAN (plain HTTP, replayable HMAC-MD5 login token,
    no TLS); NSDP hardening does not harden it.
  - Physical access: the GS108PEv2 firmware contains an unauthenticated-looking UART console/loader
    (`COUNT`, `LOAD`, `SAVE`, `VALIDATE`, `go loader`, etc.), and the GS116Ev2 has a UART CLI plus hidden
    OEM/debug web pages. Physical/console access bypasses NSDP security entirely; management-VLAN controls
    only protect the network path.

### 4.2 Mitigations: management VLAN and network controls (required deployment model)

Note: as proven in §4.3, a management VLAN does **not** stop NSDP requests sent directly to the switch
from other VLANs/ports. It still protects the agent's own credential-bearing traffic and other management
traffic; the NSDP listener itself must be treated as reachable from every switch port.

1. Put the switch's management address on a dedicated **management VLAN** and connect only trusted
   management hosts (the dragoman agent, admin workstation) to it: no untrusted access ports or wireless
   clients on that VLAN. This protects the agent's NSDP writes (and thus password/token sniffing), but does
   not prevent read access from other ports.
2. Do not route NSDP between VLANs. At L3 gateways/firewalls, block UDP 63322 to the switches from every
   host except the dragoman agent.
3. Keep the dragoman host trusted and patched; the backend binds UDP 63321 and must run on the trusted
   management segment. One agent process per host/network namespace (containers need host networking or a
   published UDP port).
4. Change the factory password (`password`) to a strong, unique one. Do not reuse a sensitive password
   anywhere else; the protection is weak even on the management VLAN.
5. GS116Ev2: enable Plus Utility only when NSDP management is needed; disable it when it is not (leaves
   only discovery reads). The backend never changes this setting.
6. Keep TFTP disabled on GS116Ev2 (`0xB400=1`); the backend never uses TFTP.
7. Physically protect management-VLAN ports; do not expose switch management to guest or untrusted networks.
   NSDP has no confidentiality, no replay protection and weak password schemes.
8. The backend never logs `NETGEAR_NSDP_PW`, the XOR-encoded password or the auth-v2 token; it never writes
   password, IP, DHCP, VLAN mode, reboot, factory reset or upgrade TLVs; and it confirms every write by a
   fresh readback and rolls back on mismatch.

### 4.3 Residual exposure and assessment of the management-VLAN assumption

**Confirmed on hardware (2026-12-24, user test on the GS116Ev2 at 192.0.2.3 with Plus Utility enabled):**
from a Linux host running `libnsdp`'s `nsdp_client`, the switch was discovered and its TLVs were read **from
a non-management VLAN**. The switch does not enforce VLAN boundaries for NSDP: its NSDP listener accepts and
answers requests that arrive on a port that is not in the management VLAN. Neither firmware image has a
source-IP or VLAN check in its NSDP dispatcher, so treat both models as affected. Consequences:

- **Any device connected to any port of the switch, whether or not it has access to the management VLAN, can
  discover the switch and read the unauthenticated NSDP TLVs.** On GS108PEv2 this is the full read set
  (identity, serial, IP config, link/speed, 6 counters per port, VLAN mode, PVIDs, QoS, rate, storm, mirror,
  IGMP, loop detection and cable-test result; the 802.1Q VLAN member/tagged tables are readable once VLAN
  mode is set to 802.1Q and are silent in the default mode 0; there is no LAG and no power-saving TLV on
  this model). On GS116Ev2 it is the full set when Plus Utility is enabled (including LAG, power saving and
  port admin) and at least the discovery set when Plus Utility is disabled.
- **If an attacker possesses the admin password, they can write from any port, management VLAN or not.**
  Supporting firmware evidence: neither the GS108PEv2 NSDP parser (`0x883A`/`0x53C5`) nor the GS116Ev2
  NSDP dispatcher (`0xc0043bb8`-`0xc0043dd8`) has a source-IP or VLAN check; authentication is per request
  (GS108PEv2 TLV `0x000a` XOR; GS116Ev2 TLV `0x001a` token). A write from a non-management VLAN was not
  sent (read-only policy), but treat writes as port-independent once the password is known.
- **The management-VLAN mitigation is therefore much narrower than assumed.** It still keeps the dragoman
  agent's credential-bearing write traffic (and other management traffic) inside the management VLAN, so
  hosts in other VLANs cannot sniff the password/token unless they are on that VLAN or can mirror it. It does
  not stop a directly connected device from reading NSDP, and it does not stop writing if the password is
  obtained. Any device plugged into the switch is effectively on the NSDP management plane.
- **Password strength is now the main write barrier**: the factory default is `password` (documented default,
  firmware init table at `0x1F7E` -> xdata `0x7CFD`). Change it to a strong, unique, non-reused value.
  GS108PEv2's XOR scheme is trivially reversible if one write is sniffed; GS116Ev2's auth-v2 token is a weak
  XOR fold and is replayable while its salt is cached.
- **Physical port trust:** treat every switch port as untrusted from an NSDP perspective. Do not attach
  guest, tenant, or untrusted devices to these switches if NSDP configuration secrecy matters.
- **Even "basic" discovery information is sensitive:** model, MAC, IP/mask/gateway, firmware versions,
  system name, supported-TLV bitmap and serial number enable inventory and targeting. Full reads add VLAN
  topology, PVIDs, per-port counters and configuration details.
- **With Plus Utility disabled on GS116Ev2**, the basic discovery set above is still answered to the L2
  domain. **On GS108PEv2** there is no Plus Utility toggle or web UI; NSDP reads are always answered.
- **If any untrusted client shares the management VLAN / broadcast domain**, it can sniff credential TLVs of
  writes and inject requests; the "protected write" assumption fails. Keep the management VLAN strictly
  trusted.
- **Unicast replies are sent to the requester's UDP source port** (we bind 63321). A client behind a router
  still cannot reach the switch's L2 domain; a host in the same L2 domain can.

### 4.3.1 What the management VLAN still buys

- Keeps the agent's NSDP write packets (and thus the credential) on trusted links only, preventing casual
  sniffing by hosts in other VLANs.
- Limits who can reach the switch's IP for other services (GS116Ev2's HTTP UI) and for management of the
  agent (controller inform, adoption SSH).
- It does **not** restrict NSDP reads/writes performed directly against the switch from other ports; do not
  rely on it for NSDP access control.

### 4.4 Safety and failure modes in the agent

- **Plus Utility gate detection:** if GS116Ev2 returns `0x0f00` (or `0xF800 != 0`), fail with a clear
  message; never enable Plus Utility automatically.
- **VLAN mode:** never write `0x2000`. Require mode 4 beforehand; mode changes reset VLAN membership and can
  cut off management. On the live GS108PEv2 only port 8 is linked, so a bad VLAN change cuts the only link.
- **Uplink/protected ports:** refuse changes to the uplink's link/PVID and to `NETGEAR_NSDP_PROTECT` ports.
- **Silent write ignores:** unsupported write groups can reply `0x0000` without doing anything; only send
  allowlisted TLVs and always confirm by readback and roll back on mismatch.
- **Wrong password / token lockout:** `0x0700`, `0x0d00` and `0x0e00` are fatal authentication failures: raise
  `PermissionError` and set a backend flag that blocks all writes until the agent restarts (no confirmation, no
  rollback, no retry; `docs/netgear-nsdp.md`, "Safety and the management network"). On GS116Ev2, `0x0d00`
  (wrong `0x001a` token) increments a firmware failure counter and 3 failures start a lockout returning
  `0x0e00`, so never retry a failed auth write automatically.
- **No save step / flash wear:** GS116Ev2 writes are write-through to flash in the handler — every accepted
  config TLV triggers a synchronous flash erase/program cycle, so a push with N operations costs N
  erase/program cycles. Avoid needless pushes and keep drift repair throttled (`REPAIR_EVERY = 600`).
  GS108PEv2 is assumed to persist immediately; verify both models with a reboot test.
- **Unsupported model:** read-only fallback only; never guess write behavior for unknown models.
- **Processing multiple containers:** each container on its own macvlan/ipvlan IP can bind UDP 63321 in its
  own namespace. Hardware gate 5 showed both models answer only UDP source port 63321, so multiple containers
  under bridge networking cannot use distinct client ports on the same host; use macvlan/ipvlan or one
  container per host (see §4.5).
- **TOFU fingerprint (optional):** store model/MAC/firmware/serial in `STATE_DIR` on first read; fail on
  mismatch until removed.

### 4.5 Containerized deployment requirements

Run the agent container on a host that can reach the switches over UDP. **Reachability vs security:**

- **Unicast NSDP** (`NETGEAR_NSDP_HOST`) is ordinary UDP to the switch IP: it works across routed links if
  the network allows it, but for security you want the agent host on the switches' management VLAN so its
  credential-bearing writes stay on trusted links. That is a protection recommendation, not a technical
  reachability requirement (the switch does not filter by source IP or VLAN; see §4.3).
- **Broadcast discovery** (`255.255.255.255` or the subnet broadcast address) needs an interface in the
  switch's L2 segment (management VLAN), so if you want discovery, place the container on that VLAN.

No privileged mode, `NET_RAW` or `NET_ADMIN` is needed for NSDP itself: it is a normal UDP socket (with
`SO_BROADCAST` only for optional broadcast discovery). Binding 63321 needs no `ip_unprivileged_port_start`
sysctl (unlike dragoman's port 22 SSH listener). The client socket must **not** set `SO_REUSEADDR`, so a
second agent (or the ProSAFE utility) on the same host/namespace fails to bind instead of stealing replies.

Network options (all three are valid; pick by topology):

- **macvlan or ipvlan L2 on the management VLAN (recommended for multiple containers and broadcast
  discovery):** each container gets its own address on the management VLAN, can send unicast and broadcast
  NSDP, and can bind UDP 63321 in its own namespace. Notes: the macvlan parent must be an interface on the
  management VLAN (use a VLAN subinterface such as `eth0.10` on a trunked NIC, or Docker's macvlan VLAN
  option); macvlan does not work on Wi-Fi; host <-> macvlan containers are isolated from each other by
  default (a shim interface or a second interface is needed if the controller runs on the same host);
  macvlan traffic bypasses the host's iptables/nftables firewall, so use switch/upstream ACLs for
  protection; ipvlan L2 carries broadcast, ipvlan L3 does not. With dragoman listening on port 22 inside the
  container, keep the existing `sysctls: net.ipv4.ip_unprivileged_port_start: "0"` (see `docs/deploy.md`).
- **`network_mode: host` (Linux only):** simplest for NSDP (the container shares the host's management-VLAN
  interface and can broadcast). No extra capabilities. Caveats: (a) only one container on the host can bind
  UDP 63321; (b) dragoman's `docs/deploy.md` advises against host mode because the agent's port 22 would
  collide with the host's own sshd — and a distinct `DEVICE_SSH_PORT` does not change that, because the
  controller always connects to port 22 of the reported device address. Use host mode only if the container
  can own port 22 (or the host's sshd is moved/disabled).
- **bridge network with a published UDP port:** works for **unicast** requests to an explicitly configured
  `NETGEAR_NSDP_HOST` only while the container's outgoing source port is 63321 (publish `63321:63321/udp`).
  Broadcast discovery stays inside the Docker bridge and does **not** reach the physical LAN, so set
  `NETGEAR_NSDP_HOST` explicitly and skip discovery. With multiple containers on one Docker host under
  bridge networking, distinct per-container client ports **do not work on these models**: hardware gate 5
  showed the GS108PEv2 and GS116Ev2 answer only UDP source port 63321 (a request from 63331, even with the
  discovered switch MAC, got no reply on 63331 or 63321). Use macvlan/ipvlan (one namespace per container,
  each binding 63321) or one container per host for multiple agents. Docker's NAT on the single-container
  bridge path was not exercised on the lab switches.
- Do not run the Windows ProSAFE Plus Utility on the same host/network namespace while the agent runs: it
  also binds UDP 63321 and may steal or conflict with requests.

Host and container checklist:

1. **L2 path for discovery:** host/container has an IPv4 interface in the switch's management VLAN/subnet
   (e.g. `192.0.2.4/24` for `192.0.2.10`). For unicast-only bridge mode, the host needs a route to
   `NETGEAR_NSDP_HOST`; broadcast discovery will not cross the bridge/NAT.
2. **UDP ports/firewall:** allow outbound UDP from the container/host to switches on UDP 63322 and inbound
   UDP replies on the local client port (63321). If broadcast discovery is used, allow UDP broadcast to
   `63322`. TCP is not needed for NSDP (dragoman's inform to the controller and adoption SSH are separate).
3. **One agent per UDP source port per namespace:** hardware confirms the switch answers only source port
   63321 on these models; do not share a namespace/port. Use one container per host/namespace with 63321,
   or macvlan/ipvlan with a namespace and address per container (each still binding 63321).
4. **Container hardening:** existing dragoman compose defaults are fine: `read_only: true`,
   `cap_drop: [ALL]`, `security_opt: ["no-new-privileges:true"]`, `USER 1000:1000`, a persistent
   `STATE_DIR` volume (first-push record), and env-file secrets (mode 0600). Note: anyone who can run
   `docker inspect` on the host sees all environment variables, including `NETGEAR_NSDP_PW`
   (`docs/deploy.md`, "Secrets"); protect the Docker socket.
5. **Plus Utility (GS116Ev2):** must be enabled in the switch's web UI for NSDP reads/writes; the container
   itself does not need web access.
6. **Windows Docker Desktop / WSL2:** the engine runs in a VM behind NAT; host networking and LAN broadcast
   are platform-dependent/unreliable (Docker Desktop ≥4.34 has an optional host-networking feature on some
   platforms). Either use bridge networking with an explicit unicast `NETGEAR_NSDP_HOST` (no discovery),
   or run dragoman directly on the Windows host / a Linux VM bridged to the management VLAN.

Example compose (bridge, unicast; adapt to your management IP and switch address):

```yaml
x-agent: &agent
  image: ghcr.io/wmcparla/dragoman:0.13.0
  restart: unless-stopped
  read_only: true
  cap_drop: [ALL]
  security_opt: ["no-new-privileges:true"]
  environment: &agent-env
    INFORM_URL: http://192.0.2.1:8080/inform
    DEVICE_BACKEND: netgear_nsdp
    NETGEAR_NSDP_HOST: 192.0.2.10       # switch management address; must be reachable via UDP
    NETGEAR_NSDP_CLIENT_PORT: "63321"
    NETGEAR_NSDP_UPLINK: "8"           # never disable / re-PVID the uplink
    NETGEAR_NSDP_APPLY: "0"            # dry run until proven
    DEVICE_SSH_PORT: "2222"            # unprivileged inside the container
    # NETGEAR_NSDP_PW is NOT set here: put it in ./secrets/gs108pev2.env (mode 0600)
  logging:
    driver: local
    options: {max-size: 10m, max-file: "3"}

services:
  switch-gs108pev2:
    <<: *agent
    env_file: [./gs108pev2.env, ./secrets/gs108pev2.env]
    environment:
      <<: *agent-env
      DEVICE_IP: 192.0.2.4              # dragoman adoption/SSH address (host IP on mgmt VLAN)
    ports:
      - "192.0.2.4:22:2222"             # dragoman adoption SSH (existing pattern)
      - "192.0.2.4:63321:63321/udp"     # NSDP replies (host port = client port); unicast only in bridge mode
    volumes: [switch-gs108pev2:/state]

volumes:
  switch-gs108pev2:
```

## 5. Testing strategy

### 5.1 Unit tests without hardware

- **Codec tests:** header pack/unpack; TLV build/parse; GS108PEv2 type-only zero-length bodies (exact live
  hex from §3.4); GS116Ev2 ordinary `len=0` bodies; duplicates preserved; truncated bodies raise; missing
  end marker raises; unknown result codes raise (not ignored); blamed tag from header bytes 4-5; all result
  codes.
- **Profile tests:** GS108PEv2 and GS116Ev2 identity batches decode; wrong `0x6000` raises; unknown model
  uses the read-only fallback (read_state works, read_config/push refuse); `0x0014` values `0x01`, `0x11`,
  `0x08`, `0x18`, `0x00` select `XorV1`, `AuthV2`, or `None` per profile without breaking reads; `0x6400`
  outside `1..profile.max_vlans` raises; bitmap decode.
- **Password tests:** `xor_password("password") == bytes.fromhex("3e15140124021316")`;
  `auth_v2_token(b"password", bytes.fromhex("001122334455"), bytes.fromhex("01020304")) ==
  bytes.fromhex("212905124342636f")`; placeholder MAC `02:11:22:33:44:55` + salt `11223344` ->
  `514b25223320435f`; placeholder MAC `02:aa:bb:cc:dd:ee` + salt `11223344` -> `51d2430033b9257d`; 19-char
  accepted, 20/21-char and non-ASCII rejected; `0x0700`,
  `0x0d00`, `0x0e00` raise `PermissionError`, set the auth-blocked state, and stop all further writes.
- **Decode tests from live fixtures:** GS108PEv2 `tlv_scan.json` (8 ports, 32 VLANs, mode 0, type-only
  tags) and GS116Ev2 `nsdp_inventory_raw.json` (16 ports, 100 VLANs, mode 4, 6 VLANs, PVIDs including
  port 15 odd state).
- **Planner tests:** widen -> PVID -> narrow -> delete order; old native never removed or retagged before
  PVID moves (including access->trunk: the port's old native VLAN stays untagged while its PVID still
  points there); new native untagged before PVID moves; VLAN 1 never deleted or emptied (a config with no
  port on VLAN 1 is refused); unreferenced controller VLANs are created empty (a zero-member `0x2800`
  write is emitted for a VLAN not yet on the switch); peak > max_vlans (32 and 100) refused;
  uplink/protected/no-native/IGMP-used refusals; enabled LAG on GS116Ev2 refused; mode != 4 raises.
- **Fake NSDP responder:** loopback UDP server with configurable model profile (8/16 ports, 32/100
  VLANs), enforcing unique sequence numbers, credential TLV first (XOR for GS108PEv2; auth-v2 token for
  GS116Ev2), `0x0300` with blamed tag, `0x0f00` when Plus Utility disabled, `0x0200` for `0x2400` in
  mode 4, `0x2800` silence in mode 0, and a second-bind test (no `SO_REUSEADDR`); tests read_state,
  read_config, push, confirmation, rollback, auth-failure block, and logs.
- **Settings/adopt tests:** `tests/test_settings.py` (choice list, env table, `DEVICE_FEATURES_OFF`
  allow-check) and `tests/test_adopt_guard.py`.

### 5.2 Hardware validation plan

Hardware validation included **full lab write testing** on both lab switches (enable 802.1Q Advanced on the
GS108PEv2 via the Windows utility, disposable-VLAN/PVID writes, one wrong-password test,
reboot-persistence tests). Gates, each with a pass condition:

1. **Read-only run** (`NETGEAR_NSDP_APPLY=0`) against GS108PEv2 and GS116Ev2: identity/profile/limits,
   port table, counters, read_config (GS108PEv2 requires 802.1Q Advanced first; GS116Ev2 is already mode 4).
2. **GS108PEv2 mode-4 capture:** enable 802.1Q Advanced via the Windows ProSAFE Plus Utility (resets
   membership; confirm the management link survives), then capture `0x2800`, `0x3000`, `0x6800` (and the
   batch), proving the 4-byte `0x2800` record width live.
3. **GS116Ev2 batched read** `[0x0c00, 0x1000]` (only single-TLV requests and the 13-tag discovery batch
   are evidenced so far).
4. **CRC counter position:** induce a CRC error (e.g. duplex mismatch/bad cable) and compare HTTP vs
   NSDP `0x1000` `c[2]` vs `c[5]` (prior art disagrees: assimilat uses `c[2]`, ProSafeLinux/Netquor/NCC
   use `c[5]`).
5. **Client source port:** confirm the switch answers a request from a source port other than 63321
   (needed only for multiple bridge-networked containers; macvlan containers can each use 63321).
6. **Auth tests:** correct password -> write accepted. GS116Ev2: verify the auth-v2 token live; send at
   most one wrong token to confirm `0x0d00` (never 3 consecutive, to avoid `0x0e00` lockout); confirm a
   correct token resets the failure counter. GS108PEv2: verify `0x000a` XOR; one wrong password should give
   `0x0700`; also check whether writes without `0x000a` are rejected at all (write-auth enforcement is
   uncertain).
7. **VLAN semantics:** on each model create VLAN 123 with an unused port (GS108PEv2 has only port 8 linked;
   attach a second client on a spare port), move PVID, read back, narrow, empty, delete. Verify that writing
   `0x2800 [vid][0][0]` creates and keeps an empty VLAN, and that emptying/deleting another VLAN works.
8. **Port admin (GS116Ev2):** `0x9400` read returns all `[port][01][00]`; disable and re-enable a spare
   port and confirm the `0x9400` readback and link change.
9. **Reboot persistence test** on both models after a confirmed write.
10. **Rollback/failure injection** on a harmless VLAN.
11. Only after that consider optional features (IGMP, QoS, mirror, rate, loop detection) with separate
    proof/docs.

## 6. Implementation phases

Decisions taken with the user for this implementation round:

- Full lab write testing is authorised on both switches (enable 802.1Q Advanced on the GS108PEv2 via the
  Windows utility, disposable-VLAN/PVID writes, one wrong-password attempt, reboot-persistence tests).
- VLAN 1: refuse any config that would leave VLAN 1 with no member ports; never empty or delete VLAN 1.
- Controller VLANs with no member ports: create them empty on the switch (`0x2800 [vid][0][0]`), gated by
  the hardware verification in §5.2.
- Auth failure (`0x0700`/`0x0d00`/`0x0e00`): block writes until the agent restarts; no rollback writes,
  no automatic retry.
- Unknown models: read-only fallback (identity + port state), never `read_config()` or writes.
- Multiple agents per host: macvlan/ipvlan containers with their own management-VLAN IPs (each binds 63321
  in its own namespace); `NETGEAR_NSDP_CLIENT_PORT` remains configurable.
- `NETGEAR_NSDP_PW` is required always (read-only/dry-run included).
- Port admin via `0x9400` is in v1 **on GS116Ev2 only** (read/write enable/disable; GS108PEv2 has no
  NSDP write path).
- Container networking: document all three modes (macvlan/ipvlan, bridge + published UDP, host) equally.

| Phase | Deliverable | Gate |
|---|---|---|
| 0 | This design doc + fixture captures from both live models + review fixes | Docs reviewed |
| 1 | Pure NSDP codec + profiles + unknown-model fallback + `NsdpClient` + fake UDP responder tests; `read_state`/`read_config` | Read-only run against both lab switches succeeds; no writes |
| 2 | `NetgearNsdpBackend` skeleton, settings/registration, dry-run, first-push hold, Plus Utility / mode refusals | Runs read-only/dry-run on both models; no op=3 |
| 3 | Planner + write path (XOR on GS108PEv2, auth-v2 + `0x9400` on GS116Ev2) + confirmation/rollback + auth-failure block with fake-server tests | Fake-server tests pass; every refusal/order case covered |
| 4 | Hardware tests on both models (see §5.2); persistence/reboot; docs (`docs/netgear-nsdp.md`, `examples/netgear_nsdp.env`); env table | Writes, port admin, empty-VLAN creation and rollback proven on lab units; "Proven, and not" recorded |
| 5 | Additional models: add `ModelProfile` + fixtures; optional TOFU fingerprint and HTTP-backend discovery reuse | Each model has a live report and tests |

## 7. Open questions to resolve on hardware

1. **GS116Ev2 auth-v2**: the token formula is recovered statically and emulated (see §1.4); still verify
   with a real write on hardware. Legacy `0x000a` is rejected (`0x0200`) because bit 4 is always set in
   `0x0014`.
2. **Write persistence**: GS116Ev2 is write-through to flash in `0xc004ca0c` (static); GS108PEv2 commit
   timing is not yet proven. Reboot test on both models.
3. **Creating/clearing VLANs**: verify that `0x2800 [vid][0][0]` creates and retains an empty VLAN on both
   models (required for the "create empty controller VLAN" decision), and that `0x2c00` deletes an emptied
   VLAN. VLAN 1 will never be emptied (refusal).
4. **GS116Ev2 `0x9400` port admin**: confirm the speed-code enum (`0` Disable, `1` Auto, `2..6` forced
   speeds) and that disabling/enabling a spare port works and reads back; GS108PEv2 rejects `>= 0x9400`.
5. **CRC counter position**: verify whether `0x1000` counter `c[5]` or `c[2]` is the CRC error counter
   (prior art differs; live CRC is always 0).
6. **Client source port**: verify the switch replies to a source port other than 63321 (only needed for
   multiple bridge-networked containers; macvlan containers each use 63321).
7. **GS108PEv2 write-auth enforcement**: whether a write without the `0x000a` credential is rejected at all;
   one wrong-password attempt to confirm `0x0700`.
8. **GS108PEv2 `0x2800` mode-4 capture**: read and batch `[0x2800, 0x3000, 0x6800]` after enabling 802.1Q
   Advanced; confirm 4-byte records.
9. **Why GS108PEv2 `0x2400` returns 9 records** and why `0x7800` has trailing bytes; informational only.
10. **Plus Utility disabled on GS116Ev2**: firmware confirms both non-discovery reads and all writes return
    `0x0f00` while the web-UI "Plus Utility" setting is disabled (`0xdd00c034 == 1`); the read-side gate was
    also observed live before Plus Utility was enabled. The backend only reports the error; the operator
    enables it in the web UI.
11. **Lockout duration/behavior** after wrong password(s) on both models; avoid hammering.
12. **Other NSDP-only models** (e.g. GS108Ev2 V1.00.12, GS105E v1) as future profiles; do not claim them
    until captured.

## 8. Sources and credits

All external knowledge used in this design is credited below. No third-party source code is copied into
dragoman; prior-art projects were read for protocol documentation and comparison only. Web pages and
firmware samples were fetched in December 2026 and saved under `work/gs108/priorart/`.

### 8.1 Internal evidence from this project (primary evidence)

- Live GS108PEv2 V1.00.12 captures and reports: `work/gs108/live/REPORT.md`, `EXTRA_PROBES.md`,
  `live_snapshot.json`, `tlv_scan.json`, `tlv_scan2.json`, `compare_models.txt`, `portscan_full.txt`,
  `nsdp_probe_extra_gs108pev2.txt`; scripts `nsdp_scan_tlvs.py`, `nsdp_scan_tlvs2.py`, `nsdp_seq.py`,
  `nsdp_raw.py`, `nsdp_single_raw.py`, `nsdp_variants.py`, `nsdp_probe_gs108.py`, `discovery_probe.py`,
  `discovery_bcast.py`, `read_batch.py`, `read_empty_batch.py`, `read_counters.py`, `build_snapshot.py`,
  `decode_bitmap.py`, `compare_models.py`, `nsdp_probe_extra.py`, `portscan.py`.
- Live GS116Ev2 V2.6.0.50 inventory (Plus Utility enabled): `work/live/NSDP_FULL_INVENTORY.md`,
  `nsdp_inventory_raw.json`, `nsdp_inventory_console.txt`, `nsdp_decoded.txt`, scripts `nsdp_inventory.py`,
  `decode_nsdp.py`, `nsdp_probe.py`; extra probes in `work/gs108/live/nsdp_probe_extra_gs116ev2.txt`;
  configuration backup cross-check in `work/live/CONFIG_FILE_ANALYSIS.md` (`GS116Ev2.cfg`).
- GS108PEv2 firmware analysis: `work/gs108/ANALYSIS_GS108PEV2.md`;
  `work/gs108/fw_structure/REPORT.md` (+ `dis51.py`, `fw_summary.py`, `artifacts/`);
  `work/gs108/protocol/REPORT.md` (+ `dis8051.py`, `fwdis.py`, `cfg_all.py`, `xdata_init.py`);
  `work/gs108/priorart/REPORT.md`; `work/gs108/NOTES.md`.
- GS116Ev2 firmware NSDP/auth analysis: `work/gs108/gs116ev2_fw/REPORT.md`, `nsdp_auth_ref.py`,
  `verify_auth_formula.py`, `symbolic_token.py`, `map_handler_names.py`, `tlv_table.txt`.
- ProSAFE Plus Utility 2.7.8 static analysis: `work/gs108/utility/REPORT.md`, `tlv_table.txt`,
  `capability_bits.txt`, `models_supported.txt`, `uapi_operations.txt`, `errorcodes.txt`;
  auth recovery in `work/gs108/utility_hash/REPORT.md`, `auth_ref.py`, `test_vectors.py`, `emu_verify.py`.
- User hardware test (2026-12-24, primary evidence for §4.3): `libnsdp`'s `nsdp_client` on a Linux host
  on a non-management VLAN discovered the GS116Ev2 at `192.0.2.3` (Plus Utility enabled) and read its
  TLVs, confirming NSDP is not VLAN-isolated. `libnsdp`: https://github.com/AlbanBedel/libnsdp
- Earlier dragoman design/analysis documents: `docs/netgear/design.md` (GS116Ev2 HTTP),
  `docs/netgear/gs108pev2-design.md` (GS108PEv2), `docs/netgear/firmware-api-design.md`, and
  `work/ANALYSIS.md`. Independent critical review of this design: `work/gs108/review/REPORT.md`.
- dragoman code and conventions: `agent/polled.py`, `agent/tplink.py`, `agent/portcfg.py`,
  `agent/capabilities.py`, `agent/settings.py`, `agent/dragoman.py`, `docs/tplink.md`,
  `docs/backends.md`.

### 8.2 Vendor firmware, utility and documentation

- NETGEAR GS108PEv2 firmware **V1.00.12** (local file `GS108PEV2_V1.00.12.bin`, release notes; Netgear
  support KB: https://kb.netgear.com/23768/GS108PEv2-Firmware-Version-1-00-12 ; related
  https://kb.netgear.com/20015/GS108PEv2-Firmware-Version-1-00-06 and
  https://kb.netgear.com/23573/GS108PEv2-Firmware-Version-1-00-11).
- NETGEAR GS116Ev2/JGS516PE firmware **V2.6.0.50** (local `work/unpacked/inner.bin`; earlier unpacking in
  `work/ANALYSIS.md`; Netgear KB
  https://kb.netgear.com/000066399/JGS516PE-GS116Ev2-Firmware-Version-2-6-0-50).
- NETGEAR **ProSAFE Plus Utility 2.7.8** installed at `C:\Program Files (x86)\NETGEAR\ProSAFE Plus Utility\`
  (`NsdpManager.exe`, `NetGear.swf`, `UAPI.wsdl`, `ErrorCodeDesc.xml`, `en.ini`, etc.).
- NETGEAR ProSAFE Plus Configuration Utility User Manual:
  https://www.downloads.netgear.com/files/GDC/PCU/ProSAFE_Plus_Utility_UM_EN.pdf
- ProSAFE Gigabit Plus Switches datasheets:
  https://www.netgear.com/fr/images/switches-prosafe-plus65-79560.pdf ,
  https://images-eu.ssl-images-amazon.com/images/I/51YqCfG8E2S.pdf ,
  https://www.netgear.jp/download/datasheet/GS108PE_DS_30Sept1018-10878.pdf ,
  https://www.2compute.net/product-info3/netg/pdf/2/gs108pe-300eus.pdf
- GS108PE(v2) installation guides:
  https://www.downloads.netgear.com/files/GDC/GS108PEV2/GS108PE_IG_PR_29Apr13.pdf ,
  https://www.downloads.netgear.com/files/GDC/GS108PEV1/GS108PE_IGprt_21Sept2012.pdf ,
  https://www.manualslib.com/manual/1397974/Netgear-Gs108pe.html
- Netgear KB pages: https://kb.netgear.com/22196/GS105E-Firmware-Version-1-02-02 ,
  https://kb.netgear.com/22197/GS108E-Firmware-Version-1-00-10 ,
  https://kb.netgear.com/23769/GS108Ev2-Firmware-Version-1-00-12 ,
  https://kb.netgear.com/000037849/ (PSV-2015-0043),
  https://kb.netgear.com/000038443/Security-Advisory-for-Insecure-SOAP-Access-in-ProSAFE-Plus-Configuration-Utility-PSV-2017-1997
- NETGEAR community threads:
  https://community.netgear.com/discussions/business-smart-plus-click-switches/gs108pev2-no-web-gui--ip-scanner-cant-see-netgear-config-utility-ok-is-this-norm/1063799 ,
  https://community.netgear.com/discussions/business-smart-plus-click-switches/webinterface-gs108pe-v2/2226908 ,
  https://community.netgear.com/discussions/business-smart-plus-click-switches/spanning-tree-protocole-gs108pe/2183583
- Sibling firmware samples compared in prior-art work: GS108Ev3/GS108PEv3 V2.06.24EN, GS105Ev2 V1.6.0.25,
  GS105E v1 V1.02.04 (saved in `work/gs108/priorart/firmware_samples/`).

### 8.3 Protocol, security research and technical references

- Wikipedia, Netgear Switch Discovery Protocol:
  https://en.wikipedia.org/wiki/Netgear_Switch_Discovery_Protocol
- NCC Group, "Multiple vulnerabilities in NETGEAR ProSAFE Plus JGS516PE/GS116Ev2 switches" (CVE-2020-35231,
  CVE-2020-35221, CVE-2020-35220 and related):
  https://www.nccgroup.com/research/technical-advisory-multiple-vulnerabilities-in-netgear-prosafe-plus-jgs516pe-gs116ev2-switches
- NETGEAR security advisory "Multiple Vulnerabilities on Some ProSAFE Plus Switches":
  https://kb.netgear.com/000062993/Security-Advisory-for-Multiple-Vulnerabilities-on-Some-ProSAFE-Plus-Switches
- Gynvael Coldwind, "Demon's Cries" (CVE-2021-40866, NSDP `sccd` on newer switches):
  https://gynvael.coldwind.pl/?lang=en&id=740
- n621.de, "VLANs (and more shenanigans) on the Netgear GS108 'dumb' switch" (BCM53128 8051, ROM/CLI, UART
  pins 69/70 at 9600 8n1): https://blog.n621.de/2019/04/vlans-on-the-netgear-gs108-switch
- TechInfoDepot: https://techinfodepot.shoutwiki.com/wiki/Netgear_GS108_v4 ,
  https://techinfodepot.shoutwiki.com/wiki/Netgear_JGS516PE ,
  https://techinfodepot.shoutwiki.com/wiki/Netgear_GS108Tv2
- mandie.net, "Deploying deskphones for Lync: you want this switch?" (2014 GS108PEv2 V1.00.12 inspection;
  no web interface/hard-coded web credentials):
  https://mandie.net/2014/09/09/deploying-deskphones-for-lync-you-want-this-switch/
- Full Disclosure, "Netgear GS105Ev2 multiple vulnerabilities" (Benedikt Westermann, 2016):
  https://seclists.org/fulldisclosure/2016/Jan/77
- Netgear CVE references mentioned in prior art: CVE-2017-18862, CVE-2019-20699.

### 8.4 Open-source prior art (read for protocol documentation/comparison)

- assimilat/nsdp-manager — https://github.com/assimilat/nsdp-manager (`docs/PROTOCOL.md`,
  `docs/FIRMWARE.md`, `docs/LACP.md`, `internal/nsdp/auth.go`, `tags.go`, `types.go`, `sim.go`)
- 462eng/nsdptool — https://github.com/462eng/nsdptool (`src/nsdp.h`, `src/main.c`, README)
- dewi-ny-je/ProSafeLinux-modernised — https://github.com/dewi-ny-je/ProSafeLinux-modernised
  (`psl_class.py`, `psl_typ.py`, `wireshark/captures/gs108e/*.pcap`), upstream `tabacha/ProSafeLinux`
- b1tninja/gs105ev2 — https://github.com/b1tninja/gs105ev2 (`docs/NSDP-PROTOCOL.md`, `src/nsdp.py`,
  GHIDRA/FINDINGS notes)
- CursedHardware/go-nsdp — https://github.com/CursedHardware/go-nsdp (`docs/protocol-design.md`, `tags.go`,
  `types.go`, `constants.go`)
- yaamai/go-nsdp — https://github.com/yaamai/go-nsdp
- Netquor/netgear — https://github.com/Netquor/netgear (`go/docs/nsdp.md`, `research/plus-ui/plus-utility-notes.md`)
- mithro/python-netgear-switch-library — https://github.com/mithro/python-netgear-switch-library
  (NSDP docs, `ngsw` CLI)
- Alkorin/ngadmin — https://github.com/Alkorin/ngadmin
- nccgroup/nsdp-discover — https://github.com/nccgroup/nsdp-discover
- kamiraux/wireshark-nsdp — https://github.com/kamiraux/wireshark-nsdp ;
  kvishnivetsky/wireshark-dissector-nsdp; ProSafeLinux `wireshark/nsdp.lua`
- AlbanBedel/libnsdp — https://github.com/AlbanBedel/libnsdp
- bengal/nsdpc — https://github.com/bengal/nsdpc
- jue89/node-netgear-nsdp — https://github.com/jue89/node-netgear-nsdp
- hdecarne-github/nsdp-telegraf-plugin — https://github.com/hdecarne-github/nsdp-telegraf-plugin
  (upstreamed as Telegraf `inputs.nsdp`, ≥ v1.34.0)
- foxey/py-netgear-plus — https://github.com/foxey/py-netgear-plus ; ckarrie/ha-netgear-plus;
  jfrancis42/netgear-tool — https://github.com/jfrancis42/netgear-tool ;
  brianegge/homeassistant-netgear-poe — https://github.com/brianegge/homeassistant-netgear-poe
- cprima-homelab/netgear-switch-inventory — https://github.com/cprima-homelab/netgear-switch-inventory
- PotatoMania/prosafe-vlan-manager — https://github.com/PotatoMania/prosafe-vlan-manager
- LinNetx (SourceForge) — historical NSDP utility cited by prior art.
