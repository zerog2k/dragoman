# Design: Netgear GS108PEv2 (NSDP-only) backend for dragoman

Status: **implemented** by the generic NSDP backend (`agent/netgear_nsdp.py`; `docs/netgear-nsdp.md`), of
which this document is the GS108PEv2 evidence/model annex. Based on a read-only live sweep of a GS108PEv2 on firmware
V1.00.12 (December 2026), static analysis of the V1.00.12 firmware image, static analysis of ProSAFE Plus
Utility 2.7.8, and a review of NSDP prior art. Supporting evidence: `work/gs108/ANALYSIS_GS108PEV2.md`
(consolidated analysis), `work/gs108/{live,protocol,utility,priorart}/REPORT.md`.

> **Note:** `docs/netgear/nsdp-design.md` is the generic NSDP backend design and is authoritative for
> code-level details (transport, auth scheme selection, error handling, planner, container deployment,
> security model). This document is the GS108PEv2-specific evidence and model-profile annex; where they
> differ, the generic design wins.

See also: `docs/netgear/nsdp-design.md` — the generic NSDP backend design that generalizes this document to
both GS108PEv2 and GS116Ev2 (the GS108PEv2 is its first model profile). Also
`docs/netgear/design.md` (the GS116Ev2/JGS516PE HTTP web-UI backend design). The GS108PEv2 is a
different generation and a different transport: **NSDP over UDP is its only management interface.**

## 0. Recommendation

Implement `DEVICE_BACKEND=netgear_nsdp` as a **`PolledBackend` that speaks NSDP v1 over UDP (host UDP 63321 ->
switch UDP 63322)** as its only control plane.

- **There is no web interface to scrape.** The live GS108PEv2 has **no open TCP ports at all** (full 1-65535
  connect scan), and the firmware contains no HTTP/web/telnet/SSH/SNMP/TFTP server strings. The stock
  ProSAFE Plus Utility is the only Netgear management application, and it talks NSDP. The HTTP-based
  `DEVICE_BACKEND=netgear` design (GS116Ev2) does not apply to this switch.
- **NSDP reads are unauthenticated and complete enough for dragoman's core model.** Port link/speed from
  TLV `0x0c00`, byte/CRC counters from `0x1000`, VLAN mode from `0x2000`, 802.1Q VLAN membership from
  `0x2800`, PVID from `0x3000`, model/port count/capability bitmap from `0x0001`/`0x6000`/`0x7400`.
- **NSDP writes use the v1 XOR password scheme.** The live switch reports `0x0014 = 0x00000001` (bit 0:
  XOR). Write requests are `op=3` with a credential TLV `0x000a` = password XOR repeating key
  `NtgrSmartSwitchRock` as the first TLV, followed by config TLVs.
- **v1 scope:** read the port table + byte/CRC counters; read/write 802.1Q VLAN membership and PVIDs.
  Capabilities: `{"device-ssh", "vlan-access", "vlan-tagging"}`, `limits["max_vlan_count"] = 32`.
- **Not in v1, and not claimed:** STP, LACP/LAG, IGMP snooping management, QoS, mirroring, loop detection
  management, PoE, LLDP, MAC table, and **port enable/disable or speed/duplex/flow configuration**.
  Static analysis of the V1.00.12 NSDP write dispatcher shows groups `0x0c00` (port link/speed) and `0x0800`
  have no write handler, and every tag `>= 0x9400` (including `0x9400`, the utility's "TLV_PORT_ADMIN_STATUS")
  is rejected with result `0x0300`. Writes to unhandled groups are silently ignored (result `0x0000`), so
  never send them. `fit()` forces `enabled=True` and notes that port shut-down is not supported.
- **VLAN safety:** the switch must already be in **802.1Q Advanced mode (TLV `0x2000` = 4)**; the backend
  refuses to change VLAN mode because `0x2000` writes reset all VLAN membership and can cut management off.
  If VLAN mode is 0 (the live default) or a port-based mode, `read_config()` raises a clear error and no
  writes are sent. The same policy as the GS116Ev2 design requiring Advanced 802.1Q.
- **Planner order:** widen/prepare memberships -> move PVIDs -> narrow/finalize memberships -> delete
  obsolete VLANs. Confirm by a fresh NSDP read (new sequence number); on mismatch, roll back to the
  pre-change snapshot. There is no known save-to-flash step; assume writes persist immediately until the
  hardware reboot test proves otherwise.

## 1. Target and evidence

### 1.1 Live unit observed (read-only)

> Hardware validation included full lab write testing on both switches (802.1Q Advanced via the Windows
> utility, disposable-VLAN/PVID writes, one wrong-password attempt, reboot-persistence tests).

| Item | Observed |
|---|---|
| Management interface | **None over TCP.** TCP connect scan of ports 1-65535 on `192.0.2.10`: 0 open ports. No HTTP/HTTPS, telnet, SSH, TFTP or SNMP reply. |
| Control plane | NSDP: host UDP source `63321` -> switch UDP `63322`; replies come from switch `63322` to the host's source port. Signature `NSDP`, version 1. |
| Model / ports | `GS108PEv2`, 8 ports (`0x0001`, `0x6000`) |
| Management MAC | `02:11:22:33:44:55` (`0x0004`) |
| Firmware | slot 1 `1.00.12` (`0x000d`), slot 2 empty (`0x000e`), active image 1 (`0x000c`), next boot image 1 (`0x000f`) |
| Addressing | DHCP mode `1` (`0x000b`); IP `192.0.2.10/24` (`0x0006`/`0x0007`); gateway `192.0.2.1` (`0x0008`) |
| Hostname / name / location | empty (`0x0002`, `0x0003`, `0x0005`) |
| Password scheme | `0x0014 = 00000001` -> v1 XOR (`NtgrSmartSwitchRock`) |
| Max 802.1Q VLAN groups | `0x6400 = 0020` -> **32** |
| Capability bitmap `0x7400` | `000000087ffcffff` (see below) |
| VLAN state | `0x2000 = 00` (VLAN disabled); `0x3000` PVID 1 on ports 1-8; `0x2400` returns VLAN 1 = all ports (`0xff`), VLANs 2-9 empty; `0x2800` gets no reply in mode 0 |
| QoS state | `0x3400 = 02` (802.1p); `0x3800` port priority 4 on all ports |
| Rate / storm / mirror | ingress `0x4c00`, egress `0x5000`, storm `0x5800` all rate code 0; broadcast filter `0x5400 = 0`; mirror `0x5c00 = 000000` |
| IGMP | `0x6800 = 00010001` (snooping enabled, VLAN 1); `0x6c00` block unknown multicast 0; `0x7000` IGMPv3 validation 0; `0x8000` static router ports empty |
| Loop detection | `0x9000 = 0` |
| PoE | no PoE TLVs/status/control (fixed hardware: ports 1-4, 802.3af, 45 W, port 1 highest priority) |

Port state (`0x0c00` records `[port][speed code][flow/link byte]`; speed codes 0 down, 1-2 10M, 3-4 100M,
5 1000M; prior art/utility mapping):

| Port | `0x0c00` raw | Link | Counters (`0x1000`, `[rx u64][tx u64][crc u64]`) |
|---:|---|---|---|
| 1 | `01 00 01` | down | 0 / 0 / 0 |
| 2 | `02 00 01` | down | 0 / 0 / 0 |
| 3 | `03 00 01` | down | 0 / 0 / 0 |
| 4 | `04 00 01` | down | 0 / 0 / 0 |
| 5 | `05 00 01` | down | 0 / 0 / 0 |
| 6 | `06 00 01` | down | 0 / 0 / 0 |
| 7 | `07 00 01` | down | 0 / 0 / 0 |
| 8 | `08 05 01` | **up, 1000M** | `8,471,291 / 20,145 / 0` at first capture; later reads showed increasing rx/tx (`+12,434 rx / +578 tx` in 6 s); CRC 0 |

Only port 8 has a live link (the uplink). On this live unit a mis-wired write could cut off management
completely; use a spare port with a second cable for any write test.

Capability bitmap `0x7400 = 000000087ffcffff`, decoded with the ProSAFE Plus Utility 2.7.8 SWF
`myGetFunctionBit` map (feature bit N = bit N-1 of the big-endian 64-bit value):

- Supported bits: 1-16 (factory default; port admin status; port link status; port statistics; reset
  counters; cable test; cable test result; VLAN type; port-based VLAN; tag-based VLAN; delete tag-based VLAN;
  PVID; QoS type; port-based QoS; 802.1p QoS; DSCP QoS), 19-20 (ingress/egress rate value), 21-22
  (storm-control mode/rate), 23 (port mirror), 24 (port number), 25 (tag VLAN group supported), 26 (IGMP
  snooping status), 27 (block unknown multicast), 28 (validate IGMPv3 IP header), 29 (supported TLV
  bitmap), 30-31 (undefined), 36 (loop detection status).
- Not supported in the bitmap: 17-18 (ingress/egress rate mode), 32 (IGMP static router port), 34 (static
  LAG), 37 (new port admin status), 39 (one-to-one mirror), 40 (port LED), 42-43 (power saving), 44 (port
  description), 51-52 (bootloader), 60 (loop prevention).

Note: bit 16 (DSCP QoS) is set in the bitmap even though the GS108PEv2 datasheet says DSCP: No; the
utility's UI gate is this bitmap, but the firmware's TLV `0x4000` read returns empty and DSCP is not in
scope for dragoman either way.

### 1.2 Protocol facts confirmed from the firmware and live traffic

- **NSDP header** (32 bytes, big-endian): version `1`, op (`1` read request, `2` read response, `3` write
  request, `4` write response), result u16 (`0x0000` OK, `0x0100` bad version, `0x0200` bad op, `0x0300`
  unsupported/blamed TLV, `0x0400` length error, `0x0500` value error, `0x0700` wrong password),
  header bytes 4-5 = blamed tag on `0x0300`/`0x0400`/`0x0500` replies, host MAC at 8, switch MAC at 14,
  sequence number at 22, signature `NSDP` at 24, TLVs after byte 32 terminated by `ffff 0000`.
- **Sequence numbers must change.** The firmware's request handler `0x883A` does not itself check the
  sequence; the live switch silently dropped repeated `seq=1` requests after the first and answered when
  `seq=2` was used. The official utility uses a global counter seeded from the clock and incremented for
  every command. A 8051 also drops fast requests, so requests are sent sequentially with small timeouts/retries.
- **Unsupported TLV -> whole request rejected.** A read request containing `0x0015` (or any tag `>= 0x9400`,
  or `0x0016`-`0x001f`) returns `op=2`, `result=0x0300`, the blamed tag in header bytes 4-5, and **no TLVs**
  (parser `0x53C5`, group check `tag>>10 >= 0x25`; result path at `0x4000`). Therefore only request tags
  known to be supported by this model.
- **Zero-length TLV quirk.** Empty values for some tags are emitted as **type only, 2 bytes, no length
  field**: `0x0009`, `0x000a`, `0x0010`, `0x0011`, `0x0012`, `0x0800`, `0x3c00`, `0x4000`, `0x4400`,
  `0x4800`, `0x8000`, `0x8400`, `0x8800`, `0x8c00`. Other empty values are emitted with an explicit
  `0000` length: `0x0003`, `0x0005`, `0x000e`. A parser must know which tags can be type-only, or use a
  known-tag table; a naive "always read u16 length" parser desynchronizes (e.g. `000a` followed by `000b`).
- **`0x2800` (802.1Q VLAN table) gets no reply while VLAN mode is 0**; it is only answered in 802.1Q modes
  (3/4). All other reads keep working.
- **Batched reads work**: one request for
  `[0x0001, 0x0c00, 0x1000, 0x2000, 0x2400, 0x3000, 0x3400, 0x3800, 0x6000, 0x6400, 0x6800, 0x9000]`
  returned a 730-byte reply with all groups in request order. One or two UDP round trips suffice per poll.
- **Password/auth**: `0x0014 = 00000001` -> XOR with the fixed ASCII key `NtgrSmartSwitchRock`
  (19 bytes, stored NUL-terminated at common offset `0x2FF6`; firmware routine `0xB957`, called from the
  `0x0009` and `0x000a` TLV paths). Password TLV length is capped at `< 0x14` (max 19 bytes). The credential
  TLV `0x000a` must be first in a write request. Test vector from the utility: `"password"` ->
  `3e15140124021316`. There is no MD5/SHA and no v2/salt path in this firmware (`0x0017`, `0x0018`,
  `0x001a` are rejected with `0x0300`). Wrong password is expected to return `0x0700`.
- **Firmware upgrade** is write TLV `0x0010` (len 1) followed by TFTP from the management PC (utility side);
  reboot is `0x0013`; factory reset is `0x0400`. None of these are ever sent by dragoman.
- **Write dispatch** (firmware `0x53C5`, bank 1):
  - Supported multi-byte write groups: 6 (`0x1800` cable test), 9 (`0x2400` port-based VLAN),
    0x0A (`0x2800` 802.1Q VLAN), 0x0B (`0x2c00` delete VLAN), 0x0C (`0x3000` PVID), 0x0E (`0x3800` port
    priority), 0x13 (`0x4c00` ingress rate), 0x14 (`0x5000` egress rate), 0x16 (`0x5800` storm rate),
    0x17 (`0x5c00` mirroring), 0x1A (`0x6800` IGMP), 0x1E (`0x7800`), 0x1F (`0x7c00`).
  - Single-byte write groups: 1 (`0x0400` factory default), 5 (`0x1400` reset counters), 8 (`0x2000`
    VLAN mode), 0x0D (`0x3400` QoS mode), 0x15 (`0x5400` broadcast filter), 0x1B (`0x6c00` block unknown
    multicast), 0x1C (`0x7000` IGMPv3 validate), 0x24 (`0x9000` loop detection).
  - Small write tags include `0x0003` (name), `0x0006`-`0x0008` (IP/mask/gateway), `0x0009` (new
    password), `0x000a` (current password), `0x000b` (DHCP), `0x000c`/`0x000f` (images), `0x0010`
    (upgrade), `0x0013` (reboot).
  - **No write handler for group 2 (`0x0800`) or group 3 (`0x0c00`)**, and tags `>= 0x9400` are rejected.
    Unmatched groups fall through the write chain to `0x63EF` (next TLV) with no error, i.e. writes to
    unsupported groups return `result=0x0000` and are silently ignored.

### 1.3 Firmware facts (static analysis, GS108PEv2 V1.00.12)

- Architecture: Broadcom **BCM53128** RoboSwitch with an on-die **8051** core. The image is 4 x 64 KiB
  "UMHD" blocks sharing the common region `0x0000-0x3fff`; banks are selected through stubs at
  `0x1300`/`0x1311`/`0x1322`/`0x1333`/`0x1388` (write P1 + jump via DPTR). Bank 8 (`P1=0xff`) is the
  BCM53128 on-chip ROM, which holds the RTOS/`main()` and is not in the file. Block use: bank 0 =
  0x4000-0xBFAC (95 exports), bank 1 = 0x4000-0xCE02 (43 exports, contains uIP + the NSDP engine), bank 2 =
  0x4000-0xA663 (81 exports), bank 3 = 0x4000-0x78C7 (2 exports).
- NSDP engine: init `0xC678` (socket ports 0xF759/0xF75A = 63321/63322, switch MAC to xdata `0x2FAC`);
  UDP local-port dispatch `0xCC29` (16-bit switch table at `0xCC38`: `0x0044` DHCP, `0xF75A` NSDP,
  `0xFC04` other uIP config service); NSDP appcall `0xC5FE` -> request handler `0x883A`; TLV parser
  `0x53C5-0x6478`; response builder `0x4000-0x53C4`.
- Default password `password` is copied from the Keil xdata initialiser table at `0x1F7E` to xdata
  `0x7CFD`. The `UDKA`/`UDKC`/`CFail` byte sequences at `0x1FA2`/`0x2028` are **not strings**: they are
  overlapping bytes of that initialiser table (default MAC-like value `00:10:18:55:44:4b` and the next
  record headers); the real strings are `"Ok"` (`0x823F`) and `"Fail"` (`0x8243`).
- Config section registry (13): `qos, rate, storm, mirror, vlan, pvid, mcast, igmpsnoop, ethconfig,
  password, name, registration, loopdetect`; flash config manager strings `FMv2`/`FLASH`; factory config
  functions `factory_config_get/set`.
- CLI/debug strings in bank 2: IGMP snoop debug menu (`Insert`, `Delete`, `PortAdd`, ..., `IGMP Snoop
  only valid on VLAN %d`), flash utilities (`Write factory mac address`, `Write the serial number`,
  `Serial number : %s`), build banner `Firmware`/`Version: %u.%02u.%02u.%04u`/`Date: %s %s` with
  `Jun 10 2013` / `14:39:49`. No HTTP, web, login, SNMP, TFTP, telnet or SSH strings exist in the app
  image; `"tcp"` appears only in the uIP error string `ip: neither tcp nor icmp.`.

### 1.4 Firmware container (`work/gs108/fw_structure/REPORT.md` for details)

- File `GS108PEV2_V1.00.12.bin`: 262,144 bytes, SHA-256
  `b9c2b825f4acb7dd1af9846e92061e60302339a1a5a0a3974eb407afb958816d` = **four 64 KiB 8051 code-bank
  images of one firmware**
  (not four separate programs). All blocks share `0x0000-0x3e0e` (only 14 header bytes differ) and differ
  from `0x4000` up to their own end: block 0 to `0xbfac`, block 1 to `0xce02`, block 2 to `0xa663`,
  block 3 to `0x78c7`; each bank's code ends with a `RET` just before `0xff` padding. Bank mapping (proven
  by the far-call tables): P1 `0x00` -> block 0, `0x01` -> block 1, `0x03` -> block 2, `0x04` -> block 3;
  **`0xff` is a fifth bank not present in the file** (82 far-call targets are padding in all four blocks yet
  are called unconditionally from `main` and the INT0 ISR; most likely the BCM53128 on-chip ROM).
- Block roles: block 0 = loader/flash-update handlers and system services (`COUNT`, `LOAD`, `SAVE`,
  `VERSION`, `LOAD_DEFAULTS`, `SAVE_DEFAULTS`, `VALIDATE`, `VALIDATE_DEFAULTS` command table at `0x32a8`
  -> handlers `0xad86`, `0xae21`, `0x966a`, `0x9f52`, `0xa905`, `0xb2b0`; debug tokens `mac write/read`,
  `model read`, `fwver read`, `rbchk`, `go loader`, `sernum write/read`, `LBD off`); block 1 = main
  application bank containing uIP and the whole NSDP engine; block 2 = debug/CLI and build banner (IGMP
  snoop debug CLI, flash utilities `Write factory mac address` / `Write the serial number`, banner
  `Firmware` / `Version: %u.%02u.%02u.%04u` / `Date: %s %s` with `Jun 10 2013` and `14:39:49`); block 3 =
  smallest bank with only 2 far-call targets (`0x74a4`, `0x7899`), role unidentified.
- **Header: 94 bytes (`0x00-0x5d`) at the start of every block; payload starts at `0x5e`.** It starts with
  real 8051 vectors: `0x0000 LJMP 0x3d54` (reset), `0x0003 LJMP 0x3c90` (INT0), `0x000b LJMP 0x396e`
  (Timer0); `0x06` = u16le `1`, `0x08` = u16le `0x5e` (header length/payload offset), `0x0a` = pad.
  Then `0x0e` = `UMHD` (the public XS708E `UMHD` write-up has the magic at offset 0; this variant is
  shifted by `+0x0e` with a 14-byte CPU preamble and a 4-byte tail), `0x12` = ASCII-hex total image size
  `00040000` (block 0 only; = 262,144), `0x1a` = `0000`, `0x1e` = ASCII-hex `8068` (block 0 only;
  suspected checksum, algorithm unresolved), `0x22` = model `GS108PEv2` (only copy in the image, source of
  TLV `0x0001`), `0x42-0x45` = version bytes `01 00 0c 00` = **1.00.12** in block 0 (blocks 1-3 have
  `02 00 00 00`), `0x5a` = `ff`, `0x5b` = `02 3c 6b` (`LJMP 0x3c6b`, an extra ISR body). Payload begins
  with the string `\nDUMP SW VLAN:type=%d,...` at `0x5f`.
- Reset/boot: `0x0000` -> `0x3d54` (clear IDATA, SP=0x32, frame pointer 0xa000) -> `LCALL 0x130a` (ticket
  0x0a, P1=0x00) -> `0x31e9` C startup (init table at `0x1f7e`, which copies `"password\0"` to xdata
  `0x7cfd`) -> `main` at `0x3391` -> init far-calls (several to hidden bank) -> `0x33fc` -> `0x04c0`
  (`MOV DPTR,#0xcab1; LJMP 0x1388`, P1=0xff) -> `0xcab1` (scheduler loop).
- UART console/loader present (polled UART `0x3c44`/`0x3def`; loader command table; `rbchk`, `go loader`).
  UART pins/baud on the GS108PEv2 PCB are not publicly documented (BCM53128 reference design: pins 69/70,
  9600 8n1 per https://blog.n621.de/2019/04/vlans-on-the-netgear-gs108-switch).
- The exact checksum algorithm for `0x8068` is not yet reproduced (not a plain byte sum, word sum, XOR,
  Adler-32, CRC-32 or 22 common CRC-16 variants over the obvious ranges). This does not matter for a
  read/write dragoman backend (we do not flash firmware), but matters for any future modified-firmware work.
- Sibling GS108Ev3/GS108PEv3 V2.06.24EN uses the same UMHD/8051/BCM53128 container with 11 blocks (size
  `000B0000`, version `02 06 18 00`, board `GS108Ev3`/`GS108PEv3`, checksum `9C6B`) and adds an HTTP web
  UI (`login.cgi`, `HTTP` strings). GS108PEv2 V1.00.12 has no web UI.

## 2. Prior art and what to reuse

### 2.1 dragoman's `PolledBackend` (`agent/polled.py`) and TP-Link backend (`agent/tplink.py`)

The structural template is still right: subclass `PolledBackend`, implement `read_state()`, `read_config()`
and `push(want, live)`, use `portcfg.Config`/`Port`, `portcfg.protected`, first-push hold and `seed.py`.
The transport/parsers are completely new (NSDP/UDP instead of HTTP forms), so do not reuse `tplink.Web`.
Reuse the planner shape (`Raw`, `config(raw)`, `target(want)`, `refusals()`, `moves()`, `operations()`,
`restore()`) and the confirmation/rollback flow (`_differs`, `_undo`).

### 2.2 NSDP prior art

- **`assimilat/nsdp-manager`** — the best NSDP protocol reference. Its `docs/PROTOCOL.md` documents the
  header, result codes, password modes (`0x0014` bit 0 XOR / bit 3 hash4 / bit 4 hash8), VLAN engine modes
  0-4, and exact TLV layouts (0x2800 `[vid u16][member bitmap][tagged bitmap]`, 0x3000 `[port][vid u16]`,
  0x2c00 `[vid u16]`, 0x2400 `[vid u16][member bitmap]`, MSB-first port bitmaps). `docs/FIRMWARE.md` is the
  only public `UMHD` write-up (XS708E). Its `api.go` confirms VLAN queries are silent outside 802.1Q mode
  and changing VLAN mode resets membership.
- **`462eng/nsdptool`** — model-agnostic TLV table, XOR password (`NtgrSmartSwitchRock`), result codes
  (`0x0300` rejects the whole request), 8051 drop behavior under fast polling, `0x0014` password mode.
  Its per-model TLV assignments (e.g. `0x0800` port-admin, `0x8000` loop-detect) differ from this firmware;
  use the firmware-derived table above.
- **`dewi-ny-je/ProSafeLinux-modernised`** — tested on the non-PoE sibling **GS108Ev2 V1.00.12** (same
  1.00.x line). Its packet captures (`captures/gs108e/*.pcap`) show the write flow on old 1.00.04 firmware:
  op=3 with TLV `0x000a` first (plaintext on 1.00.04; XOR after 1.00.10), then config TLVs; op=4 reply;
  error `0x0700` for a wrong password; `0x0c00` records `[port][speed][flow]`; `0x6800 = 00010001`;
  `0x2000 = 00`; `0x7400` supported-TLV bitmap.
- **`b1tninja/gs105ev2`** — 8051/NSDP background and a UART manufacturing console precedent on a sibling
  8051-based Plus switch.
- **`mithro/python-netgear-switch-library`, `CursedHardware/go-nsdp`, `dewi-ny-je/...`** — protocol
  references for header/TLV/auth; none supports GS108PEv2 specifically.
- **HTTP-only projects** (`foxey/py-netgear-plus`, `netgear-switch-inventory`, `prosafe-vlan-manager`,
  `jfrancis42/netgear-tool`, Home Assistant PoE integration) do not apply: GS108PEv2 has no HTTP service.
  Note that `netgear-switch-inventory`'s `nsdp.py` also cannot parse this switch's type-only zero-length
  TLVs and its `seq=0/1` discovery would be dropped after the first request; do not copy it.

### 2.3 ProSAFE Plus Utility 2.7.8 static analysis

- `NsdpManager.exe` is a 32-bit MSVC gSOAP 2.7 SOAP server exposing the 93 `UAPI.wsdl` operations to the
  AIR/Flex UI (`NetGear.swf`). No literal `GS108PEv2` model profile exists; features are gated by TLV
  `0x7400`'s 8-byte bitmap.
- Password mode detection (`UAPI_LoginSwitch`): reads `0x0014`; bit0 -> XOR using `NtgrSmartSwitchRock` in
  TLV `0x000a` (GS108PEv2). Test vector confirmed: `"password"` -> `3e15140124021316`.
- Utility error table (`ErrorCodeDesc.xml`): 0 success, 1 version, 2 command, 3 TLV type, 4 TLV length,
  5 TLV value, 6 ACL/manager IP, 7 password, 8 boot code FW download, 129-132 TFTP errors, 240-242
  pending/in-process, 248 internal, 255 timeout. Live `0x0300` = code 3 shifted left 8 bits.
- Firmware upgrade: `UAPI_FirmwareUpgrade` adds a static ARP entry, starts a built-in TFTP server and sends
  NSDP `0x0010`; reboot sends `0x0013`; factory default sends `0x0400`. No configuration save-to-flash
  command is exposed (config writes are expected to commit themselves).
- No PoE operation exists in `UAPI.wsdl` or the SWF; PoE is fixed hardware behavior.

## 3. Architecture

### 3.1 Files and registration

| File | Purpose |
|---|---|
| `agent/netgear_nsdp.py` | Core backend: constants, pure TLV codec/parsers/encoders, `NsdpClient`, `Raw`, `config()`, `target()`, `operations()`, `refusals()`, `restore()`, `table()`, `NetgearNsdpBackend(PolledBackend)`. Single file initially (like `agent/tplink.py`). |
| `tests/test_netgear_nsdp.py` | Pure parser/encoder/planner tests + fake NSDP UDP responder tests. No hardware. |
| `tests/fixtures/netgear_nsdp/*.json` | Captured raw NSDP request/response hex from the live GS108PEv2 (with MAC/serial/hostname sanitized). Include the type-only zero-length cases, `0x0300` blamed tag, `0x2800` silence, batch read. |
| `docs/netgear-nsdp.md` | User-facing doc after implementation ("Proven, and not", safety, management network warning), modeled on `docs/tplink.md`. |
| `examples/netgear_nsdp.env` | Example settings. |

Touchpoints in existing files:

1. `agent/dragoman.py` `main()` backend selection: lazy `from netgear_nsdp import NetgearNsdpBackend` +
   `elif kind == "netgear_nsdp": ports = NetgearNsdpBackend(STATE_DIR, mac=MAC)`.
2. `agent/settings.py`: add `"NETGEAR_"` to `PREFIXES`; add `"netgear_nsdp"` to the `DEVICE_BACKEND`
   choice and `SCOPES`; add the settings below; update the backend description; add any cross-field rules.
3. `docs/backends.md`, root `README.md`, `examples/`; regenerate `docs/deploy.md` with `tools/env-table.py`.
4. `tests/test_settings.py` (hardcoded choice list/assertions) and `tests/test_adopt_guard.py` (add
   `netgear_nsdp` to writing-backend coverage).

No new Python packages: stdlib `socket`, `struct`, `os`, `time`, `logging` only (no HTTP library needed).

### 3.2 Settings (proposed)

| Setting | Default | Scope | Purpose |
|---|---|---|---|
| `NETGEAR_NSDP_HOST` | — (required) | netgear_nsdp | Management IPv4 address of the switch. |
| `NETGEAR_NSDP_PORT` | `63322` | netgear_nsdp | Switch UDP port (override only for tests/fake server). |
| `NETGEAR_NSDP_CLIENT_PORT` | `63321` | netgear_nsdp | Local UDP port to bind and receive replies on. One agent process per host/port. |
| `NETGEAR_NSDP_PW` | — (required, secret) | netgear_nsdp | Admin password. Only sent (XORed) in write requests; never logged. |
| `NETGEAR_NSDP_UPLINK` | — (required) | netgear_nsdp | Uplink port; never disable or change its native VLAN. Validated at runtime against discovered port count (must be 1-8). |
| `NETGEAR_NSDP_PROTECT` | empty | netgear_nsdp | Ports never changed, e.g. `3,5-7`; parsed with `portcfg.port_numbers`. |
| `NETGEAR_NSDP_APPLY` | `0` | netgear_nsdp | `0` = dry run, `1` = send writes. |

Notes: keep `NETGEAR_NSDP_PW` required even for read-only runs (consistent with `TPLINK_PW`/`NETGEAR_PW`),
or make it required only with `APPLY=1`; either way it must never be logged. Do not expose a setting for the
VLAN mode or password scheme: both are read from the switch and validated. Nothing is withholdable via
`DEVICE_FEATURES_OFF` in v1 (the backend claims no optional feature beyond the core VLAN set).

Naming reconciliation with `docs/netgear/design.md`: that document proposes an optional NSDP discovery module
`agent/netgear_nsdp.py` enabled by `NETGEAR_NSDP=1` for the GS116Ev2 HTTP backend. This design uses
`agent/netgear_nsdp.py` as the NSDP-only backend and `NETGEAR_NSDP_*` settings. If both backends are
implemented, the HTTP backend's optional discovery should either import `agent/netgear_nsdp.py`'s pure
discovery helpers or be renamed (e.g. `agent/netgear_discovery.py`) to avoid a filename/scope conflict.

Validation rules: backend choice/scope; `NETGEAR_NSDP_PORT`/`NETGEAR_NSDP_CLIENT_PORT` 1-65535;
`NETGEAR_NSDP_UPLINK` 1-48 at parse time and 1..N at runtime; `NETGEAR_NSDP_PROTECT` via
`portcfg.port_numbers`; `NETGEAR_NSDP_APPLY=1` requires `NETGEAR_NSDP_UPLINK` (already required).
`DEVICE_MAC`, `DEVICE_MODEL`, `DEVICE_SYSID`, `DEVICE_HOSTNAME` remain generic dragoman identity settings.

### 3.3 `NsdpClient`: transport, sequencing, parsing, errors

A stdlib UDP client class:

```python
class NsdpClient:
    def __init__(self, host, port=63322, client_port=63321, timeout=2.0, retries=3, password=""):
        ...
```

- **Socket:** `socket.socket(AF_INET, SOCK_DGRAM)`, **no `SO_REUSEADDR`** (on Linux two processes could otherwise bind UDP 63321 and the last one steals replies), `bind(("", client_port))` once per
  exchange (or keep one socket per backend instance; close on error). Send to `(host, port)`. Replies come
  from the switch's UDP 63322 to the client port; validate the source IP equals `host` (and optionally the
  switch MAC in the header).
- **Header builder:** version `1`; op; result 0; reserved 4 zero; host MAC (`uuid.getnode()` 6 bytes, or a
  stable locally administered MAC) at 8; switch MAC all zero (broadcast/any) or the cached discovered MAC
  at 14; reserved 2 zero; unique 16-bit sequence at 22; `b"NSDP"` at 24; reserved 4 zero. For discovery
  send to `255.255.255.255:63322` (SO_BROADCAST) or the unicast host.
- **Sequence:** start from a random non-zero value (`os.urandom(2)`), increment for every request
  (`(seq + 1) & 0xffff`, skip 0). Never reuse a sequence for a retry: a repeated sequence is dropped by the
  switch. The utility seeds from the clock and increments globally; random start avoids collisions with
  stale in-flight requests.
- **Request pacing:** only one request outstanding at a time. `TIMEOUT = 2.0` s; for **reads**, retry up
  to `RETRIES = 3` with a new sequence and a short sleep (e.g. 50-100 ms) between attempts; for **writes**,
  send once and then confirm by readback (never blindly resend a write).
- **Reply validation:** require `len(data) >= 32`, `data[24:28] == b"NSDP"`, `op == request_op + 1`,
  `seq == sent_seq`, `result` in the known codes, and `len(data[32:])` parses cleanly. On mismatch ignore
  the datagram and keep waiting until timeout.
- **Error mapping:**
  - `0x0000`: OK.
  - `0x0100`: `ValueError("protocol version not supported")`.
  - `0x0200`: `ValueError("command not supported")`.
  - `0x0300`: `ValueError(f"TLV 0x{blamed:04x} not supported by this switch")` (blamed tag is header
    bytes 4-5); do not retry the same request.
  - `0x0400`: `ValueError("TLV length error")`; `0x0500`: `ValueError("TLV value error")`.
  - `0x0700`: fatal authentication failure. Raise `PermissionError(f"{host} refused the password
    (NETGEAR_NSDP_PW)")`, set `self._auth_blocked = True`, and send **no more writes** until the agent is
    restarted (no confirmation writes, no rollback writes, no automatic drift retry). `refusals()` reports
    the block. Do not hammer (a lockout after repeated failed attempts is reported by the utility error
    list, prior-art `Error14` = 30 min).
  - Timeout: `TimeoutError` / `OSError` with host and tag list (never include the password or encoded bytes).
- **Pure TLV codec** (`build_tlv(tag, value)`, `parse_tlvs(body)`):
  - Values are big-endian. Request TLVs carry `value=b""` (length 0).
  - `parse_tlvs` returns a list of `(tag, value)` preserving duplicates and order (per-port records repeat the
    same tag, e.g. 8 x `0x0c00`).
  - Type-only zero-length parsing: stop at `0xffff`; if `tag` is in `TYPE_ONLY_WHEN_EMPTY = {0x0009,
    0x000a, 0x0010, 0x0011, 0x0012, 0x0800, 0x3c00, 0x4000, 0x4400, 0x4800, 0x8000, 0x8400, 0x8800,
    0x8c00}` and the next two bytes are not `0000` (or fewer than 2 bytes remain), consume only the 2-byte
    tag with empty value; otherwise read the u16 length. For all other tags read the u16 length and validate
    `offset + 4 + length <= len(body)` (raise `ValueError` on truncation instead of desynchronizing).
    Explicit `0000` lengths (`0x0003`, `0x0005`, `0x000e`) parse normally.
  - `xor_password(password)`: `bytes(c ^ KEY[i % 19] for i, c in enumerate(password.encode("latin-1")))`
    with `KEY = b"NtgrSmartSwitchRock"`. Raise `ValueError` for non-ASCII or `len > 19` (firmware rejects
    length `>= 20`).
- **Batching:** `read(tags)` sends one op=1 request with all requested tags (known-supported only) and
  returns the ordered `(tag, value)` list. For robustness on a slow 8051, split into at most two requests if
  needed (identity+config vs state).

### 3.4 TLV codec fixtures and quirks to encode in tests

- Header/signature/seq validation; ignored duplicate seq by a fake switch; replies with wrong seq/op ignored.
- Basic read group response (live raw hex, sanitized) -> model `GS108PEv2`, MAC, IP/mask/gw, DHCP, fw
  `1.00.12`, port count 8, max VLAN 32, bitmap.
- Type-only responses: request `[0x09,0x0a,0x10,0x11,0x12,0x0e]` -> body
  `0009000a001000110012000e0000ffff0000`; request `[0x0e,0x0a,0x0b]` -> body
  `000e0000000a000b000101ffff0000`; request `[0x01,0x0a,0x0d,0x10,0x0c00]` -> body
  `00010009475331303850457632000a000d0007312e30302e313200100c000003010001...`.
- `0x0300` with blamed tag (e.g. result `0x0300`, bytes 4-5 `0015`) raises `ValueError` naming the tag.
- `0x2800` no reply in mode 0 (timeout) -> `read_config` raises "VLAN disabled / not 802.1Q".
- Repeated tags (8 x `0x0c00`, 8 x `0x1000`, etc.) preserve order and all records.
- `xor_password("password") == bytes.fromhex("3e15140124021316")`; reject >19 chars.

### 3.5 Read path

**Identity / model guard** (first read, cached per backend instance):

- Request `[0x0001, 0x0004, 0x000d, 0x0014, 0x6000, 0x6400, 0x7400]`.
  - `model = ascii(0x0001)` must equal `GS108PEv2` (allowlist with exactly this model initially).
  - `ports = 0x6000[0]` must equal 8; `max_vlans = u16(0x6400)` must equal 32.
  - `0x0014` must equal `0x00000001` (v1 XOR). If not, raise `ValueError("unsupported password scheme
    0x...")` before any writes (reads still work).
  - `0x0004` is the switch MAC (log only / optional TOFU fingerprint in `STATE_DIR`, like the GS116Ev2
    design's `netgear-<host>.json`, mode 0600).
  - `NETGEAR_NSDP_UPLINK` and `NETGEAR_NSDP_PROTECT` must be within 1..8, else raise `ValueError`.
- If the switch returns `0x0300` for a tag (e.g., different firmware), fail closed with `ValueError`; do not
  continue with partial capabilities.

**`read_state()` -> (rows, {}, [], {})**:

- One op=1 request `[0x0c00, 0x1000]` (both always supported on this firmware).
  - `0x0c00`: 8 records `[port][speed_code][flow/link byte]`. Map speed codes: `0 -> 0` (down), `1`/`2` ->
    10, `3`/`4` -> 100, `5` -> 1000. `up = speed_code != 0`; `full_duplex = speed_code not in (1, 3)`
    (true for 1000M and unknown; half-duplex only for codes 1/3). `enable=True` always (the switch has no
    readable/writable admin state over NSDP on this firmware); `autoneg=True` (cannot be read over NSDP).
  - `0x1000`: 8 records `[port][rx u64][tx u64][crc u64][3 x u64 reserved]`. Map `rx_bytes`, `tx_bytes`,
    `rx_errors` (CRC). Do not synthesize packet/drop counters.
  - Validate exactly 8 records, port numbers 1..8 in order, contiguous. Raise `ValueError` otherwise.
- Rows built with `polled.row(i, f"Port {i}", up, speed, False, full_duplex=..., enable=True, (),
  counters)` and `is_uplink` set by `PolledBackend._read()` for `self.uplink`.
- No system uptime/LLDP/environment data is reported (`{}`, `[]`, `{}`).

**`read_config()` -> `portcfg.Config`** (`Raw` snapshot cached on `self._raw`):

1. Read `0x2000` (VLAN mode).
   - `0` -> raise `ValueError("VLAN is disabled on the switch; set it to 802.1Q Advanced mode there first
     (changing the VLAN mode resets all VLAN membership)")`.
   - `1`/`2` -> raise `ValueError("the switch is in a port-based VLAN mode; set it to 802.1Q Advanced mode
     there first")`.
   - `3` -> raise `ValueError("the switch is in 802.1Q Basic mode; set it to 802.1Q Advanced mode there
     first")` (dragoman needs tagged trunk membership; basic mode is not managed).
   - `4` -> proceed; any other value -> raise `ValueError("unknown VLAN mode")`.
2. One op=1 request `[0x2800, 0x3000, 0x6800]` (all supported in 802.1Q mode; `0x6800` is used to protect
   the IGMP snooping VLAN from deletion).
   - `0x2800`: repeated records `[vid u16][member bitmap (1 byte for 8 ports)][tagged bitmap (1 byte)]`.
     Require at least VLAN 1 present; each record length 4; `tagged` is a subset of `members`; bitmap is
     MSB-first (port 1 = `0x80`, port 2 = `0x40`, ..., port 8 = `0x01`; confirmed in firmware loop at
     `0x5909`, 7 rotates starting from `0x01`). Build `vlans[vid] = (untagged_set, tagged_set)` where
     `untagged = members - tagged`.
   - `0x3000`: repeated records `[port][pvid u16]`; 8 records, ports 1..8; each PVID must exist in
     `vlans`, else include the odd note for that port.
   - `0x6800`: 4 bytes `[enabled u16][vid u16]`; store `igmp_used_vid` when enabled (live: enabled=1,
     vid=1).
3. Build `portcfg.Config`:
   - For each port p (1..8): `native = pvids[p]`; `tagged = {vid for vid, (_, T) in vlans.items() if p in T}`;
     `odd` parts:
     - if `native not in vlans` or p not in `vlans[native][0]`: `"its PVID {native} is not an untagged VLAN
       of the port"`;
     - extra untagged VLANs `{vid for vid, (U, _) in vlans.items() if p in U and vid != native}`:
       `"also untagged in VLAN {sorted}"`;
   - `Port(enabled=True, name=None, native=raw.pvids[p], tagged=frozenset(tagged), odd="; ".join(odd))`.
   - `Config(ports, vlans=frozenset(raw.vlans))` (default `stp=True`, `priority=None`, `igmp=None`).

### 3.6 Write path: planner, TLVs, verification, rollback

**Capabilities / limits:**

```python
features = frozenset({"device-ssh", "vlan-access", "vlan-tagging"})
limits = {"max_vlan_count": 32}
```

No `stp`, `lacp`, `storm-control`, `igmp-snooping`, `loop-protection`, `jumbo`, PoE, or port-speed claim.
Never claim PoE: the hardware has PoE, but NSDP exposes nothing to read or set it.

**`fit(want, notes)`:**

- If any port has `enabled=False`: note `f"port {i}: this switch cannot disable ports over NSDP; left enabled"`
  and set `enabled=True`.
- If any port has `name`: note `f"port {i}: the switch has no port description in this API; the name is in
  UniFi only"`, set `name=None`.
- Neutralize `edge="auto"`, `guard=False`, `stp=True`, `lag=None`, `loop=False`; return
  `want._replace(priority=None, igmp=None, ports=...)`.

**`target(want)`:** `{vid: (untagged_ports, tagged_ports)}` for every VLAN in `want.vlans` plus each port's
`native`/`tagged`. Ports contribute `native` to untagged and each `tagged` vid to tagged. A controller VLAN
(`want.vlans`) with no member ports is included as `(set(), set())` and is created empty on the switch
(user decision; requires the hardware proof that `0x2800 [vid][0][0]` creates/keeps an empty VLAN). VLAN 1
is never deleted and must keep at least one member.

**`refusals(want, live)`:**

1. `self._auth_blocked` -> `"a previous NSDP authentication failure blocks writes; fix NETGEAR_NSDP_PW and
   restart the agent"`.
2. `self.auth is None` -> `"unsupported NSDP password scheme 0x%08x for model %s; writes are disabled"`.
3. `want.ports[uplink].enabled == False` -> `"port {u} is the uplink and would be disabled"` (defensive; fit
   already forces enabled on this model).
4. `want.ports[uplink].native != live.ports[uplink].native` -> `"port {u} is the uplink and its untagged
   VLAN would change from X to Y"`.
5. `portcfg.protected(want, live, self.protect, "NETGEAR_NSDP_PROTECT")`.
6. Any port with `native is None` -> `"ports {..}: this switch has no port without an untagged VLAN"`.
7. **VLAN 1 would be empty:** `1 not in target(want)` or `target(want)[1] == (set(), set())` -> `"VLAN 1
   would have no member ports; this backend never empties or deletes VLAN 1"`.
8. Peak VLAN count: `len(set(raw.vlans) | set(target(want)) | {1}) > 32` -> `"more than 32 VLANs"`.
9. IGMP-used VLAN deletion: if `raw.igmp_used_vid` is in `raw.vlans`, not in `target(want)`, and != 1 ->
   `"VLAN {vid} is enabled for IGMP Snooping and cannot be deleted"`.
10. `raw.mode != 4` -> `"the switch is not in 802.1Q Advanced VLAN mode"` (should already have raised in
    `read_config`).

**Write request layout:** every op=3 request is:

```
tag 0x000a  len=len(enc)  value = xor_password(password)
<one config TLV>
```

One config TLV per request in v1 (except possibly grouping same-tag record updates after hardware proof):

- VLAN membership create/update: TLV `0x2800`, value `[vid u16 BE][member bitmap 1 byte][tagged bitmap 1
  byte]`, where `member = U | T`, `tagged = T`, MSB-first port bits (`port 1 = 0x80`). Writing a new `vid`
  creates it. (Verify on hardware: some firmware may need a separate create step; the utility's AddVIDToVLAN
  writes `0x2800`.)
- PVID: TLV `0x3000`, value `[port u8][vid u16 BE]`.
- Delete VLAN: TLV `0x2c00`, value `[vid u16 BE]`. Only after the VLAN has no members and no PVID points to
  it; never VLAN 1.

Never send: `0x2000` (VLAN mode), `0x0010` (upgrade), `0x0013` (reboot), `0x0400` (factory reset),
`0x1400` (reset counters), `0x1800` (cable test), `0x0009` (new password), `0x0003`/`0x0005` (name),
`0x0004`, `0x0006`-`0x0008` (IP), `0x000b` (DHCP), `0x000c`/`0x000f` (images), `0x0800`, `0x0c00`, any
tag `>= 0x9400`.

**Planner phases (`moves(old, new)`):**

Notation: `old[vid] = (U_old, T_old)`, `new[vid] = (U_new, T_new)`.

1. **Widen / prepare memberships.** For each `vid` in `sorted(new)` (including VLAN 1):
   - `U1 = U_new | U_old`; `T1 = (T_new | T_old) - U1` (every current member stays a member; every future
     native VLAN is made untagged now; current untagged members are never retagged before their PVID
     moves). Never use `~` on Python sets.
   - If `vid not in old`: emit TLV `0x2800` unconditionally (creates the VLAN, including an empty VLAN).
   - Else if `(U1, T1) != old[vid]`: emit TLV `0x2800` with the widened sets.
2. **Move PVIDs.** For each port p where `new_pvid[p] != old_pvid[p]`, emit TLV `0x3000` `[p][new_pvid]`.
   Only after phase 1 made p an untagged member of its new native VLAN.
3. **Narrow / finalize memberships.** For each `vid` in `sorted(set(old) | set(new))`:
   - If `vid` is in `new` and current interim memberships differ from `new[vid]`, emit TLV `0x2800` with
     the final sets (removes old memberships, retags old-untagged -> new-tagged now that PVIDs moved).
   - If `vid` is not in `new` and `vid != 1`: emit TLV `0x2800` with `[vid][0x00][0x00]` to empty it
     (delete may require an empty VLAN), then in phase 4 delete it.
   - Never emit a VLAN 1 update that leaves VLAN 1 with no members; refusals already stop such a config.
4. **Delete obsolete VLANs.** For each `vid` in `sorted(set(old) - set(new))` where `vid != 1`, emit TLV
   `0x2c00` `[vid]`.

Log every TLV operation with its non-secret fields (`op`, `tag`, `vid`, `member`, `tagged`, `port`,
`pvid`). Never log the password or encoded credential.

**`push(want, live)`:**

1. If `refused(want, live)` is non-empty: log and return `False` without sending anything.
2. Snapshot the current raw state (`before = self._raw`, fresh from the preceding `read_config`) and compute
   operations from it and `target(want)`. Confirmation reads must not overwrite `before`.
3. Send operations in order, one op=3 per request, each with the credential TLV first.
   - On an authentication failure (`0x0700`): set `self._auth_blocked = True`, log, and stop immediately:
     no confirmation writes, no rollback writes, no further requests. Return `None` if an earlier write was
     accepted, else `False`. Further pushes are refused until the agent restarts.
   - On any other timeout or non-zero result: stop sending, go to confirmation.
4. **Confirm with a fresh exchange** (new sequence number, fresh `read_config()`); poll every 2 s for up to
   `CONFIRM = 20` s until `portcfg.diff(want, self.read_config())` is empty. Only then return `True`.
5. If confirmation fails/times out: re-read the current raw state and roll back by planning from it to
   `before` (same planner), send those operations; confirm again. If rollback is confirmed, log and return
   `False`. If rollback cannot be confirmed, log a clear warning and return `None`. Never report success
   without a fresh readback.
6. No save step: the firmware's config section hooks (`0xCC78` -> config section apply, e.g. `vlan`, `pvid`)
   are assumed to persist writes to flash immediately. Confirm with a reboot test; if not persisted, add a
   save mechanism only after finding a supported one (none is known in NSDP).

**First push / drift / seeding:** inherited from `PolledBackend`. On a fresh state dir the first differing
config is held and logged; `seed.py` can write the switch's live port state into the controller when
`CONTROLLER_URL` is set. On the live unit, mode 0 causes `read_config()` to raise until the operator enables
802.1Q Advanced mode, so no write path is reachable by accident.

## 4. Mapping table (UniFi <-> GS108PEv2)

| UniFi / dragoman concept | GS108PEv2 NSDP representation | v1 behavior |
|---|---|---|
| Port link / speed | `0x0c00` records `[port][speed code][flow/link byte]`, one op=1 read | Read only; speed codes 0/1-2/3-4/5 -> 0/10/100/1000 Mbps; up = nonzero |
| Port counters | `0x1000` records `[port][rx u64][tx u64][crc u64][reserved]` | `rx_bytes`, `tx_bytes`, `rx_errors`; no packet/drop counters |
| Port enabled / speed / autoneg / flow | Not writable over NSDP in V1.00.12 (`0x0800`, `0x0c00` have no write handler; `0x9400` rejected `0x0300`) | Not translated; `fit()` forces `enabled=True` and notes; `autoneg=True`, full duplex from speed code. (The generic NSDP design adds GS116Ev2, where `0x9400` read/write port admin is supported; GS108PEv2 remains unsupported.) |
| Port native VLAN | PVID via TLV `0x3000` `[port][vid u16]` | Read/write (802.1Q mode 4 only); widen membership before PVID change |
| Port tagged VLANs | TLV `0x2800` `[vid][member bitmap][tagged bitmap]` | Read/write; extra untagged memberships go to `odd` |
| VLAN exists / add / delete | `0x2800` records; create by writing `0x2800`; delete via `0x2c00` `[vid]` | Read/write, max 32, never delete VLAN 1, never delete IGMP-used VLAN |
| VLAN mode | `0x2000` (0 off, 1/2 port-based, 3/4 802.1Q basic/advanced) | Requires mode 4 (Advanced 802.1Q); **never writes 0x2000** (a mode change resets membership) |
| VLAN engine capacity | `0x6400` = `0x0020` = 32 | `limits["max_vlan_count"] = 32` |
| Capability bitmap | `0x7400` 8 bytes | Decoded in analysis; used as documentation/self-check, not to enable unsafe features |
| Port name | No port-description TLV (bitmap bit 44 unset; write dispatch has no 0xb000) | `fit()` leaves UniFi name only; row `Port N` |
| STP / edge / BPDU guard / priority | Not supported | `fit()` neutralizes; not claimed |
| LAG | Not supported on GS108PEv2 (bitmap bit 34 unset; `0x8800`/`0x8c00` empty) | Not claimed; the generic design refuses writes when an enabled LAG is found on GS116Ev2 |
| IGMP snooping | `0x6800` `[enabled u16][vid u16]`, `0x6c00`, `0x7000` | Not managed; IGMP-used VLAN protected from deletion |
| QoS / rate / storm / mirror / loop detection | Separate TLVs (`0x3400`, `0x3800`, `0x4c00`, `0x5000`, `0x5400`, `0x5800`, `0x5c00`, `0x9000`) | Not managed; left alone |
| PoE | Fixed hardware (ports 1-4, 802.3af, 45 W, fixed priority 1>2>3>4); no NSDP TLVs | Not read/claimed |
| MAC table / LLDP / uptime / environment | Not exposed over NSDP | Not reported |
| Password / auth | `0x0014` flags; XOR key `NtgrSmartSwitchRock`; TLV `0x000a` first in every write | Used internally; never logged |

## 5. Safety, failure modes, and operational requirements

### 5.1 NSDP security caveats and exposure model

The full model is in the generic design (`docs/netgear/nsdp-design.md`, §4). For the GS108PEv2 specifically:

- **NSDP is plaintext UDP with unauthenticated reads.** There is no web UI / TCP service; UDP 63322 is the
  whole management surface. Any host on any switch port can read, without a password: model, MAC,
  IP/mask/gateway, DHCP mode, firmware versions, name, capability bitmap, serial (`0x7800`), link/speed,
  six counters per port, VLAN engine mode, PVIDs, QoS, rate, storm, mirror, IGMP, loop detection and
  cable-test result TLVs. The 802.1Q member/tagged tables are readable once VLAN mode is set to 802.1Q
  (silent in the default mode 0). There is **no LAG and no power-saving TLV** on this model. That is a full
  reconnaissance snapshot.
- **Writes use a weak credential.** Every write request carries TLV `0x000a` = admin password XOR the fixed
  public 19-byte key `NtgrSmartSwitchRock`. Anyone capturing one write on the network recovers the password.
  802.1Q VLAN writes use `0x2800`, `0x2c00`, `0x3000`. **The write-path auth enforcement of V1.00.12 was not
  proven on hardware**; do not rely on the password as a write barrier.
- **Management-VLAN mitigation (still required, but narrower than assumed):** put the switch's management
  address on a dedicated management VLAN with only trusted management hosts (the dragoman container host
  and admin workstation), no untrusted ports; block UDP 63322 at L3 gateways/firewalls except from the
  agent; change the default password (`password`) to a strong, non-reused one. This keeps the agent's
  credential-bearing NSDP write traffic and other management traffic inside the trusted VLAN and prevents
  casual sniffing by hosts in other VLANs.
- **Confirmed on hardware (2026-12-24, user test on the GS116Ev2 at 192.0.2.3 with Plus Utility enabled,
  using libnsdp `nsdp_client` from a non-management VLAN):** **the switch does not enforce VLAN boundaries
  for NSDP.** A host on a port outside the management VLAN can discover the switch and read its TLVs.
  Therefore any device connected to any switch port can read the full unauthenticated TLV set (not merely
  "basic information"), regardless of management-VLAN access. Neither firmware has a source/VLAN check in
  its NSDP dispatcher, so treat the GS108PEv2 as affected too.
- **Writes:** if an attacker possesses the admin password, they can write from any port as well. The
  GS108PEv2 NSDP handler has no source-IP/VLAN check and authenticates each write request with the XORed
  password TLV `0x000a`; a non-management-VLAN write was not sent (read-only policy), but it is the expected
  behavior. The default password is `password` — change it.
- **Even basic discovery data** (model, MAC, IP, firmware, name, serial) is sensitive for recon; full reads
  add VLAN topology, PVIDs, counters and configuration details. If an untrusted client shares the management
  VLAN, it can also sniff credential TLVs and inject requests.
- **Container deployment:** run the agent container on a host with a management-VLAN interface; NSDP is
  layer-2 only (no router). Recommended: macvlan/ipvlan on the management VLAN (broadcast-capable) or
  `network_mode: host` on Linux; bridge networking with `-p <host-ip>:63321:63321/udp` works for unicast to
  `NETGEAR_NSDP_HOST` only (broadcast discovery does not leave the Docker bridge). One agent per UDP 63321
  per host/namespace; no extra capabilities needed. Full checklist and compose example: `docs/netgear/nsdp-design.md`, §4.5.

### 5.2 Safety and failure modes

- **Management path is the only path.** The live unit has only port 8 linked. If a push changes the uplink's
  PVID/VLAN or VLAN mode, the agent can cut itself off. Protect the uplink's native VLAN and link; recommend
  `NETGEAR_NSDP_PROTECT` for the uplink and any trunk ports. `0x2000` is never written.
- **VLAN mode prerequisite.** The operator must set the switch to 802.1Q Advanced mode with the ProSAFE Plus
  Utility before using the backend for VLANs. Live mode 0 means `read_config()` refuses, so no writes happen
  until the operator does this. Document that changing VLAN mode resets VLAN membership on the switch.
- **Silent write ignores.** The firmware silently ignores writes to unhandled TLV groups (result `0x0000`).
  Only send the TLVs listed in §3.6 and always confirm by fresh readback; treat non-convergence as a
  failed push and roll back.
- **Sequence and pacing.** Unique sequence per request; sequential requests only; short timeouts/retries for
  reads, no blind retry for writes; respect the 8051's drop behavior.
- **Password failure lockout.** `0x0700`, `0x0d00` and `0x0e00` are fatal: the backend blocks all further writes
  until restart; never retry automatically (a potential 30-minute lockout after repeated failures).
- **Odd states.** Extra untagged VLAN membership is represented in `Port.odd`; the first push is held and
  logged until controller config matches the switch. Ports that cannot be expressed by UniFi are not
  silently dropped.
- **VLAN 1 / IGMP VLAN.** VLAN 1 is never deleted. The VLAN used by IGMP snooping (`0x6800` VID) is never
  deleted. Refusals happen before any write.
- **No PoE / STP / LAG / speed claims.** The backend does not touch or claim those settings.
- **State directory TOFU (optional).** Store `{model, mac, firmware}` in `STATE_DIR` on first read and
  compare later; mismatch raises an `OSError` until the operator removes the file. This catches accidental IP
  reuse (there is no TLS/SSH identity to pin).

## 6. Testing strategy

### 6.1 Unit tests without hardware

- Pure codec tests: header pack/unpack; TLV build/parse; type-only zero-length rule with the exact live
  bodies from §3.4; explicit `0000` lengths; duplicate tags; truncated bodies raise; unknown result codes.
- Password tests: `xor_password` test vector `"password" -> 3e15140124021316`; length limit; non-ASCII
  rejection; wrong-password `0x0700` -> `PermissionError` + cooldown.
- Fixture-driven decode tests from `work/gs108/live/tlv_scan.json` / `live_snapshot.json` with the MAC /
  serial sanitized: identity, bitmap decode, per-port link/stats, VLAN PVID, VLAN mode checks.
- Planner tests (pure): widen -> PVID -> narrow -> delete order; old native VLAN is never removed or retagged
  before its port's PVID moves; new native VLAN is untagged member before its PVID moves; VLAN 1 never
  deleted; peak > 32 refusal; uplink native/disable refusals; protected port refusal; no-native refusal;
  IGMP-used VLAN delete refusal; mode != 4 raises.
- Fake NSDP responder (`socket` on loopback, configurable ports): state machine for a virtual 8-port switch
  with 32 VLANs; asserts request pacing, unique sequence numbers, credential TLV first and XOR-encoded,
  readback, rollback, silent-drop-on-duplicate-sequence, `0x0300` blamed-tag behavior, `0x2800` silence in
  mode 0.
- Settings/adopt tests: `tests/test_settings.py` choice list, env table, `tests/test_adopt_guard.py`.

### 6.2 Hardware validation plan (ordered, lab switch only)

Hardware validation included **full lab write testing** on both lab switches (enable 802.1Q Advanced on the GS108PEv2
via the Windows utility, disposable-VLAN/PVID writes, one wrong-password test, reboot-persistence tests).
The combined gate list for both models is in `docs/netgear/nsdp-design.md` §5.2. GS108PEv2-specific items:

1. **Read-only run** (`NETGEAR_NSDP_APPLY=0`, read-only backend probe): verify identity guard, port table,
   counters, mode-0 refusal; confirm no writes. (Already done manually by the live probes; repeat through the
   backend.)
2. **Dry run**: create controller config, confirm first-push hold and refusal on mode 0; enable 802.1Q
   Advanced mode manually on the switch via the Windows ProSAFE Plus Utility (operator action; resets
   membership, confirm management survives) and re-read (`0x2800` must now answer with 4-byte records).
3. **Disposable VLAN test**: attach a second client on an unused port (the live unit has only port 8 linked),
   create VLAN 123 with that port untagged, change PVID, read back, narrow, empty and delete VLAN. Verify that
   `0x2800 [vid][0][0]` creates and retains an empty VLAN (needed for unreferenced controller VLANs). Capture
   the NSDP exchange (Wireshark on UDP 63321/63322) and compare with the utility's own writes if possible.
4. **Wrong password test**: one attempt only; verify `0x0700` and no config change (and that writes are
   blocked until restart).
5. **Reboot persistence test**: reboot the switch (via utility/button) and re-read: determine whether writes
   persist immediately. Never reboot via NSDP from the backend.
6. **Rollback/failure test**: inject a failure mid-plan on a harmless VLAN/port; confirm rollback and logs.
7. Only after that consider optional capabilities (IGMP/QoS/mirroring/storm/rate/loop detection) with
   separate proof and docs.

## 7. Implementation phases

| Phase | Deliverable | Gate |
|---|---|---|
| 0 | This design doc + consolidated analysis + sanitized NSDP fixtures from live captures | Docs reviewed; fixtures captured |
| 1 | Pure NSDP codec + `NsdpClient` + fake UDP responder tests; `read_state()`/`read_config()` | Read-only run against the lab switch parses identity/ports/config; no writes |
| 2 | `NetgearNsdpBackend` skeleton, settings/registration, dry-run reconciliation, first-push hold, mode-0 refusal | Runs read-only/dry-run against the lab switch; no op=3 requests |
| 3 | Planner + write path + confirmation + rollback with fake-server tests | Fake-server tests pass; every refusal/order case covered |
| 4 | Hardware writes (`NETGEAR_NSDP_APPLY=1`) on disposable VLAN/port; persistence/reboot test; docs (`docs/netgear-nsdp.md`, `examples/netgear_nsdp.env`); env table regeneration | Writes and rollback proven on the lab unit; "Proven, and not" recorded |
| 5 (optional) | Shared NSDP client module for the GS116Ev2 HTTP backend's optional discovery; TOFU fingerprint | NSDP discovery only; no writes |

## 8. Open questions to resolve on hardware

1. **Write persistence:** Are NSDP writes committed to flash immediately via the config section hooks
   (`0xCC78` -> FMv2), or is a save step required? Does a reboot keep them?
2. **Exact password handling (narrowed):** The utility XORs exactly `strlen(password)` bytes with the
   repeating 19-byte key (no trailing NUL); the firmware copies the key NUL-terminated (20 bytes), which
   is equivalent for passwords up to 19 characters. Verify on hardware with a 19-character password and
   confirm the wrong-password result (`0x0700`). One wrong-password attempt only.
3. **802.1Q VLAN creation/update semantics:** Does writing `0x2800` with a new VID create the VLAN, and
   does `[vid][0][0]` create/keep an empty VLAN and clear members before `0x2c00` deletion? Verify on the
   disposable VLAN (the user chose to create unreferenced controller VLANs empty).
4. **VLAN mode enablement:** Confirm the utility's Advanced 802.1Q mode is `0x2000 = 4` (and whether basic
   is 3) on this exact firmware, and that switching mode from 0 resets membership. We will never write
   `0x2000`.
5. **Port admin possibility:** Confirm on hardware/utility that port speed/disable really cannot be set on
   GS108PEv2 (static analysis says no write handler for `0x0800`/`0x0c00` and `>=0x9400` rejected). If a
   future firmware adds it, add it only after proof.
6. **0x2400 port-based table:** Why 9 records (VLANs 1-9) on read; harmless for 802.1Q mode but document.
7. **0x7800 blob:** Confirm the serial number interpretation (`[01] + ASCII "TESTSERIAL001" + 7 trailing
   bytes`); do not use for identity guard in v1 (use model/MAC/firmware).
8. **0x0014 other values:** If a different firmware reports bit 3/bit 4 password schemes, the backend must
   refuse writes with a clear error (no hash implementation in this firmware).
9. **Cable-test/IGMP/QoS control**: out of scope; future separate designs.

## 9. Sources and credits

All external knowledge used in this design is credited here. No third-party source code is copied into
dragoman; prior-art projects were read for protocol documentation and comparison only. Web pages and
firmware samples were fetched in December 2026 and saved under `work/gs108/priorart/`.

### 9.1 Internal evidence from this project (primary evidence)

- Consolidated analysis: `work/gs108/ANALYSIS_GS108PEV2.md`; shared notes `work/gs108/NOTES.md`.
- Live GS108PEv2 V1.00.12 captures and reports: `work/gs108/live/REPORT.md`, `EXTRA_PROBES.md`,
  `live_snapshot.json`, `tlv_scan.json`, `tlv_scan2.json`, `compare_models.txt`, `portscan_full.txt`,
  `nsdp_probe_extra_gs108pev2.txt`; scripts `nsdp_probe_gs108.py`, `nsdp_variants.py`, `nsdp_seq.py`,
  `nsdp_raw.py`, `nsdp_single_raw.py`, `nsdp_scan_tlvs.py`, `nsdp_scan_tlvs2.py`, `discovery_probe.py`,
  `discovery_bcast.py`, `read_batch.py`, `read_empty_batch.py`, `read_counters.py`, `build_snapshot.py`,
  `decode_bitmap.py`, `compare_models.py`, `nsdp_probe_extra.py`, `portscan.py`.
- Live GS116Ev2 V2.6.0.50 inventory (Plus Utility enabled): `work/live/NSDP_FULL_INVENTORY.md`,
  `nsdp_inventory_raw.json`, `nsdp_inventory_console.txt`, `nsdp_decoded.txt`, `nsdp_inventory.py`,
  `decode_nsdp.py`, `nsdp_probe.py`; extra probes in `work/gs108/live/nsdp_probe_extra_gs116ev2.txt`;
  configuration backup cross-check in `work/live/CONFIG_FILE_ANALYSIS.md` (`GS116Ev2.cfg`).
- GS108PEv2 firmware analysis: `work/gs108/fw_structure/REPORT.md` (+ `dis51.py`, `fw_summary.py`,
  `artifacts/`); `work/gs108/protocol/REPORT.md` (+ `dis8051.py`, `fwdis.py`, `cfg_all.py`,
  `xdata_init.py`); `work/gs108/priorart/REPORT.md`.
- GS116Ev2 firmware NSDP/auth analysis: `work/gs108/gs116ev2_fw/REPORT.md`, `nsdp_auth_ref.py`,
  `verify_auth_formula.py`, `symbolic_token.py`, `map_handler_names.py`, `tlv_table.txt`.
- ProSAFE Plus Utility 2.7.8 static analysis: `work/gs108/utility/REPORT.md`, `tlv_table.txt`,
  `capability_bits.txt`, `models_supported.txt`, `uapi_operations.txt`, `errorcodes.txt`;
  auth recovery in `work/gs108/utility_hash/REPORT.md`, `auth_ref.py`, `test_vectors.py`, `emu_verify.py`.
- User hardware test (2026-12-24): `libnsdp` `nsdp_client` on a Linux host on a non-management VLAN
  against the GS116Ev2 at `192.0.2.3` with Plus Utility enabled (discovery + TLV reads succeeded) — primary
  evidence that NSDP is not VLAN-isolated. `libnsdp`: https://github.com/AlbanBedel/libnsdp
- Independent critical review of this design: `work/gs108/review/REPORT.md`.
- Earlier dragoman design/analysis documents: `docs/netgear/design.md` (GS116Ev2 HTTP),
  `docs/netgear/nsdp-design.md` (generic NSDP), `docs/netgear/firmware-api-design.md`, `work/ANALYSIS.md`.
- dragoman code and conventions: `agent/polled.py`, `agent/tplink.py`, `agent/portcfg.py`,
  `agent/capabilities.py`, `agent/settings.py`, `agent/dragoman.py`, `docs/tplink.md`,
  `docs/backends.md`, `docs/deploy.md`.

### 9.2 Vendor firmware, utility and documentation

- NETGEAR GS108PEv2 firmware **V1.00.12** (local `GS108PEV2_V1.00.12.bin`, release notes; KB
  https://kb.netgear.com/23768/GS108PEv2-Firmware-Version-1-00-12 , also
  https://kb.netgear.com/20015/GS108PEv2-Firmware-Version-1-00-06 and
  https://kb.netgear.com/23573/GS108PEv2-Firmware-Version-1-00-11).
- NETGEAR GS116Ev2/JGS516PE firmware **V2.6.0.50** (local `work/unpacked/inner.bin`; `work/ANALYSIS.md`;
  Netgear KB https://kb.netgear.com/000066399/JGS516PE-GS116Ev2-Firmware-Version-2-6-0-50).
- NETGEAR **ProSAFE Plus Utility 2.7.8** installed at `C:\Program Files (x86)\NETGEAR\ProSAFE Plus Utility\`
  (`NsdpManager.exe`, `NetGear.swf`, `UAPI.wsdl`, `ErrorCodeDesc.xml`, `en.ini`, etc.).
- ProSAFE Plus Configuration Utility User Manual:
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

### 9.3 Protocol, security research and technical references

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
- mandie.net, "Deploying deskphones for Lync: you want this switch?" (2014 GS108PEv2 V1.00.12 inspection; no
  web interface/hard-coded web credentials):
  https://mandie.net/2014/09/09/deploying-deskphones-for-lync-you-want-this-switch/
- Full Disclosure, "Netgear GS105Ev2 multiple vulnerabilities" (Benedikt Westermann, 2016):
  https://seclists.org/fulldisclosure/2016/Jan/77
- Netgear CVE references mentioned in prior art: CVE-2017-18862, CVE-2019-20699.

### 9.4 Open-source prior art (read for protocol documentation/comparison)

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
- Netquor/netgear — https://github.com/Netquor/netgear (`go/docs/nsdp.md`,
  `research/plus-ui/plus-utility-notes.md`)
- mithro/python-netgear-switch-library — https://github.com/mithro/python-netgear-switch-library
- Alkorin/ngadmin — https://github.com/Alkorin/ngadmin
- nccgroup/nsdp-discover — https://github.com/nccgroup/nsdp-discover
- kamiraux/wireshark-nsdp — https://github.com/kamiraux/wireshark-nsdp ;
  kvishnivetsky/wireshark-dissector-nsdp; ProSafeLinux `wireshark/nsdp.lua`
- AlbanBedel/libnsdp — https://github.com/AlbanBedel/libnsdp
- bengal/nsdpc — https://github.com/bengal/nsdpc
- jue89/node-netgear-nsdp — https://github.com/jue89/node-netgear-nsdp
- hdecarne-github/nsdp-telegraf-plugin — https://github.com/hdecarne-github/nsdp-telegraf-plugin
- foxey/py-netgear-plus — https://github.com/foxey/py-netgear-plus ; ckarrie/ha-netgear-plus;
  jfrancis42/netgear-tool — https://github.com/jfrancis42/netgear-tool ;
  brianegge/homeassistant-netgear-poe — https://github.com/brianegge/homeassistant-netgear-poe
- cprima-homelab/netgear-switch-inventory — https://github.com/cprima-homelab/netgear-switch-inventory
- PotatoMania/prosafe-vlan-manager — https://github.com/PotatoMania/prosafe-vlan-manager
- LinNetx (SourceForge) — historical NSDP utility cited by prior art.
