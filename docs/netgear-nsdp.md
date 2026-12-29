# Netgear ProSAFE Plus NSDP backend

> **A starting point.** It speaks Netgear's NSDP over UDP to ProSAFE Plus models: **GS108PEv2**
> (8 ports, 32 VLANs, XOR v1 password), **GS116Ev2** (16 ports, 100 VLANs, auth v2), and **JGS516PE**
> (expected to be firmware-identical to GS116Ev2, but untested on that model). On patched
> GS116Ev2/JGS516PE firmware the optional TLV `0x0015` (FDB) works, and `0xB000` (port names)
> works read-only on `2.6.0.50p3` and read/write on active-bank `2.6.0.50p4` and later `pNN`;
> stock firmware has neither and `p2` adds only `0x0015`. Start in dry run
> (`NETGEAR_NSDP_APPLY=0`) and read the log before letting it change anything.

`DEVICE_BACKEND=netgear_nsdp` puts a Netgear ProSAFE Plus switch behind the controller. It has no API, SNMP or
command line on the GS108PEv2; NSDP is its management protocol on these models. Other models get a read-only
fallback: identity and port state are shown, but `read_config()` and writes are refused.

**Model compatibility:** GS116Ev2 is the hardware-tested 16-port model. Netgear distributes one
`JGS516PE_GS116Ev2` firmware image, and JGS516PE is the PoE sibling sharing that image and the same NSDP
profile (16 ports, 100 VLANs, auth-v2, Plus Utility gate, FDB TLV). The backend accepts the NSDP model string
`JGS516PE` with the same profile, but **support for JGS516PE is untested on JGS516PE hardware** and should be
validated there before relying on it. On that shared image, patched `2.6.0.50p3` firmware exposes read-only
port-name TLV `0xB000`, and patched `2.6.0.50p4` and later `pNN` add a write handler for it; writes require
that p4+ image to be the active bank and auth-v2. Stock and `2.6.0.50p2` firmware answer `0xB000` with
`0x0300`.

## Models and profiles

| Model | Ports | Max VLANs | NSDP password | Plus Utility gate | Port admin (`0x9400`) | LAG state (`0x8800`) | FDB TLV `0x0015` | Port names (`0xB000`) |
|---|---:|---:|---|---|---|---|---|---|
| GS108PEv2 | 8 | 32 | XOR v1 (`0x0014 = 0x01`) | no | no | no | never queried | never queried |
| GS116Ev2 | 16 | 100 | auth-v2 (`0x0014 = 0x11`) | yes | yes | yes | optional patched firmware | optional patched firmware (`2.6.0.50p3` read-only; active-bank `p4+` read/write) |
| JGS516PE | 16 | 100 | auth-v2 (same firmware) | yes | yes | yes | optional patched firmware; **untested hardware** | optional patched firmware (`2.6.0.50p3` read-only; active-bank `p4+` read/write); **untested hardware** |

The NSDP model string (`0x0001`) must match one of these profiles. Unknown models get
the read-only fallback. The GS108PEv2 has no web UI, API, SNMP or command line;
the NSDP protocol is the only management surface used on these switches.

## NSDP protocol notes

- Transport: UDP from the switch on port `63322`; the host binds source port
  `63321`. The tested models answer only requests whose UDP source port is
  `63321` (hardware-tested), so one agent per host/network namespace can run.
- Header: 32 bytes big-endian, version `1`, `op` `1` read request / `2` read
  reply / `3` write request / `4` write reply, `u16` result code, `u16` blamed
  TLV, host/switch MACs, `u16` sequence, signature `NSDP`. Sequence numbers must
  increase; repeated sequence numbers are ignored by the switch.
- TLVs: `u16 type`, `u16 length`, `value`; terminator `ffff 0000`. Reads used by
  the backend include `0x0001` model, `0x0004` MAC, `0x000c`-`0x000f` image
  versions/active image, `0x0014` auth flags, `0x0017` auth-v2 salt, `0x0c00`
  link/speed, `0x1000` counters, `0x2000` VLAN mode, `0x2800` VLAN membership,
  `0x3000` PVIDs, `0x6000` port count, `0x6400` max VLANs, `0x6800` IGMP,
  `0x7400` supported-TLV bitmap, `0x8800` LAGs, `0x9400` port admin, `0xf800`
  Plus Utility state, and on patched firmware `0x0015` FDB and `0xB000` port names
  (`0xB000` is also writable on active-bank `p4+` firmware).
- GS108PEv2 type-only quirk: empty values for tags `0x0009`, `0x000a`,
  `0x0010`, `0x0011`, `0x0012`, `0x0800`, `0x3c00`, `0x4000`, `0x4400`,
  `0x4800`, `0x8000`, `0x8400`, `0x8800`, `0x8c00` are emitted as a bare
  2-byte tag with no length field. `parse_tlvs()` handles this when the profile
  sets `type_only_empty_tags`. GS116Ev2/JGS516PE use ordinary zero-length TLVs.
- Read batches must contain only tags supported by the detected model: one
  unsupported tag fails the whole request with `0x0300`. The `0x7400` bitmap is
  diagnostic and is never used as a write-security gate.
- Port-name bulk read (patched GS116Ev2/JGS516PE `2.6.0.50p3+`): a separate
  `READ_REQUEST` carries TLV `0xB000` with a zero-length value. The reply has one
  `0xB000` TLV per port (16 on GS116Ev2/JGS516PE); each value is `u8 port` (1..16)
  followed by the description bytes with no NUL terminator, keyed by that port byte
  rather than response order. Empty descriptions are the 1-byte value `[port]`; the
  maximum value is 64 bytes (1 port byte + 63 description bytes). A single-port read
  (not needed by this backend) would use a 1-byte value `[port]`. The backend always
  sends the bulk probe as its own unauthenticated request — never in the
  `[0x0c00, 0x1000, 0x9400]` batch, because one unsupported tag fails a batch and the
  full reply would exceed the firmware's 1472-byte response cap. Stock/p2 firmware
  and GS108PEv2 have no `0xB000`: result `0x0300` blames `0xb000`, is logged once per
  agent run, rows fall back to `Port N`, and the probe is not sent again until
  restart. Any other failure (for example `0x0200`, malformed/incomplete reply,
  decode error or timeout) in `read_state()` is transient: the last complete display
  snapshot is kept and retried on later polls, with one log line per distinct message.
  Descriptions are decoded as UTF-8 with replacement, truncated at the first NUL,
  stripped of non-printable characters and trimmed; empty descriptions fall back to
  `Port N`. The display snapshot is reported in `port_table[].name` (for example
  `uplink` or `office-ap`). It is kept separate from the raw snapshot used for
  writes: on active-bank `p4+` firmware with auth-v2, `read_config()` queries a fresh
  complete `0xB000` snapshot every time (propagating failures rather than reusing a
  stale label) and compares writable names as config.
- Port-name write (active-bank patched GS116Ev2/JGS516PE `2.6.0.50p4+` only, with
  auth-v2): an `op=3` `WRITE_REQUEST` carries the auth-v2 token TLV `0x001a` first,
  read from a fresh `0x0017` salt, then TLV `0xB000` with value `[port][description]`.
  The description is 0..63 printable ASCII bytes (`0x20..0x7e`), no NUL, and the
  total value is 1..64 bytes; a 1-byte value `[port]` clears the description. The
  firmware persists the change and answers `0x0400` for a length error, `0x0500`
  for a bad port/value, and `0x0300` or `0x0200` when the write is unavailable.
  `0x0300` (or `0x0200`) blaming `0xb000` on a SET disables further name writes
  until restart and is logged once. Write support requires the selected active bank
  (`0x000f` = `0x01` or `0x02`, matching `0x000d`/`0x000e` present and ASCII) to be
  `2.6.0.50p4` or later `pNN`; stock `2.6.0.50`, `p2`, `p3` (which only reads
  `0xB000`), GS108PEv2, unknown models and non-auth-v2 schemes never write names.
  Firmware is identified once per agent run: restart the agent after changing the
  active firmware bank.
- Passwords: GS108PEv2 uses legacy XOR v1 (`0x000a`, key `NtgrSmartSwitchRock`);
  GS116Ev2/JGS516PE use auth-v2: read a fresh 4-byte salt (`0x0017`), then put
  the 8-byte token (`0x001a`) first in every write request. The firmware caches
  the expected token of the most recent `0x0017` read. Three wrong tokens start
  a lockout timer.
- Important result codes: `0x0300` TLV not supported; `0x0400`/`0x0500`
  length/value error; `0x0600` write without leading `0x001a`; `0x0700`
  password mismatch (GS108PEv2); `0x0d00` wrong auth-v2 token; `0x0e00` auth
  lockout; `0x0f00` Plus Utility disabled / non-discovery reads blocked.
- Every write is confirmed by a fresh readback, including the exact VLAN set
  (so an obsolete empty VLAN the switch failed to delete is not reported as
  success), and rolled back to the previous raw state on mismatch. There is no
  save step: writes persist immediately.
- Writing is deliberately limited: the backend only writes
  `0x2800` (VLAN membership/create), `0x2c00` (delete VLAN), `0x3000` (PVID),
  `0x9400` (port admin on GS116Ev2/JGS516PE) and, on active-bank patched `p4+`
  GS116Ev2/JGS516PE, `0xB000` (port name). It never sends VLAN mode,
  reboot, factory reset, firmware upgrade, password, IP/DHCP, speed/duplex or
  arbitrary register writes.

## Optional firmware patch for MAC-table and port-name support

Stock firmware of these models does not expose the FDB/MAC table or port names on any network surface.
The separate repository
[zerog2k/gs116ev2-fdb-patch](https://github.com/zerog2k/gs116ev2-fdb-patch)
contains optional firmware-patching tooling for the shared
`JGS516PE_GS116Ev2` V2.6.0.50 image. It adds a read-only NSDP TLV `0x0015`
that pages out raw FDB entries as compact records (`iftype`, `ifid`, `vid`,
`mac[6]`), authenticated with a fresh auth-v2 token per page. Its
`2.6.0.50p2`, `2.6.0.50p3` and `2.6.0.50p4` patched images are MIT-licensed tooling; they do **not**
include or redistribute Netgear firmware and require the user to download the official Netgear image
locally. The `2.6.0.50p3` image adds a read-only NSDP TLV `0xB000` for port names; `2.6.0.50p4`
and later `pNN` add its write handler. The backend queries `0x0015` and `0xB000` only on
GS116Ev2/JGS516PE. On stock firmware `0x0015` and `0xB000` answer TLV unsupported (`0x0300`); on
`p2` firmware `0x0015` works while `0xB000` answers `0x0300`. An unsupported tag is logged once per
agent run, remembered, and not asked again until restart, leaving `mac_table` empty (stock) and
port rows using `Port N` (stock/p2) without failing the inform. If a supported FDB read later fails
(for example an authentication failure), the last good table is kept for up to 180 seconds of
failed reads and then cleared with a log line. If a supported port-name read later fails transiently
in `read_state()`, the last complete display snapshot is kept and retried on later polls; a
malformed or incomplete reply is never used to update it. Port-name writes are only attempted when
the active firmware bank (not merely the fallback version reported at startup) is a patched
`2.6.0.50p4+` image and auth-v2 is available; `p3` remains read-only and stock/p2 cannot write
names. If a SET of `0xB000` answers `0x0300` or `0x0200` blaming `0xB000`, the backend logs it once,
disables name writes for the rest of the run, and strips controller names with a note. The active
bank and firmware are read once per agent run, so restart the agent after changing firmware
images. JGS516PE is expected to be firmware-identical but is **untested on JGS516PE hardware**.

## Preparing the switch

All three models must be in **802.1Q Advanced VLAN mode (mode 4, TLV `0x2000`)** before dragoman will read or
change VLANs. The backend requires mode 4, refuses other modes (`0` disabled, `1`/`2` port-based, `3` 802.1Q
Basic), and never writes the VLAN mode because changing it resets all VLAN membership on these switches.

- **GS108PEv2:** the stock mode is `0` (VLAN disabled), and it has no web UI. Set its VLAN mode to **802.1Q
  Advanced** (mode 4) with the Windows ProSAFE Plus Utility (or another NSDP tool) before starting the agent.
  The GS108PEv2 has no Plus Utility setting/gate; NSDP reads always work.
- **GS116Ev2 / JGS516PE:** in the switch's web UI set **Switch Management Mode** to **“Web browser and Plus Utility”**
  (not “Web browser only”). The backend checks this and refuses with an enable-Plus-Utility error when NSDP
  management is disabled. Also set its VLAN mode to **802.1Q Advanced** (mode 4). You do not need to keep the
  Windows ProSAFE Plus Utility running — the switch setting alone enables NSDP management — and must not run
  the Windows utility on the same host/namespace as the agent because it binds UDP 63321. The backend never
  changes the management mode or Plus Utility setting. JGS516PE is expected to behave the same way but has not
  been tested on hardware.

Then configure the agent, as in `examples/netgear_nsdp.env`, with `NETGEAR_NSDP_PW` in a secrets file.
`NETGEAR_NSDP_PW` must be ASCII and at most 19 characters (the firmware's 20-byte password field). If you
configure the synthetic LLDP neighbour, set `NETGEAR_NSDP_UPLINK_CHASSIS_MAC` and `NETGEAR_NSDP_UPLINK_PORT_ID`
together; setting only one is a configuration error.

- Use `NETGEAR_NSDP_CLIENT_PORT` (default 63321) and `NETGEAR_NSDP_PORT` (default 63322). The agent binds local
  UDP 63321 and sends to the switch's UDP 63322. Do not set `SO_REUSEADDR`: one agent per host/network namespace
  binds that port, and a second one fails at bind instead of stealing replies. **Both GS108PEv2 and GS116Ev2 answer only requests whose UDP source port is 63321**
  (hardware gate 5): a read from UDP 63331, even with the discovered switch MAC,
  got no reply on either 63331 or 63321; JGS516PE is expected to behave the same
  but is untested. `NETGEAR_NSDP_CLIENT_PORT` stays configurable,
  but leave it 63321 for these models. Do not run the Windows ProSAFE Plus Utility on the same host/namespace as
  the agent.

## Safety and the management network

**NSDP is plaintext UDP with unauthenticated reads, no encryption, integrity or session protection, and the
switch does not isolate NSDP by VLAN** (confirmed on hardware): a host on any port can discover the switch and
read its TLVs. The optional patched-GS116Ev2 FDB TLV `0x0015` is the exception: it validates an auth-v2 token
per page; the patched port-name read `0xB000` is unauthenticated like the other reads, while writing
port names uses the same credential-bearing `op=3` path with auth-v2 token `0x001a` first. Unauthenticated reads
expose model, MAC, serial, IP config, firmware, VLAN topology, PVIDs, six counters per port, port labels and
more.

Run the switch management traffic and the dragoman agent on a **dedicated management VLAN**, and treat that VLAN
as protection for the agent's own traffic rather than as an NSDP access-control boundary:

- Connect only trusted management hosts to the management VLAN (the dragoman agent and admin workstation), and
  physically protect its ports; keep untrusted/guest/Wi-Fi clients off it.
- The management VLAN is a trust boundary for the agent's **credential-bearing write traffic** and for other
  management services (the GS116Ev2 web UI and controller/adoption SSH). It does **not** stop a host on another
  port or VLAN from reading the switch over NSDP, or writing if it has the password; treat every switch port as
  part of the NSDP management plane.
- Do not route NSDP between VLANs. At L3 gateways/firewalls, block UDP 63322 to the switches from every host
  except the dragoman agent.
- Change the factory password (`password`) to a strong, unique, non-reused one. The credential is only weakly
  obfuscated on the wire: GS108PEv2 XORs it with a fixed public key, so one captured write reveals it; GS116Ev2
  sends an 8-byte auth-v2 token derived from the password, switch MAC and a fresh 4-byte salt, and a captured
  token is replayable until another `0x0017` read or password change. Three wrong tokens trigger a lockout.
- The GS116Ev2/JGS516PE firmware accepts a lone DHCP-mode write (`0x000b`) without auth; any L2-reachable client can move
  the switch's address that way. The backend never sends it. Enable Plus Utility only while NSDP management is
  needed, keep TFTP disabled, and protect physical/serial console access, which bypasses NSDP security.
- Anyone who can inspect the container environment or the secrets env file can read `NETGEAR_NSDP_PW`; protect
  the Docker socket and keep the secrets file mode `0600`.

The backend refuses any config that would:

- write when the uplink (`NETGEAR_NSDP_UPLINK`) has no link, or before its link state has been read; the link state is re-read before every push;
- disable the uplink (`NETGEAR_NSDP_UPLINK`) or change its untagged VLAN;
- make the uplink lose a tagged VLAN it currently carries (removed from the VLAN or made untagged), since that may
  be the management VLAN; if the agent does not need it, take it off that port on the switch yourself;
- change an uplink that UniFi cannot express: its PVID is a VLAN it carries tagged or not at all, or it is untagged in a
  second VLAN. Change that on the switch first;
- change a port in `NETGEAR_NSDP_PROTECT`, including its name (name changes are compared and protected
  through `portcfg.diff()` like every other port setting);
- change a port name on firmware that is not active-bank patched `2.6.0.50p4+` with auth-v2, or after the
  switch rejected a `0xB000` write;
- give a port no untagged VLAN (`native=None`);
- leave VLAN 1 with no member ports, or empty/delete VLAN 1 (the backend never does either);
- delete a VLAN used by IGMP snooping;
- exceed the switch's live VLAN limit (`0x6400`: 32 on GS108PEv2, 100 on GS116Ev2);
- write while an authentication failure (`0x0700`, `0x0d00` or `0x0e00`) has blocked writes since a previous
  push: fix `NETGEAR_NSDP_PW` and restart the agent;
- write when the switch reports an unsupported password scheme (for example auth-v1/hash4 `0x08`): reads still
  work, writes stay disabled;
- write on a GS116Ev2 with an active LAG group (the agent does not manage LAG; disable it on the switch first).

Never written by the backend: VLAN mode (`0x2000`), reboot, factory reset, firmware upgrade, password, IP, DHCP,
port speed/duplex, or any TLV besides the write allowlist below. Unsupported write groups can be silently ignored
by the firmware, so every write is confirmed by a fresh readback and rolled back to the pre-change raw state on
mismatch.

### What it changes

| UniFi | NSDP |
|---|---|
| native VLAN | PVID (`0x3000`, `[port][vid]`), with untagged membership in `0x2800` |
| tagged VLANs | tagged membership in `0x2800` (`[vid][member bitmap][tagged bitmap]`, MSB-first) |
| VLANs that exist | created on `0x2800`; a controller VLAN no port references is created empty (`0x2800 [vid][0][0]`), then emptied and deleted with `0x2c00` when no longer wanted; VLAN 1 is never emptied or deleted |
| port disabled (GS116Ev2 only) | port admin `0x9400` (`[port][speed][flow]`): `0` disables, enabling keeps a non-zero speed code or uses Auto (`1`), and the flow byte is preserved; GS108PEv2 has no NSDP write path, so `fit()` leaves ports enabled with a note |
| port name (active-bank patched `2.6.0.50p4+` GS116Ev2/JGS516PE only) | port-name write `0xB000` (`[port][description]`, max 63 printable ASCII bytes, 1-byte `[port]` clears); names are read from a fresh complete `0xB000` snapshot and compared as config only when the write path is enabled; rollback writes the exact original bytes |

Membership is widened before PVIDs move, then narrowed, then obsolete VLANs are deleted. Each request is one
op=3 NSDP write with the credential TLV first (`0x000a` XOR v1 on GS108PEv2; `0x001a` auth-v2 token from a fresh
`0x0017` salt before every write on GS116Ev2, including `0xB000` port-name writes) and, if possible, one config
TLV. There is no save step: writes are expected to persist immediately (verified by reboot tests on both GS116Ev2
and GS108PEv2). Port names are read on patched GS116Ev2/JGS516PE `2.6.0.50p3+` firmware: `p3` is read-only
(display labels in `port_table[].name`, not config), while active-bank `2.6.0.50p4+` firmware with auth-v2
reads and writes them as config, confirms the result with a fresh readback, and restores the exact original
printable ASCII bytes on rollback. On the first push, seeding from the switch now includes live port names on
`p4` firmware as it does for the other read settings. Spanning tree, edge/BPDU guard, LACP, IGMP snooping management,
QoS, mirroring, loop protection, PoE, port speed/duplex/flow control, MAC table (except the optional patched
`0x0015` read), LLDP and uptime are not translated. Router ports without an untagged VLAN and unusual switch states
(for example extra untagged memberships) are reported in each port's `odd` note.

`fit()` forces `enabled=True` on models with no port-admin write (GS108PEv2 and unknown models), neutralizes
edge/BPDU guard/STP/LAG/loop/priority/IGMP fields, and strips controller port names with the note
`NSDP cannot set port names; the name is in UniFi only` unless the active-bank patched `p4+` write path, auth-v2
and a complete fresh `0xB000` snapshot are all available (on stock, `p2`, `p3`, GS108PEv2 and unknown models
names are never written). When names are writable, `fit()` truncates and cleans the controller name to at most
63 printable ASCII bytes, notes a name longer than 63 characters, and ignores (`None`) a controller default name.
If the switch's existing description is not restorable over NSDP (not printable ASCII of at most 63 bytes before
a NUL, for example raw UTF-8 bytes), the name is left unchanged with a note and is never cleared or overwritten,
because the backend could not restore it on rollback. Names are decoded with NUL truncation, UTF-8 replacement,
non-printable filtering and trimming for display only.

### Container networking

All three ways to run the agent container work; choose by topology:

- **macvlan or ipvlan on the management VLAN** (recommended for several containers): each container gets its
  own management-VLAN IP and can bind UDP 63321 in its own namespace, with unicast and broadcast NSDP. The
  parent interface must be on the management VLAN (e.g. a VLAN subinterface on a trunked NIC). macvlan does not
  work on Wi-Fi, host↔macvlan traffic is isolated without a shim, and macvlan bypasses the host firewall. Use
  the usual `sysctls: net.ipv4.ip_unprivileged_port_start: "0"` when the agent listens on port 22 inside the
  container. ipvlan L2 carries broadcast; ipvlan L3 does not.
- **bridge network with a published UDP port:** works for unicast requests to an explicit `NETGEAR_NSDP_HOST`
  only while the switch sees UDP source port 63321 (see above). A container bound to 63321 sends from 63321;
  publish the same port to it (`-p <host-ip>:63321:63321/udp`). Publishing a different host port onto 63321 is
  not expected to work, and several containers on one host cannot each use a distinct client port on these
  models because the switch answers only source port 63321. Broadcast discovery stays inside the Docker bridge
  and does not reach the LAN, so set `NETGEAR_NSDP_HOST` explicitly. Keep the device SSH port (`DEVICE_SSH_PORT`)
  published as in `docs/deploy.md` for adoption; this bridge path was not exercised in Docker on the lab
  switches—the hardware finding is the source-port requirement above.
- **`network_mode: host` (Linux only):** simplest for NSDP: the container shares the host's management-VLAN
  interface and can send broadcast discovery with no extra capabilities. Only one container on the host can bind
  UDP 63321, and port 22 is the host's own (the docs advise against host mode for that reason); use it only if
  the container can own port 22 or the host sshd is moved.

NSDP needs no `NET_ADMIN` or privileged container; it is an ordinary UDP socket. Protect the secrets env file
(mode 0600) and the Docker socket: anyone who can `docker inspect` sees `NETGEAR_NSDP_PW`.

## Prior art and references

No third-party source code is copied into dragoman; NSDP prior-art projects were read for protocol
documentation and comparison. The backend was built from live read-only captures of GS108PEv2 V1.00.12 and
GS116Ev2 V2.6.0.50 and from static analysis of their firmware and ProSAFE Plus Utility 2.7.8; those private
capture and analysis artifacts are not distributed in this repository.

### Vendor firmware, utility and documentation

- NETGEAR GS108PEv2 firmware V1.00.12:
  - https://kb.netgear.com/23768/GS108PEv2-Firmware-Version-1-00-12
  - https://kb.netgear.com/20015/GS108PEv2-Firmware-Version-1-00-06
  - https://kb.netgear.com/23573/GS108PEv2-Firmware-Version-1-00-11
- NETGEAR GS116Ev2/JGS516PE firmware V2.6.0.50:
  https://kb.netgear.com/000066399/JGS516PE-GS116Ev2-Firmware-Version-2-6-0-50
- NETGEAR ProSAFE Plus Utility 2.7.8 (`NsdpManager.exe`, `NetGear.swf`, `UAPI.wsdl`,
  `ErrorCodeDesc.xml`, `en.ini`)
- NETGEAR ProSAFE Plus Configuration Utility User Manual:
  https://www.downloads.netgear.com/files/GDC/PCU/ProSAFE_Plus_Utility_UM_EN.pdf
- ProSAFE Gigabit Plus Switches datasheets:
  - https://www.netgear.com/fr/images/switches-prosafe-plus65-79560.pdf
  - https://images-eu.ssl-images-amazon.com/images/I/51YqCfG8E2S.pdf
  - https://www.netgear.jp/download/datasheet/GS108PE_DS_30Sept1018-10878.pdf
  - https://www.2compute.net/product-info3/netg/pdf/2/gs108pe-300eus.pdf
  - https://www.netgear.com/images/datasheet/switches/gigabit_ethernet_smart_managed_plus_switches_ds.pdf
- GS108PE(v2) installation guides:
  - https://www.downloads.netgear.com/files/GDC/GS108PEV2/GS108PE_IG_PR_29Apr13.pdf
  - https://www.downloads.netgear.com/files/GDC/GS108PEV1/GS108PE_IGprt_21Sept2012.pdf
  - https://www.manualslib.com/manual/1397974/Netgear-Gs108pe.html
- NETGEAR KB pages:
  - https://kb.netgear.com/22196/GS105E-Firmware-Version-1-02-02
  - https://kb.netgear.com/22197/GS108E-Firmware-Version-1-00-10
  - https://kb.netgear.com/23769/GS108Ev2-Firmware-Version-1-00-12
  - https://kb.netgear.com/000037849/
  - https://kb.netgear.com/000038443/Security-Advisory-for-Insecure-SOAP-Access-in-ProSAFE-Plus-Configuration-Utility-PSV-2017-1997
- NETGEAR community threads:
  - https://community.netgear.com/discussions/business-smart-plus-click-switches/gs108pev2-no-web-gui--ip-scanner-cant-see-netgear-config-utility-ok-is-this-norm/1063799
  - https://community.netgear.com/discussions/business-smart-plus-click-switches/webinterface-gs108pe-v2/2226908
  - https://community.netgear.com/discussions/business-smart-plus-click-switches/spanning-tree-protocole-gs108pe/2183583
- Sibling firmware samples compared in prior-art work: GS108Ev3/GS108PEv3 V2.06.24EN,
  GS105Ev2 V1.6.0.25, GS105E v1 V1.02.04.

### Protocol, security research and technical references

- Wikipedia, Netgear Switch Discovery Protocol:
  https://en.wikipedia.org/wiki/Netgear_Switch_Discovery_Protocol
- NCC Group, "Multiple vulnerabilities in NETGEAR ProSAFE Plus JGS516PE/GS116Ev2 switches"
  (CVE-2020-35231, CVE-2020-35221, CVE-2020-35220 and related):
  https://www.nccgroup.com/research/technical-advisory-multiple-vulnerabilities-in-netgear-prosafe-plus-jgs516pe-gs116ev2-switches/
- NETGEAR security advisory, "Multiple Vulnerabilities on Some ProSAFE Plus Switches":
  https://kb.netgear.com/000062993/Security-Advisory-for-Multiple-Vulnerabilities-on-Some-ProSAFE-Plus-Switches
- Gynvael Coldwind, "Demon's Cries" (CVE-2021-40866, NSDP `sccd` on newer switches):
  https://gynvael.coldwind.pl/?lang=en&id=740
- n621.de, "VLANs (and more shenanigans) on the Netgear GS108 'dumb' switch":
  https://blog.n621.de/2019/04/vlans-on-the-netgear-gs108-switch
- TechInfoDepot:
  - https://techinfodepot.shoutwiki.com/wiki/Netgear_GS108_v4
  - https://techinfodepot.shoutwiki.com/wiki/Netgear_JGS516PE
  - https://techinfodepot.shoutwiki.com/wiki/Netgear_GS108Tv2
- mandie.net, "Deploying deskphones for Lync: you want this switch?":
  https://mandie.net/2014/09/09/deploying-deskphones-for-lync-you-want-this-switch/
- Full Disclosure, "Netgear GS105Ev2 multiple vulnerabilities" (Benedikt Westermann, 2016):
  https://seclists.org/fulldisclosure/2016/Jan/77
- Netgear CVE references mentioned in prior art: CVE-2017-18862, CVE-2019-20699.

### Open-source NSDP prior art

- assimilat/nsdp-manager — https://github.com/assimilat/nsdp-manager (`docs/PROTOCOL.md`,
  `docs/FIRMWARE.md`, `docs/LACP.md`, `internal/nsdp/auth.go`, `tags.go`, `types.go`, `sim.go`)
- 462eng/nsdptool — https://github.com/462eng/nsdptool (`src/nsdp.h`, `src/main.c`)
- dewi-ny-je/ProSafeLinux-modernised — https://github.com/dewi-ny-je/ProSafeLinux-modernised
  (upstream: https://github.com/tabacha/ProSafeLinux)
- b1tninja/gs105ev2 — https://github.com/b1tninja/gs105ev2 (`docs/NSDP-PROTOCOL.md`, `src/nsdp.py`)
- CursedHardware/go-nsdp — https://github.com/CursedHardware/go-nsdp (`docs/protocol-design.md`,
  `tags.go`, `types.go`, `constants.go`)
- yaamai/go-nsdp — https://github.com/yaamai/go-nsdp
- Netquor/netgear — https://github.com/Netquor/netgear (`go/docs/nsdp.md`,
  `research/plus-ui/plus-utility-notes.md`)
- mithro/python-netgear-switch-library — https://github.com/mithro/python-netgear-switch-library
- Alkorin/ngadmin — https://github.com/Alkorin/ngadmin
- nccgroup/nsdp-discover — https://github.com/nccgroup/nsdp-discover
- Wireshark NSDP dissectors:
  - https://github.com/kamiraux/wireshark-nsdp
  - https://github.com/kvishnivetsky/wireshark-dissector-nsdp
  - ProSafeLinux `wireshark/nsdp.lua`
- AlbanBedel/libnsdp — https://github.com/AlbanBedel/libnsdp
- bengal/nsdpc — https://github.com/bengal/nsdpc
- jue89/node-netgear-nsdp — https://github.com/jue89/node-netgear-nsdp
- hdecarne-github/nsdp-telegraf-plugin — https://github.com/hdecarne-github/nsdp-telegraf-plugin
  (upstreamed as Telegraf `inputs.nsdp`, ≥ v1.34.0)
- foxey/py-netgear-plus — https://github.com/foxey/py-netgear-plus
- ckarrie/ha-netgear-plus; jfrancis42/netgear-tool — https://github.com/jfrancis42/netgear-tool;
  brianegge/homeassistant-netgear-poe — https://github.com/brianegge/homeassistant-netgear-poe
- cprima-homelab/netgear-switch-inventory — https://github.com/cprima-homelab/netgear-switch-inventory
- PotatoMania/prosafe-vlan-manager — https://github.com/PotatoMania/prosafe-vlan-manager
- LinNetx (SourceForge) — historical NSDP utility cited by prior art.

### Companion firmware-patching repository

The optional GS116Ev2/JGS516PE FDB TLV `0x0015` firmware patch, its build/verification tooling and
recovery notes are in [zerog2k/gs116ev2-fdb-patch](https://github.com/zerog2k/gs116ev2-fdb-patch).
That repository does not redistribute Netgear firmware; it downloads the official image locally and
patches it. The patch is optional and this backend keeps working on stock firmware with an empty
`mac_table`.

## Proven, and not

Hardware validation on 2026-12-25, with both lab switches (GS108PEv2 and GS116Ev2) already in 802.1Q Advanced mode 4:

- **GS108PEv2 (V1.00.12):** identity/profile/limits (32 VLANs, auth XOR v1), port table and counters, batched
  `[0x0c00, 0x1000]`, and the mode-0 `read_config()` refusal all read live. After 802.1Q Advanced was enabled,
  read_config produced 4-byte `0x2800` records. The backend's real `push()` added VLAN 123 with port 1 untagged,
  moved its PVID, narrowed VLAN 1, read back and confirmed; restoring removed it (empty `0x2800`, then `0x2c00`)
  and matched the backed-up state. A mid-push write timeout injected in the agent made confirmation fail and
  the backend roll the switch back to the exact previous state (return `False`). Empty VLAN creation via
  `0x2800 [vid][0][0]` and deletion via `0x2c00` both worked. XOR v1 writes were accepted; a write with no
  credential and a wrong password both returned `0x0700` (auth enforced), and a correct write worked afterwards.
  An empty VLAN survived a reboot (`0x0013` from the test script only).
- **GS116Ev2 (V2.6.0.50, Plus Utility enabled; JGS516PE expected identical but untested):** identity/profile/limits (100 VLANs, auth v2), port table and
  counters, batched reads, read_config (6 VLAN records, 16 PVIDs, all LAG groups disabled, `0x9400` all Auto),
  and the odd extra-untagged-membership note all read live. Auth-v2 writes were accepted; one wrong token
  returned `0x0d00`, and a correct token succeeded immediately afterwards. Empty VLAN creation, membership,
  PVID move, narrowing, emptying, deletion and exact state restore worked through the same client writes.
  `0x9400` disable/enable of spare port 2 read back as `(0,0)` then `(1,0)` with the flow byte preserved (port 2
  had no link before or after, so no physical link change was observed). An empty VLAN survived a reboot.
- **Both:** no live save step is needed; writes persist through a reboot. Every test state was restored to its
  backup afterwards.
- **Port names (2026-12-29):** on a GS116Ev2 running the patched `2.6.0.50p3` image with Plus Utility enabled,
  a bulk TLV `0xB000` read returned one TLV for each port 1..16. Non-empty descriptions matched the stock web UI
  Port Description column, and ports with empty descriptions were reported as `Port N`. On the previous `p2`
  image, TLV `0xB000` answered `0x0300` (unsupported) while the FDB TLV `0x0015` still worked. On a GS116Ev2
  running `2.6.0.50p4` (active bank A, p3 on bank B), the backend’s `push()` set a spare port description over
  TLV `0xB000` with auth-v2 (one `0x001a` preamble + one `0xB000` TLV), confirmed it through a fresh readback,
  and then cleared it through a second push and readback; the direct firmware set and clear also survived
  reboots and the original 16 descriptions were restored. `JGS516PE` remains **untested on hardware**; the p4
  write edge cases (unsupported SET, failed readback, partial rollback, non-restorable raw bytes) are covered by
  the fake-responder tests in `tests/test_netgear_nsdp.py`.

Not proven or not supported:

- **Source-port gate 5 failed:** only UDP source port 63321 is answered on both tested models; multi-container bridge
  mode with distinct client ports cannot work (see container networking above).
- **CRC counter position:** `0x1000` is mapped to `rx_errors = c[5]` (NCC/prior art), but no CRC errors could be
  induced on the lab switches to compare `c[5]` against `c[2]` and HTTP; all live error counters were 0.
- **GS116Ev2 backend `push()` live (2026-12-27):** ran on spare port 7 while ports 1, 4, 5, 6, 9, 13 and 16
  were linked. The backend created VLAN 123, put port 7 untagged in it, moved port 7's PVID to 123, read back
  and confirmed (`push result: True`), then restored the original config (`restore result: True`); the final
  VLANs, PVIDs, admin tuples, LAGs and IGMP VLAN matched the pre-test snapshot exactly. Fake-responder tests also
  cover rollback and forced-speed restoration.
- **GS108PEv2** cannot disable ports over NSDP (no write path); `fit()` forces enabled with a note.
- **MAC addresses, clients, LLDP neighbours and uptime in UniFi:** stock GS108PEv2, GS116Ev2 and JGS516PE firmware
  expose no MAC/FDB table, LLDP or uptime over NSDP, and the GS116Ev2/JGS516PE HTTP pages do not expose the MAC table
  either. With the optional firmware patch described above, GS116Ev2/JGS516PE exposes the raw FDB through TLV
  `0x0015`; the backend pages it, attaches iftype 1 entries to port `ifid` (1-based, as protocol v1 returns it) as
  `{"mac", "vlan", "static": False, "age": 0}`, skips ifid 0 and out-of-range ids, and skips trunk entries rather
  than guessing a member port. Stock firmware answers TLV unsupported (`0x0300`) once per agent run, leaving
  `mac_table` empty without failing the inform and without asking again. A last-good MAC table is kept during
  failed reads for up to 180 seconds, then cleared and logged once. GS108PEv2 rows always have an empty
  `mac_table`. LLDP neighbour data is only the optional synthetic uplink
  entry described below; link/speed, byte counters and traffic rates still work.
- **Port names:** patched GS116Ev2/JGS516PE `2.6.0.50p3` exposes read-only port-name TLV `0xB000`, and
  active-bank `2.6.0.50p4` and later `pNN` firmware adds a write handler for the same TLV format
  (`[port][description]`, printable ASCII, at most 63 description bytes, 1-byte `[port]` clears). On p4+
  with auth-v2, `read_config()` reads a fresh complete `0xB000` snapshot and compares names as config;
  `fit()` truncates/cleans names to 63 characters, keeps non-restorable switch descriptions unchanged with
  a note, and only writes on active-bank patched p4+ firmware. If a SET of `0xB000` is rejected with
  `0x0300`/`0x0200` blaming `0xB000`, name writes are disabled and logged once until restart. On p3, stock
  and p2, `read_config()` keeps `Port.name = None` and names are display-only in `port_table[].name` (empty
  descriptions fall back to `Port N`); stock/p2 answer `0x0300` once per agent run and are not asked again
  until restart. Transient display-read failures keep the last complete snapshot and retry on later polls;
  firmware/bank is identified once per run, so restart the agent after changing images. JGS516PE remains
  **untested on hardware**.
- **Topology view:** UniFi places a switch in its topology from the inform's `lldp_table`: an entry whose
  `chassis_id` is a known device's MAC puts this switch under that device on the remote `port_id`. The GS116Ev2/JGS516PE
  have no LLDP data over NSDP, so by default `lldp_table` is empty and the switch appears unattached. To report a
  synthetic uplink neighbour, set `NETGEAR_NSDP_UPLINK_CHASSIS_MAC` to the upstream device's MAC and
  `NETGEAR_NSDP_UPLINK_PORT_ID` to its port id (for a UniFi switch, e.g. `Port 2`); they must be set together. The
  backend then reports one wired LLDP entry on `NETGEAR_NSDP_UPLINK` while that port has a link; if neither
  setting is set, no topology entry is reported.
- **Firmware-update badge:** because the agent impersonates a UniFi model, the controller may offer a firmware
  update when its reported `DEVICE_VERSION` (default `8.0.8.17876`) is older than the controller's catalog for
  that model, even though dragoman does not claim firmware updates and never writes Netgear firmware. Set
  `DEVICE_VERSION` to the offered version to hide the badge, or use `DEVICE_ACCEPT_UPGRADE=1` to make a requested
  upgrade appear done (see `docs/protocol.md`); keep the site's auto-upgrade off. Neither changes the Netgear
  switch firmware.
- Not translated or claimed: port-name writes except on active-bank patched `2.6.0.50p4+` GS116Ev2/JGS516PE
  with auth-v2 (`2.6.0.50p3` reports read-only display labels via TLV `0xB000` in `port_table[].name` only;
  stock/p2/GS108PEv2 cannot use `0xB000`), spanning tree, edge/BPDU guard, LACP, IGMP snooping management, QoS,
  mirroring, loop protection, PoE, port speed/duplex/flow control, resetting counters, restarting the switch,
  MAC table (except the optional patched-GS116Ev2/JGS516PE TLV `0x0015` read), LLDP and uptime. Unknown models
  stay read-only (identity and port state only).
