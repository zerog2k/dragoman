# Netgear ProSAFE Plus NSDP backend

> **A starting point.** It speaks Netgear's NSDP over UDP to two ProSAFE Plus models: **GS108PEv2**
> (8 ports, 32 VLANs, XOR v1 password) and **GS116Ev2** (16 ports, 100 VLANs, auth v2). Start in dry run
> (`NETGEAR_NSDP_APPLY=0`) and read the log before letting it change anything.

`DEVICE_BACKEND=netgear_nsdp` puts a Netgear ProSAFE Plus switch behind the controller. It has no API, SNMP or
command line on the GS108PEv2; NSDP is its management protocol on both models. Other models get a read-only
fallback: identity and port state are shown, but `read_config()` and writes are refused.

## Design and detailed references

- `docs/netgear/nsdp-design.md` — authoritative generic NSDP design: protocol/TLV evidence, model profiles,
  planner/write path, full security model and deployment requirements.
- `docs/netgear/gs108pev2-design.md` — GS108PEv2 firmware and model-profile annex.
- `docs/netgear/nsdp-implementation-plan.md` — implementation plan and hardware validation gates.
- `docs/netgear/design.md` — earlier GS116Ev2 HTTP web-UI backend design (not implemented; its optional NSDP
  discovery idea is superseded by this backend's helpers).
- `docs/netgear/firmware-api-design.md` — companion-gateway/native API exploration for the GS116Ev2.

## Preparing the switch

Both models must be in **802.1Q Advanced VLAN mode (mode 4, TLV `0x2000`)** before dragoman will read or
change VLANs. The backend requires mode 4, refuses other modes (`0` disabled, `1`/`2` port-based, `3` 802.1Q
Basic), and never writes the VLAN mode because changing it resets all VLAN membership on these switches.

- **GS108PEv2:** the stock mode is `0` (VLAN disabled), and it has no web UI. Set its VLAN mode to **802.1Q
  Advanced** (mode 4) with the Windows ProSAFE Plus Utility (or another NSDP tool) before starting the agent.
  The GS108PEv2 has no Plus Utility setting/gate; NSDP reads always work.
- **GS116Ev2:** in the switch's web UI set **Switch Management Mode** to **“Web browser and Plus Utility”**
  (not “Web browser only”). The backend checks this and refuses with an enable-Plus-Utility error when NSDP
  management is disabled. Also set its VLAN mode to **802.1Q Advanced** (mode 4). You do not need to keep the
  Windows ProSAFE Plus Utility running — the switch setting alone enables NSDP management — and must not run
  the Windows utility on the same host/namespace as the agent because it binds UDP 63321. The backend never
  changes the management mode or Plus Utility setting.

Then configure the agent, as in `examples/netgear_nsdp.env`, with `NETGEAR_NSDP_PW` in a secrets file:

- Use `NETGEAR_NSDP_CLIENT_PORT` (default 63321) and `NETGEAR_NSDP_PORT` (default 63322). The agent binds local
  UDP 63321 and sends to the switch's UDP 63322. Do not set `SO_REUSEADDR`: one agent per host/network namespace
  binds that port, and a second one fails at bind instead of stealing replies. **Both GS108PEv2 and GS116Ev2
  answer only requests whose UDP source port is 63321** (hardware gate 5): a read from UDP 63331, even with the
  discovered switch MAC, got no reply on either 63331 or 63321. `NETGEAR_NSDP_CLIENT_PORT` stays configurable,
  but leave it 63321 for these models. Do not run the Windows ProSAFE Plus Utility on the same host/namespace as
  the agent.

## Safety and the management network

**NSDP is plaintext UDP with unauthenticated reads, no encryption, integrity or session protection, and the
switch does not isolate NSDP by VLAN** (confirmed on hardware): a host on any port can discover the switch and
read its TLVs. Unauthenticated reads expose model, MAC, serial, IP config, firmware, VLAN topology, PVIDs, six
counters per port and more.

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
- The GS116Ev2 firmware accepts a lone DHCP-mode write (`0x000b`) without auth; any L2-reachable client can move
  the switch's address that way. The backend never sends it. Enable Plus Utility only while NSDP management is
  needed, keep TFTP disabled, and protect physical/serial console access, which bypasses NSDP security.
- Anyone who can inspect the container environment or the secrets env file can read `NETGEAR_NSDP_PW`; protect
  the Docker socket and keep the secrets file mode `0600`.

The backend refuses any config that would:

- disable the uplink (`NETGEAR_NSDP_UPLINK`) or change its untagged VLAN;
- change a port in `NETGEAR_NSDP_PROTECT`;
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

Membership is widened before PVIDs move, then narrowed, then obsolete VLANs are deleted. Each request is one
op=3 NSDP write with the credential TLV first (`0x000a` XOR v1 on GS108PEv2; `0x001a` auth-v2 token from a fresh
`0x0017` salt before every write on GS116Ev2) and, if possible, one config TLV. There is no save step: writes are
expected to persist immediately (verified by reboot tests on both models). Port names, spanning tree, edge/BPDU
guard, LACP, IGMP snooping management, QoS, mirroring, loop protection, PoE, port speed/duplex/flow control, MAC
table, LLDP and uptime are not translated. Router ports without an untagged VLAN and unusual switch states (for
example extra untagged memberships) are reported in each port's `odd` note.

`fit()` also forces `enabled=True` on models with no port-admin write (GS108PEv2 and unknown models), strips port
names, and neutralizes edge/BPDU guard/STP/LAG/loop/priority/IGMP fields.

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

## Proven, and not

Hardware validation on 2026-12-25, with both switches already in 802.1Q Advanced mode 4:

- **GS108PEv2 (V1.00.12):** identity/profile/limits (32 VLANs, auth XOR v1), port table and counters, batched
  `[0x0c00, 0x1000]`, and the mode-0 `read_config()` refusal all read live. After 802.1Q Advanced was enabled,
  read_config produced 4-byte `0x2800` records. The backend's real `push()` added VLAN 123 with port 1 untagged,
  moved its PVID, narrowed VLAN 1, read back and confirmed; restoring removed it (empty `0x2800`, then `0x2c00`)
  and matched the backed-up state. A mid-push write timeout injected in the agent made confirmation fail and
  the backend roll the switch back to the exact previous state (return `False`). Empty VLAN creation via
  `0x2800 [vid][0][0]` and deletion via `0x2c00` both worked. XOR v1 writes were accepted; a write with no
  credential and a wrong password both returned `0x0700` (auth enforced), and a correct write worked afterwards.
  An empty VLAN survived a reboot (`0x0013` from the test script only).
- **GS116Ev2 (V2.6.0.50, Plus Utility enabled):** identity/profile/limits (100 VLANs, auth v2), port table and
  counters, batched reads, read_config (6 VLAN records, 16 PVIDs, all LAG groups disabled, `0x9400` all Auto),
  and the odd extra-untagged-membership note all read live. Auth-v2 writes were accepted; one wrong token
  returned `0x0d00`, and a correct token succeeded immediately afterwards. Empty VLAN creation, membership,
  PVID move, narrowing, emptying, deletion and exact state restore worked through the same client writes.
  `0x9400` disable/enable of spare port 2 read back as `(0,0)` then `(1,0)` with the flow byte preserved (port 2
  had no link before or after, so no physical link change was observed). An empty VLAN survived a reboot.
- **Both:** no live save step is needed; writes persist through a reboot. Every test state was restored to its
  backup afterwards.

Not proven or not supported:

- **Source-port gate 5 failed:** only UDP source port 63321 is answered on both models; multi-container bridge
  mode with distinct client ports cannot work (see container networking above).
- **CRC counter position:** `0x1000` is mapped to `rx_errors = c[5]` (NCC/prior art), but no CRC errors could be
  induced on the lab switches to compare `c[5]` against `c[2]` and HTTP; all live error counters were 0.
- **GS116Ev2 backend `push()` live:** not run as a whole, to avoid altering the existing odd untagged membership
  of port 15 in VLAN 10; protocol writes/auth were proven live with the same `NsdpClient`, and fake-responder
  tests cover backend push, confirmation, rollback and port admin.
- **GS108PEv2** cannot disable ports over NSDP (no write path); `fit()` forces enabled with a note.
- **No MAC addresses, clients, LLDP neighbours or uptime in UniFi:** these switches expose no MAC/FDB table,
  LLDP or uptime over NSDP, and the GS116Ev2 HTTP pages do not expose the MAC table either. Port rows therefore
  carry an empty `mac_table`, so UniFi shows no connected MAC addresses/clients or topology neighbours; link/speed,
  byte counters and traffic rates still work.
- **Firmware-update badge:** because the agent impersonates a UniFi model, the controller may offer a firmware
  update when its reported `DEVICE_VERSION` (default `8.0.8.17876`) is older than the controller's catalog for
  that model, even though dragoman does not claim firmware updates and never writes Netgear firmware. Set
  `DEVICE_VERSION` to the offered version to hide the badge, or use `DEVICE_ACCEPT_UPGRADE=1` to make a requested
  upgrade appear done (see `docs/protocol.md`); keep the site's auto-upgrade off. Neither changes the Netgear
  switch firmware.
- Not translated or claimed: port names, spanning tree, edge/BPDU guard, LACP, IGMP snooping management, QoS,
  mirroring, loop protection, PoE, port speed/duplex/flow control, resetting counters, restarting the switch,
  MAC table, LLDP and uptime. Unknown models stay read-only (identity and port state only).
