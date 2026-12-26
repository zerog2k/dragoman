# Design: Netgear GS116Ev2 backend for dragoman

Status: **design proposal, not implemented**. Based on a read-only live sweep of a GS116Ev2 on firmware 2.6.0.50 (December 2026), the 2.6.0.50 firmware analysis in `work/ANALYSIS.md`, and a review of dragoman's existing polled backends and prior art.

See also: `docs/netgear/firmware-api-design.md` for on-device REST/SNMP API options and the companion-gateway alternative; `docs/netgear/gs108pev2-design.md` for the NSDP-only GS108PEv2 (no web interface, 8051/BCM53128 platform), which is a different transport and feature set; `docs/netgear/nsdp-design.md` for the generic NSDP backend design covering both GS108PEv2 and GS116Ev2.

## 0. Recommendation

Implement `DEVICE_BACKEND=netgear` as a **`PolledBackend` using the HTTP web UI as the only control-plane transport**, following the shape of `agent/tplink.py` (not `agent/swos.py`):

- **HTTP is sufficient for the core feature set.** Every state we need for UniFi VLAN/port management is available from authenticated GETs to a small set of `/config/*.htm` pages, and the write operations are ordinary form POSTs to those same pages.
- **NSDP should not be the primary transport.** In the initial stock configuration, Plus Utility is in "Web browser only" mode and NSDP rejects every non-discovery TLV (`result=0x0f00`). A later read-only inventory with Plus Utility enabled showed full NSDP read TLVs work and match HTTP (see `work/live/NSDP_FULL_INVENTORY.md`), but enabling Plus Utility exposes a legacy, weakly authenticated management protocol. Keep NSDP **optional and off by default**; if used, prefer discovery/identity/cross-check reads over writes.
- **v1 scope:** read port table + byte/CRC counters, read/write 802.1Q VLAN membership and PVIDs, and enable/disable ports. Dry-run is the default (`NETGEAR_APPLY=0`); first-push hold/seeding is inherited from `PolledBackend`.
- **Do not claim** STP, LACP, IGMP-snooping management, QoS/mirroring/loop-prevention, PoE, LLDP, MAC-table reads, MTU control, or speed/duplex configuration in v1. Those settings stay as they are on the switch.
- **Safety model:** refuse changes to the uplink's untagged VLAN/link and protected ports, widen VLAN membership before moving PVIDs before narrowing, confirm over a fresh login, and attempt rollback on mismatch. There is no native rollback staging; assume edits persist immediately until a reboot test proves otherwise.

## 1. Target and evidence

### 1.1 Live unit observed (read-only)

> All device identifiers, port descriptions and session tokens below are placeholders.

| Item | Observed |
|---|---|
| Management URL | `http://192.0.2.3/` (HTTP/1.0, `Server: Contiki/2.4 http://www.sics.se/contiki/`) |
| Model / advertised name | `GS116Ev2` (16 ports) |
| Firmware / active image | `2.6.0.50` active; NSDP reports two images: image 1 = `2.6.0.50`, image 2 = `2.6.0.43` |
| Serial | `TESTSERIAL001` |
| Management MAC | `02:aa:bb:cc:dd:ee` |
| Addressing | DHCP disabled; IP `192.0.2.3/24`; reported gateway `192.0.2.3` |
| Switch name | `sanitized-switch-001` (20-char limit; already truncated) |
| Management mode | Plus Utility **disabled** ("Web browser only"); TFTP **disabled** |
| Password state | not default (`sysInfo` field 9 = `0`) |
| HTTP session | `SID` cookie (`HttpOnly`); per-session random `secureRand` token; logout via `submitId=logoutBtn` POST to `/index.htm` |
| NSDP discovery | Works with Plus Utility disabled: model, name, location, MAC, IP/mask/gateway, DHCP mode, image count, both FW versions, active image; TLV `0x7800` returns serial. Non-discovery read TLVs return result `0x0f00` (no data). |

> **Update 2026-12-24 (after this design):** Plus Utility was enabled on the lab unit for a second read-only inventory. NSDP non-discovery read TLVs now succeed and agree with HTTP; the gateway is now `192.0.2.1`; NSDP TLV `0x6400` confirms the 100-VLAN limit. The values in this initial snapshot describe the stock state before that change. Full results: `work/live/NSDP_FULL_INVENTORY.md` and `work/live/nsdp_inventory_raw.json`.

Port state from `GET /config/status_status.htm`:

| Port | Description | Link | Configured speed | Linked speed | Flow control |
|---:|---|---|---|---|---|
| 1 | uplink | Up | Auto | 1000M | Disable |
| 2 | access | Down | Auto | No Speed | Disable |
| 3 | ap | Down | Auto | No Speed | Disable |
| 4 | | Up | Auto | 100M | Disable |
| 5 | | Up | Auto | 100M | Disable |
| 6 | | Up | Auto | 1000M | Disable |
| 7-9 | | Down | Auto | No Speed | Disable |
| 10 | access | Down | Auto | No Speed | Disable |
| 11-13 | | Down | Auto | No Speed | Disable |
| 14 | access | Down | Auto | No Speed | Disable |
| 15 | | Down | Auto | No Speed | Disable |
| 16 | | Up | Auto | 1000M | Disable |

The page displays Max MTU 9198 for every port. Statistics page exposes only **Bytes Received**, **Bytes Sent**, and **CRC Error Packets** per port.

VLAN state (mode 4 = Advanced 802.1Q):

| VID | Untagged member ports | Tagged member ports |
|---:|---|---|
| 1 | 1, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 16 | — |
| 2 | 2 | 1, 3, 4 |
| 3 | — | 1, 3, 4 |
| 4 | 14, 15 | 1, 3, 4 |
| 5 | — | 1, 3, 4 |
| 10 | 10, 15 | 1 |

PVIDs (ports 1 → 16): `1, 2, 1, 1, 1, 1, 1, 1, 1, 10, 1, 1, 1, 4, 4, 1`.

Notable details:

- Port 1 is clearly a trunk: it carries VLANs 2, 3, 4, 5, 10 tagged and VLAN 1 untagged. It must be protected as the uplink (and its tagged VLANs matter in practice).
- Port 15 demonstrates an **odd state**: untagged member of both VLAN 4 and VLAN 10 while its PVID is 4. This is valid on the switch but cannot be represented by a single UniFi `native` + `tagged` pair; `Port.odd` must carry it so the first push is held/logged rather than silently ignored.
- Other settings observed: 8 LAG groups all Disabled; mirroring Disabled; IGMP snooping Enabled (displayed for VLAN 1; `igmpConf = Enable?0?0?0?4?1`, `qVLanList = 1,2,3,4,5,10`); loop detection Disabled; broadcast filtering Disabled; broadcast forwarding = Dynamic; power saving Enabled; QoS mode = 802.1p-based (`qosMode=1`); all rate limits No Limit; all port priorities Normal; IP-source ACL list empty (5 slots, none enabled); max VLAN count is 100 (UI enforces 100 and NSDP TLV `0x6400` returns 100; the help text saying 128 is stale).

### 1.2 Protocol facts confirmed from the firmware and live pages

- Login: `POST /login.htm`, form `submitId=pwdLogin`, `password=<hash>`, `submitEnd=`. No username. The page's JS (`CalcMD5PW`) computes `HMAC-MD5("YOU_CAN_NOT_PASS", padded_password)` over a 2048-byte block built from `password + NUL` repeated and zero-padded to 2048 bytes; lowercase hex.
- On success the server sends `Set-Cookie: SID=<token>; HttpOnly` and a 200 HTML/Refresh redirect to `/index.htm?0`. There is no HTTP Basic auth.
- Every dynamic page carries `var secureRand = '<hex>';` (observed as the same value across all pages in one live session; prior art reports per-render values on other firmware). Forms embed `submitId` first, optionally `secureRand`, the fields, and `submitEnd` last. The firmware rejects forms whose first name is not `submitId`. Always parse `secureRand` from a fresh GET of the write target page immediately before POSTing; do not treat it as a session constant.
- Unauthenticated GET to a protected page returns **HTTP 200** with a JavaScript body redirecting to `/login.htm` (`parent.location.href='/login.htm'` or `Refresh: 0; url=/login.htm`); it is not a 302. A session loss is therefore detected from response headers/body/missing expected markers, not only from status codes.
- `POST /index.htm` with `submitId=logoutBtn&secureRand=<token>&submitEnd=` logs out and invalidates the session (confirmed live).
- Dynamic HTML is HTTP/1.0, `Connection: close`, no `Content-Length`, no keep-alive; static JS may be gzip-encoded (`Content-Encoding: gzip`). The server closes the connection after each response.
- Unknown `/config/...htm` paths return `404` headers and then leave the connection open until timeout (confirmed with `/config/port_config.htm?port=1`); clients must use short timeouts and reject non-200 or truncated bodies promptly.
- Login-related error strings from the UI (`GS116Ev2/enu.js`): wrong password (`ErrorCode0033`), "Login from %d.%d.%d.%d is rejected due to single user occupied" (`ErrorCode0034`), and "The maximum number of sessions has been reached. Wait a few minutes and then try again" (`ErrorCode0035`). The switch therefore has limited session slots and may be single-user occupied. Login/logout per operation (as TP-Link does) is preferable to holding a persistent session.
- NSDP: host sends from UDP port 63321 to switch UDP 63322; 32-byte header `version=1`, `op=1` read, `seq`, signature `NSDP`, host/switch MACs, then TLVs terminated by `0xFFFF`. The live reply used `op=2`, `result=0`. Explained more in section 6.

### 1.3 Configuration backup file (read-only pull)

The web "Save Configuration" action is a plain authenticated `GET /GS116Ev2.cfg`; it works with TFTP disabled. The downloaded backup was parsed and cross-checked against HTTP and NSDP (details: `work/live/CONFIG_FILE_ANALYSIS.md`):

- Format: 0x4B-byte header (product name, `v2.2.3`, running firmware version, `v1`, folded TLV checksum at `0x41–0x42`) followed by 4-byte-header TLVs (`u16 BE tag`, `u16 BE total length` including header); some TLVs are nested containers.
- It contains persisted settings only (no live link/counters/MAC/serial), matches HTTP/NSDP on every overlapping field, includes port descriptions that NSDP cannot read on this firmware, and records TFTP disabled (`0xB400=1`) and Plus Utility enabled (`0xF800=0`).
- Security: tag `0x0009` carries an 8-byte obfuscated password blob used by the firmware's password restore path. Any parser, log, fixture or API must treat the backup as sensitive and redact `0x0009`.
- Potential use in dragoman: a cheap read-only audit snapshot/verification source; not needed for normal reads, and not a write path.

## 2. Prior art and what to reuse

### 2.1 dragoman's TP-Link Easy Smart backend (`agent/tplink.py`, `docs/tplink.md`)

The right structural template, but not a reusable HTTP layer:

| Aspect | TP-Link | Netgear GS116Ev2 | Consequence |
|---|---|---|---|
| Auth | IP-based login at `/logon.cgi`, login/logout per visit | `POST /login.htm` with HMAC-MD5 hash; `SID` cookie | Write a new local `NetgearWeb` class, do not reuse `tplink.Web` |
| CSRF | None seen | `secureRand` included in forms | Parse token per session; include in writes |
| Writes | HTTP GET query parameters to `.cgi` | HTTP POST form-encoded to `/config/*.htm`, exact order | Need ordered field list (`urlencode` on tuple list) |
| Persistence | Running config + explicit save (`savingconfig.cgi`) | No save-to-flash UI step; likely persisted immediately | Do **not** copy `_unsaved/_save`; verify reboot behavior on hardware |
| Read format | `key:[1,0x8]` JavaScript arrays | `var name = '...'`, `name[i] = '...'` arrays | New parsers, same fail-closed philosophy |
| Port/VLAN pages | Rpm pages; VLANs as bitmasks | `status_status`, `dot1based_advanced_vlan_conf`; membership strings / bitmaps | New `Raw`, `config()`, `target()`, `operations()` |
| Counters | packet counters + errors | byte counters + CRC errors | Report `rx_bytes`, `tx_bytes`, `rx_errors`; rates work in dragoman |
| Feature gaps | no STP, LAG blocks writes, names ignored | no STP/LAG management; names/descriptions preserved; extra odd untagged states possible | Same safety architecture, Netgear-specific refusals |

`agent/swos.py` is a second HTTP reference (digest auth, keyed text codec, raw write-back + readback rollback), but its codec does not apply here.

### 2.2 `cprima-homelab/netgear-switch-inventory`

- Confirms the GS116Ev2 authentication scheme and that `/config/status_switch_info.htm` and `/config/status_status.htm` carry `sysGeneInfor` / `portConfigEntry` arrays.
- Read-only inventory/monitoring package (uses `requests`; no writes, no CSRF handling, no session-limit strategy, no logout/cooldown).
- It contains **bugs** we must not copy: it maps `qosMode` 1 to port-based and 3 to 802.1p-based, whereas the live page code and firmware show the opposite (`qosMode == 1` hides the per-port priority block; `qosMode == 3` checks the port-based radio) — i.e. 1 = 802.1p-based, 3 = port-based. It also treats `vlanType == 1` as "VLAN disabled" (on this firmware 1 = basic port-based VLAN active; 3 = basic 802.1Q, 4 = advanced 802.1Q), treats `qos_enabled` as always true for 1 or 3, and uses 1-based `portConfigEntry` indices while the live pages are 0-based.
- Useful as cross-check for page names and login hash only. We will not take a runtime dependency on it.

### 2.3 NSDP tools (`462eng/nsdptool`, `nccgroup/nsdp-discover`, `CursedHardware/go-nsdp`, ProSafeLinux)

- Document the 32-byte header/TLV format, ports 63321/63322, and the discovery request used live (TLVs 1–15 with zero length). `nsdptool` and `nsdp-discover` target older firmware and document legacy XOR password obfuscation with `NtgrSmartSwitchRock`; 2.6.0.x also has a v2 write-auth path (salt TLV `0x17`, auth token `0x1A`, first introduced in go-nsdp/ProSafeLinux) and model-specific TLV IDs differ from older Plus switches. None of that matters for the read-only discovery TLVs used here, but do not copy an old TLV table blindly for writes.
- Good protocol reference for the optional discovery-only module. No NSDP writes in v1.

### 2.4 Other Netgear Plus prior art

- **`foxey/py-netgear-plus`** has captured rendered pages for JGS516PE 2.6.0.48 (`pages/JGS516PE/1/`) and confirms the 11-field login/`sysInfo` versus 9-field `status_switch_info` `sysGeneInfor` shapes. It only reads for this family. Its inherited `POST /logout.cgi` is wrong for this UI (logout is `POST /index.htm` with `logoutBtn`), and its counter docs call raw bytes "MB"; treat captures as fixtures, not code to copy.
- **`PotatoMania/prosafe-vlan-manager`** implements GS116Ev2 2.6.0.48 VLAN writes and is the best prior-art reference for the add-VLAN / membership-bitmap / PVID write flow. It confirms the endpoint/field names and that `addVid`/`delVid` work with minimal field sets, caches `secureRand` from `GET /index.htm` after login, and sends all PVID changes in one repeated-key form. Its own apply order is add VLANs → set final memberships → set PVIDs → delete VLANs, without a widen-before-narrow phase or uplink/rollback safety; our planner keeps the safer add/widen → PVID → narrow/delete ordering. Reconcile field extras (`changeType`, `confirmOK`) against the live 2.6.0.50 pages/hardware.
- **`dewi-ny-je/ProSafeLinux-modernised`** and **`CursedHardware/go-nsdp`** add NSDP v2 auth and newer TLV definitions. Reference only for optional NSDP diagnostics; not a control-plane dependency.
- **`jfrancis42/netgear-tool`** and similar `.cgi`/`hash` libraries target a different UI generation; do not treat them as GS116Ev2 proof.

### 2.5 `mithro/python-netgear-switch-library`

- Useful only as a facade/design reference; it supports many Netgear families and protocols and is broader than needed. Its abstraction does not match dragoman's `portcfg.Config`/`PolledBackend` model, so no code reuse is planned. Its README notes it is AI-generated and its HTTP model specs target other UI dialects (not this `/config/*.htm` JS-variable UI); its NSDP constants should be checked against the 2.6.0.50 firmware handler table before use.

## 3. Architecture

### 3.1 Files and registration

| File | Purpose |
|---|---|
| `agent/netgear.py` | Core backend: constants, pure JS-page parsers, `NetgearWeb` transport/session, `Raw` snapshot, `config()`, `target()`, `operations()`, `refusals()`, `table()`, `NetgearBackend(PolledBackend)`. Keep it single-file initially like `agent/tplink.py`; split pure translators only if it grows. |
| `agent/netgear_nsdp.py` (shared, phase 4) | The generic NSDP backend (`docs/netgear/nsdp-design.md`) owns `agent/netgear_nsdp.py` and the `NETGEAR_NSDP_*` settings. This HTTP backend's optional discovery reuses its pure discovery helpers; there is no separate discovery module. |
| `tests/test_netgear_nsdp.py` | Fake UDP responder; discovery/serial decoding and error handling. |
| `tests/fixtures/netgear_nsdp/*.json` | Sanitized captures of the live replies. |
| `docs/netgear-nsdp.md` | User-facing doc after implementation, modeled on `docs/tplink.md` ("Proven, and not", safety, management-network warning). |
| `examples/netgear_nsdp.env` | Example settings. |

Touchpoints in existing files:

1. `agent/dragoman.py` `main()` backend selection: lazy `from netgear import NetgearBackend` + `elif backend == "netgear": ...`.
2. `agent/settings.py`: add `"netgear"` to `DEVICE_BACKEND` choice, `SCOPES`, new `Setting` entries, validation rules, and the `DEVICE_FEATURES_OFF` rule (nothing withholdable in v1).
3. `docs/backends.md`, root `README.md`, `examples/`; regenerate `docs/deploy.md` with `tools/env-table.py`.
4. `tests/test_settings.py` (hardcoded choice list/assertions), `tests/test_adopt_guard.py` (add backend to writing-backend coverage).

No new Python packages are needed: stdlib `http.client`, `hmac`, `hashlib`, `re`, `urllib.parse`, `socket`/`struct` (optional NSDP), and existing `webread.read`.

### 3.2 Settings (proposed)

| Setting | Default | Scope | Purpose |
|---|---|---|---|
| `NETGEAR_HOST` | — (required) | netgear | Management address. |
| `NETGEAR_PORT` | `80` | netgear | HTTP port. |
| `NETGEAR_PW` | — (required, secret) | netgear | Admin password (ASCII; no username). It is not sent in clear, but the static-key HMAC value is replayable over HTTP. |
| `NETGEAR_UPLINK` | — (required) | netgear | Port number of the uplink. Never disable or change its untagged VLAN. Recommend requiring it always (as TP-Link does) and validating against discovered `portList`. |
| `NETGEAR_PROTECT` | empty | netgear | Ports the agent must never change, e.g. `3,5-7`; any config changing anything on one is refused whole. |
| `NETGEAR_APPLY` | `0` | netgear | `0` = dry run, `1` = send writes. |
| `NETGEAR_NSDP` (superseded) | — | — | The earlier optional NSDP discovery flag is superseded by the generic NSDP backend (`docs/netgear/nsdp-design.md`, settings `NETGEAR_NSDP_*`). Do not define a bare `NETGEAR_NSDP` flag. |

Validation rules to add: backend choice/scope; `DEVICE_FEATURES_OFF` rejects all features for netgear; `NETGEAR_PORT` range; `NETGEAR_UPLINK` 1–48 at parse time, then checked against discovered port count at runtime; `NETGEAR_PROTECT` uses `portcfg.port_numbers`; no backend-specific cross-field rule needed beyond `NETGEAR_APPLY=1` requiring `NETGEAR_UPLINK` (already required). `tests/test_settings.py` will fail until the generated docs table and example env are updated.

`DEVICE_MAC`, `DEVICE_MODEL`, `DEVICE_SYSID`, `DEVICE_HOSTNAME` remain generic dragoman identity settings, unrelated to the Netgear's own MAC/serial.

### 3.3 `NetgearWeb`: transport, login, session, token

A backend-local `NetgearWeb(host, port, password)`:

- One `http.client.HTTPConnection` per request (`TIMEOUT = 10` s), `Connection: close`, always closed in `finally`. Use `webread.read(r)` to bound responses (32 MB cap in shared helper is far above the ~30 KB pages; optionally enforce a lower cap, e.g. 256 KB per page).
- Request headers: `User-Agent` (simple), `Referer: http://host/<current page>`, `Accept-Encoding: identity` (dynamic pages are not gzipped; static JS is not requested), `Content-Type: application/x-www-form-urlencoded` for POST. Send the cookie header `SID=<token>` on authenticated requests.
- Decode bodies as UTF-8 with replacement (pages declare UTF-8) or latin-1, consistent across parser and tests. Convert `HTTPException`/timeouts to `OSError` with the path (never include the password/hash/cookie).

**Login (`login()`):**

1. `GET /login.htm` (public, ~13 KB). Confirm it is the known Easy Smart web UI: contains `pwdLogin`, `passwordtmp`, `md5Key = "YOU_CAN_NOT_PASS"`, and `var sysGeneInfor = '...'`. Parse `sysGeneInfor` for model, name, MAC, firmware, DHCP mode, IP, mask, gateway, serial (used for model guard/fingerprint).
2. Compute `token = hmac_md5_hex(password, pad2048)` with the exact 2048-byte construction in section 1.2. Keep as a pure helper (`hmac_token(password)`) with live-verified test vector and a unit test.
3. `POST /login.htm` with an ordered form list:
   `[("submitId","pwdLogin"), ("password", token), ("submitEnd","")]`.
   No `secureRand` on login.
4. Success criterion: response has `Set-Cookie` containing `SID=<nonempty>` (parse case-insensitively; cookie attributes include `HttpOnly`). Do **not** require a particular redirect body. Store the SID.
5. Failure: no SID → set `self.refused = time.monotonic()` and raise `PermissionError` with a message mentioning `NETGEAR_PW` and possible session limit/single-user lock. Enforce a `REFUSED = 600` s cooldown before another login attempt (same pattern as TP-Link). This protects against lockouts/hammering and covers `ErrorCode0034`/`ErrorCode0035`; do not try to parse localized error JS.

**`visit()` context manager (one login/logout per high-level operation):**

```python
@contextmanager
def visit(self):
    self._login()                    # may raise PermissionError/OSError
    try:
        yield PageSession(self)      # get(path), post(path, fields)
    finally:
        with contextlib.suppress(OSError):
            self._logout()           # POST /index.htm, submitId=logoutBtn, secureRand if known
```

- Each `read_state()`, `read_config()`, `push()`/readback/rollback performs its own visit. This avoids holding one of the limited session slots and matches the warning that manual web use and the agent can displace each other.
- `get(path, query=None)` retrieves and returns `(body, headers)`. Treat as session loss and raise `OSError` if:
  - response status is not 200;
  - body contains the login redirect markers (`parent.location.href='/login.htm'`, `Refresh: 0; url=/login.htm`, or `location.href='/login.htm'`) or lacks expected page markers (e.g., `var secureRand`, page-specific variables);
  - body is empty/truncated (header says `Connection: close` without `Content-Length`; incomplete reads are caught by http.client/OSError).
  A session loss inside a visit should normally fail that operation (OSError) so `PolledBackend` handles it; do not silently retry mid-write. (Read-only visits may retry once by reopening a new `visit`, like TP-Link's outer retry, if desired.)
- `post(path, fields)`:
  - Ensure the ordered fields begin with `submitId`, include `secureRand` if the target handler uses it, and end with `submitEnd=""`.
  - Use `urllib.parse.urlencode(list_of_tuples)` so ordering is preserved; never use dict ordering assumptions for multi-valued fields.
  - Validate HTTP 200 and absence of login redirect markers. Do not trust a success-looking body as proof; the caller confirms via readback.
  - Parse a new `secureRand` from response HTML if present, otherwise reuse the current one. The observed token is session-stable, but refreshing from responses/pages is cheap and defensive.
- `secureRand` is obtained from the first authenticated page fetched in a visit (or from the write target page immediately before writing). It is included in every config POST. Although older firmware vulnerabilities allowed omitting it, **always send it**; this is not a feature toggle.
- Do not log `NETGEAR_PW`, the HMAC token, the SID, or `secureRand` in normal logs. Log only paths and the non-secret field names/values of planned writes.

**Model / port-count guard:**

- From `login()`'s `sysGeneInfor`: require model `GS116Ev2` (or an explicit allowlist that is verified on hardware; other models share the image and pages but have 24 ports or different capabilities). Require `portList`/`portNum` from the status/VLAN pages to be 16 and to agree. If not, raise `ValueError("unsupported model/layout ...")` before any writes. This is the Netgear analogue of TP-Link's "not an Easy Smart switch this backend knows".
- Validate `NETGEAR_UPLINK` and every `NETGEAR_PROTECT` port against the discovered count.

**Optional TOFU fingerprint (recommended, small):**

- On first successful read, store `{model, mac, serial, firmware}` as a JSON file in the existing `STATE_DIR` (e.g., `netgear-<host>.json`, mode 0600). On later starts, compare model/MAC/serial; on mismatch raise `OSError` and require operator removal of the file. This cannot defeat an active MITM on plain HTTP, but it catches accidental IP reuse/device swap. It is not a substitute for `pin.py` (no TLS/SSH identity exists here). May be deferred to phase 4.

### 3.4 Read path: pages, parsers, data mapping

**Pages used in the control plane:**

| Page | Used for |
|---|---|
| `GET /login.htm` | Public identity (`sysGeneInfor`), form/auth protocol validation |
| `GET /config/status_status.htm` | Port table: description, link status, configured speed label, linked speed, flow control; `portList`; `lagMemEntry` (LAG occupancy); `secureRand` |
| `GET /config/monitoring_port_statistics.htm` | Per-port `StatisticsEntry[i]`: `port?rx_bytes?tx_bytes?crc_errors`; `portList` |
| `GET /config/dot1based_advanced_vlan_conf.htm` | `portNum`, `vlanType`, `vlanMem` (VLAN + 16 membership chars), `pvid` (16 ints), `igmpConf` (status + used VLAN), `secureRand` |
| `GET /config/<page>.htm` for write targets | Fresh `secureRand` and current state before POST |

Optional informational reads (not required for v1, do not fetch every poll): `management_plus_utility.htm` (Plus Utility/TFTP mode), `monitoring_mirroring.htm`, `multicast_igmp_snooping.htm`, `qos_global_configuration.htm`, `broadcastfiltering_broadcast_filtering.htm`, `management_power_saving.htm`, `management_loop_detection.htm`, `maintenance_ip_source.htm`. They are useful for diagnostics/logging but outside the UniFi config model.

**Parsing rules (pure helpers, all fail closed):**

- `js_str(page, name)` for `var name = '...';` (`sysGeneInfor`, `igmpConf`, etc.).
- `js_int(page, name)` for `var name = 123;` (`portList`, `portNum`, `vlanType`, `qosMode`).
- `indexed_strings(page, name)` for `name[0] = '...'; name[1] = '...';` in loop order; verify indices are contiguous from 0 and expected count matches.
- `secure_rand(page)` for `var secureRand = 'hex';`.
- Raise `ValueError` with the missing key/page name; never return partial/inferred config.

**`status_status.htm` row parsing:**

- `portConfigEntry[i]` string has the form:
  `port?description?link?configured_speed?linked_speed?flow`.
  Descriptions can contain `?` in the switch's own UI regex; parse the port number first and the last four fields from the right, joining the middle as the description (do not naive-split all fields).
- `port`: 1..N; `link`: `"Up"`/`"Down"`; `configured_speed`: `"Auto"`, `"Disable"`, `"10 half"`, `"10 full"`, `"100 half"`, `"100 full"` (codes below); `linked_speed`: `"1000M"`, `"100M"`, `"10M"`, `"No Speed"`; `flow`: `"Enable"`/`"Disable"`.
- `portList`: integer 16; validate the number of rows equals it.
- `lagMemEntry[i]`: `id?Disable?` or `id?Enable?<comma-separated member ports>`; any `Enable` entry marks active LAGs (blocks all writes in v1).
- `sysInfo` (if present) / login `sysGeneInfor`: model, switch name (the page decodes `@#q` back to `?` for display), MAC, firmware, DHCP, IP/mask/gateway, serial. We need only model/MAC/serial for guard/fingerprint.

**`monitoring_port_statistics.htm` parsing:**

- `StatisticsEntry[i] = 'port?rx_bytes?tx_bytes?crc_errors'`, decimal integers (rx/tx are 64-bit byte counters). Map to row keys: `rx_bytes`, `tx_bytes`, `rx_errors`. Do not synthesize packet/drop counters.

**Port table rows (`read_state`):**

For each port:

```python
{
  **polled.row(i, f"Port {i}", up=(link == "Up"),
               speed=LINK_SPEED.get(linked_speed, 0), sfp=False,
               full_duplex=duplex_hint, enable=(configured != "Disable"),
               counters={"rx_bytes": rx, "tx_bytes": tx, "rx_errors": crc}),
  "autoneg": configured == "Auto",
  "flowctrl_rx": flow == "Enable", "flowctrl_tx": flow == "Enable",
}
```

- `full_duplex`: not available for auto-negotiated 10/100M from the page. Forced `10/100 half` implies False; 1000M is always full duplex; otherwise default True like `polled.row` or leave to future work. This is a documented limitation, not a guessed per-port display.
- `read_state()` returns `(rows, {}, [], {})`: no switch-reported uptime, LLDP, or environment data was found. (An empty system dict lets dragoman use its normal fallback.)
- `read_state` requires one visit: login → `status_status.htm` + `monitoring_port_statistics.htm` (2 GETs) → logout. The login page identity was already parsed at login and can be cached on `self._identity` (and checked for model/MAC as needed).

**`Raw` snapshot from `read_config`:**

```python
Raw(
  count=16,
  vlans={vid: (untagged_set, tagged_set)},  # e.g. {1: ({1,3,4,...}, set()), 2: ({2}, {1,3,4}), ...}
  pvids={1: 1, 2: 2, ...},                  # port -> pvid
  state={port: {"enabled": bool, "speed_cfg": "Auto"|"Disable"|...,
                "flow": "Enable"|"Disable", "description": str}},
  lags=[...],                               # enabled LAG ids/members (or empty)
  vlan_type=4,
  igmp_used_vid=1,
)
```

Validation: require `vlanType == 4` (Advanced 802.1Q). If not, raise `ValueError("not in Advanced 802.1Q mode; switch manually (changing modes deletes VLANs)")`, analogous to TP-Link requiring 802.1Q already enabled. Validate `portNum`/`portList` = 16, `len(pvids) == 16`, each VLAN token list length == 16 and chars in `{"U","T",""}`. VLAN IDs 1..4094. VLAN 1 must exist.

**`config(raw)` → `portcfg.Config`:**

- `vlans = frozenset(raw.vlans)`.
- For each port p:
  - `native = raw.pvids[p]`.
  - `tagged = {vid for vid in raw.vlans if p in raw.vlans[vid][1]}`.
  - `odd` parts:
    - if `native not in raw.vlans` or p not in `raw.vlans[native][0]`: `"its PVID {n} is not an untagged VLAN of the port"` (or missing VLAN);
    - extra untagged VLANs `{vid in raw.vlans if p in U and vid != native}` → `"also untagged in VLAN {sorted}"` (live port 15: `"also untagged in VLAN 10"`; if the port is also tagged somewhere else, keep `tagged` separate);
    - if any active LAG contains p: `"in a link aggregation, which the agent does not manage"`.
  - `enabled = (state[p].speed_cfg != "Disable")`, `tagged=frozenset(tagged)`, `name=None` (not managed; see `fit`).
- `Config(ports, vlans=frozenset(...), stp=True, priority=None, igmp=None, other=())`.
- No IGMP feature claim; `portcfg.limit()` clears IGMP unless claimed. `Config.igmp = None` means the backend does not compare/report IGMP status.
- `read_config` requires one visit: login → `status_status.htm` + `dot1based_advanced_vlan_conf.htm` → logout. Cache `self._raw = raw`.

**`fit(want, notes)` (what the switch cannot express):**

- Port names: `Port.name` is not translated. The Netgear has port descriptions; the adapter leaves existing descriptions untouched (and must preserve them during port state writes). Log once per push when the controller asks for a name? TP-Link logs for names; for Netgear, set `name=None` for all ports and add a note if any `p.name` is set: `"port descriptions are left as they are on the switch"`.
- Edge/BPDU guard/STP: no spanning tree UI/features → set `edge="auto", guard=False, stp=True`; `priority=None`; do not claim STP.
- `portcfg.limit()` already strips `lag` and `loop` (not in features) and clears `igmp`.
- `igmp=None`, `priority=None`.
- Return `want._replace(priority=None, igmp=None, ports=...)`.

### 3.5 Write path: planner, forms, verification, rollback

**Capabilities and limits:**

```python
features = frozenset({"device-ssh", "vlan-access", "vlan-tagging"})
limits["max_vlan_count"] = 100
```

No `lacp`, `loop-protection`, `igmp-snooping`, STP, jumbo, PoE. `DEVICE_FEATURES_OFF` can withhold nothing in v1.

**`target(want)`** (desired VLAN membership):

- Return `{vid: (untagged_ports_set, tagged_ports_set)}` from each `Port.native` and `Port.tagged`; a port contributes to `untagged` for its `native`, and `tagged` for each `v in tagged`.
- VLAN 1 is always in the working set (and can never be deleted), even if no port references it.

**Refusals (`refused(want, live)` → list[str]):**

1. Uplink disabled: `want.ports[uplink].enabled == False`.
2. Uplink native VLAN would change relative to `live.ports[uplink].native` (TP-Link wording, `NETGEAR_UPLINK` naming). Its untagged membership is derived from native.
3. `portcfg.protected(want, live, protect, "NETGEAR_PROTECT")`.
4. Any active LAG in `raw.lags`: refuse entire push (`"ports {...} are in a link aggregation: take them out on the switch first"`). Current switch has none; this keeps the invariant that member ports of a LAG can't be individually changed.
5. Any wanted port has `native is None` (no untagged VLAN): refuse (`"this switch has no port without an untagged VLAN"`). The Netgear UI requires a PVID that exists and the port must be a member; there is no "untagged drop" mode.
6. Peak VLAN count during add-before-delete: `len(set(raw.vlans) | set(target)) > 100` → refuse `"more than 100 VLANs"` (the planner adds new VLANs before deleting obsolete ones; alternatively delete empty obsolete VLANs first, but the conservative union check avoids any peak overflow; NSDP TLV `0x6400` confirms the 100-VLAN limit).
7. IGMP-snooping VLAN deletion: if `raw.igmp_used_vid` is in existing VLANs, not in target, and != 1 (VLAN 1 cannot be deleted anyway), refuse with `"VLAN {n} is enabled for IGMP Snooping and cannot be deleted"` (UI validation; live uses VLAN 1, so normally not triggered).
8. Optional: refuse if `raw.vlan_type != 4` (already raised in read_config; still assert).
9. Optional: refuse target native VLAN not expressible? Every VLAN 1..4094 can exist; add operation will create it. A native VLAN may first be created and then PVID set; planner handles this.

Do **not** refuse merely because the live switch has odd states (e.g., port 15 extra untagged VLAN); the controller's target config is allowed to normalize them if it doesn't touch protected ports. First push is held and logged until the controller config matches the live state, so no writes happen automatically off a non-matching initial state. Document that applying a config that fixes odd state will change it.

**VLAN membership encoding for writes:**

- Membership POST fields (`dot1based_advanced_vlan_membership.htm`):
  - `submitId=vlanDot1TagCfg`
  - `secureRand=<token>`
  - `vid=<vid>`
  - `member=<bitmap>` where bit for port p is `1 << p` (port 1 = bit 1; bit 0 unused; confirmed in page JS: `member += (1 << portIndex)`, `tagMember += (1 << portIndex)`)
  - `tag=<bitmap>` tagged subset of `member`
  - `submitEnd=`
- All ports are 1..16; `member = sum(1 << p for p in untagged | tagged)`, `tag = sum(1 << p for p in tagged)`.
- PVID write fields (`dot1based_advanced_pvid.htm`):
  - `submitId=vlanDot1PvidCfg`
  - `secureRand`
  - `changePvid=<new_vid>`
  - for each selected port: `port=<p>` and `pvid=<new_vid>` (repeat pair per port, in ascending port order)
  - `submitEnd=`
  - v1 recommendation: one POST per port to keep mapping unambiguous and failures isolated; grouping ports with the same new VID is possible once verified against a fake server/hardware.
- Add VLAN fields (`dot1based_advanced_vlan_conf.htm`):
  - minimal fields confirmed by the 2.6.0.48 prior-art implementation: `submitId=vlanDot1VidCfg`, `secureRand`, `addVid=<vid>`, `submitEnd=`.
  - the live 2.6.0.50 page also submits its hidden state fields `changeType=0` and `confirmOK=0`; including them matches the browser form, while omitting them worked on 2.6.0.48. Verify on the fake server/hardware before choosing; start with the browser-equivalent full set.
- Delete VLAN fields (same page/handler):
  - `submitId=vlanDot1VidCfg`, `secureRand`, `delVid=<vid>` (one per selected VLAN; v1: one VLAN per POST; the prior-art implementation sends several `delVid` values in one POST), plus the live page's `changeType=0`/`confirmOK=0` if required, then `submitEnd=`.
  - Never delete VLAN 1. Do not delete a VLAN still used as PVID or IGMP-used VLAN (refusals + planner ordering).
  - Prior-art `prosafe-vlan-manager` additionally confirms login → GET `/index.htm` to cache `secureRand` per session, and logout via `POST /index.htm` with `logoutBtn`; our fresh-page token fetch covers the same behavior.
- The `secureRand` value comes from a fresh GET of the target page (or last page response) in the same session.

**Planner phases (per push; analogous to TP-Link's `moves()` but for Netgear):**

Notation: `old[vid] = (U_old, T_old)`, `new[vid] = (U_new, T_new)` where sets are port numbers. `member(U,T) = U | T`; `tag(U,T) = T`.

1. **Add missing VLANs.** For each `vid` in `sorted(set(new) - set(old))`: POST addVid (after VLAN 1 obviously; target >0). These new VLANs start empty. (If firmware creates a default member set on add, readback will catch; confirm on hardware. The UI flow is add VLAN then set membership, so assumed empty/all-not-member.)
2. **Widen / prepare memberships.** For each VLAN in `sorted(set(old) | set(new))`:
   - Treat a newly added VLAN as having empty old sets; otherwise use `(U_old, T_old)`.
   - `U_1 = U_old | U_new` (every current or future untagged member is untagged now).
   - `T_1 = (T_old | T_new) - U_1` (tagged-only members; a port in `U_1` is sent as untagged, not tagged).
   - If `(U_1, T_1)` differs from the VLAN's old state, POST membership with `member = U_1 | T_1`, `tag = T_1`.
   - Properties: no existing membership is removed; every future native VLAN is made untagged before its PVID moves; an existing untagged member (including the current PVID VLAN) is never retagged or removed in this phase. A port moving from old-untagged to new-tagged stays untagged here and is retagged in phase 4 after its PVID has moved. A port moving from old-tagged to new-untagged becomes untagged here (it is not currently native to that VLAN, so its PVID is elsewhere). For a newly added VLAN with empty old state, `(U_1, T_1) = (U_new, T_new)` because `U_new` and `T_new` are disjoint.
   - The initial membership of a newly added VLAN is assumed empty (the UI adds the VLAN before editing membership); if hardware tests show a different default, read it back and treat it as the old state for phase 2.
3. **Move PVIDs.** For each port p where `new_pvid[p] != old_pvid[p]`: POST `vlanDot1PvidCfg` with `changePvid=new_pvid[p]`, `port=p`, `pvid=new_pvid[p]`. Only after phase 2 has made p an untagged member of its new native VLAN. (And p is still untagged in old native until phase 4.) One port per POST in v1.
4. **Narrow / finalize memberships.** For each VLAN in `sorted(set(old) | set(new))` where current interim state != `new[vid]`: POST membership with final `member`/`tag`. This removes old memberships, including old native VLANs after PVID moved, and performs old-U→new-T retagging now that PVID no longer points there. For VLANs not in target, final state is `(set(), set())` (remove all members) before deletion.
5. **Delete obsolete VLANs.** For each `vid in sorted(set(old) - set(new))` (after phase 4 left it empty), except VLAN 1 and IGMP-used guard: POST delete with `delVid=vid`.
6. **Port admin state changes.** For each port p where `want.ports[p].enabled != live.ports[p].enabled`: POST `sysStatus` on `status_status.htm` with:
   - `speed`: `0` to disable; to enable, use `SPEED_CODE.get(raw.state[p].speed_cfg)` if it is a known non-Disable speed code, otherwise `1` (Auto) if currently `Disable` (original configured speed cannot be read; see open questions).
   - `flow`: current code (`1` Enable / `0` Disable) to preserve; or `0xff` (unchanged) if only toggling speed? Prefer decode current label and send known value.
   - `description`: current description string from raw (preserve; see description caveat).
   - `port=p` (one port per POST in v1).
   - `submitEnd=`.
   - Speed code map: `Disable=0`, `Auto=1`, `10 half=2`, `10 full=3`, `100 half=4`, `100 full=5`; `0xff` means unchanged in UI-generated forms. The UI does not offer forced 1000M.
   - If enabling a currently disabled port, check readback; if `Auto` is unacceptable for a forced-speed port, raw cannot recover it; document limitation.
7. Log each POST as endpoint plus non-secret fields (`vid`, bitmaps, port, pvid, speed code, flow code) for audit/dry-run. Never log the password/hash, SID, or `secureRand`; descriptions may be omitted from logs.

**Response handling and confirmation:**

- `push(want, live)` checks `refused()`; if nonempty, logs and returns `False` without writes.
- Uses stored `self._raw` from read_config; operations computed purely.
- Opens one `visit()`, fetches write target page(s) for `secureRand`, sends operations in order. If an HTTP/OSError occurs mid-sequence, break to confirmation/rollback (do not keep sending blindly).
- Confirmation: open a **fresh `visit()`** and call `_read_config()` (new login → status + VLAN pages). Poll every 2 s up to `CONFIRM=20` s until `portcfg.diff(want, live_after)` is empty. Only then return `True`. (The switch may need a moment to update pages after changes; poll handles transient mismatches/connection drops.)
- If confirmation fails/times out: rollback to the raw snapshot:
  - Fresh read of current raw state; plan operations from current → original `raw` using the same planner (including port states/descriptions preserved from current, speed handling as above), send them; confirm via fresh read again.
  - If rollback confirmed, log and return `False`.
  - If rollback cannot be confirmed (link cut off, page mismatch, timeout), log a clear warning that the switch may be left in the partial state and requires manual recovery; return `None`. Because we do not have a proven staged rollback, do **not** claim a power cycle restores old settings.
- No `_save()` step in v1; after hardware reboot test, if changes do not persist unless some hidden save is invoked, add TP-Link-style `_unsaved` + `_reconcile` hook and re-test. Do not invent a save endpoint.

**First push / drift / seeding:** inherited from `PolledBackend`. On a fresh state dir, first config that differs is held and logged; if `CONTROLLER_URL` is set, `seed.py` writes the switch's live port state into the controller. Live unit's first push will be held due to odd port 15, possibly other differences; that is intended. Drift comparison uses `portcfg.diff(want, live)` and only repairs at most every `REPAIR_EVERY` (600 s); leave defaults.

### 3.6 Optional NSDP discovery module (phase 4, off by default)

> **Superseded:** the generic NSDP backend design `docs/netgear/nsdp-design.md` now owns the NSDP client and
> discovery helpers (`agent/netgear_nsdp.py`). This section is kept only as protocol background; do not create
> a competing module or a bare `NETGEAR_NSDP` setting. In particular, the NSDP socket must **not** set
> `SO_REUSEADDR` (on Linux two processes can then bind UDP 63321 and the last one steals every reply), and
> broadcast discovery does not cross routers while unicast NSDP to the switch IP is ordinary UDP that the
> switch does not filter by VLAN/source.

Purpose: fast identity/firmware check and pre-login model discovery when HTTP is slow or for diagnostics. Not used for reads/writes in v1.

- Open UDP socket (no `SO_REUSEADDR`), bind `("", 63321)`; set timeout; build 32-byte header:
  - `version=1`, `op=1` (read), result=0, reserved, host MAC (can be a stable locally administered dummy/derived MAC; the live switch echoed our host MAC and did not require a specific NIC MAC), switch MAC all zero for broadcast, reserved, seq, `b"NSDP"`, reserved.
  - Discovery TLVs: types `1,2,3,4,5,6,7,8,0x0b,0x0c,0x0d,0x0e,0x0f`, each length 0, then end `0xFFFF,0`.
  - Send to `<host>:63322`; receive from switch port 63322; validate `sig == b"NSDP"`, `op == 2`, transaction seq; parse TLVs.
- Live response mapping: 1=model `GS116Ev2`; 2=product type `0x0000` (no SNMP); 3=name; 4=MAC; 5=location; 6=IP; 7=netmask; 8=gateway; 0x0b=DHCP mode (0); 0x0c=image count (2); 0x0d=F/W image 1 (`2.6.0.50`); 0x0e=image 2 (`2.6.0.43`); 0x0f=active image (1); 0x7800=serial (`0x01` + 20-byte zero-padded serial string; strip leading flag/NULs). All strings are NUL-padded; IPs 4 bytes.
- Non-discovery TLVs return a reply with no TLVs and result code high byte `0x0f` when Plus Utility is disabled. Treat results !=0 as unsupported/blocked; never enable Plus Utility automatically. If NSDP writes are ever considered, 2.6.0.x uses a v2 write-auth path (salt read `0x17` + auth token `0x1A`), not the legacy XOR password TLV; keep those out of scope here.
- Binding UDP 63321: without `SO_REUSEADDR` only one process per host/network namespace can bind; containers need host networking, macvlan/ipvlan, or a published UDP port and a route to the switch. Broadcast discovery is L2-only; unicast to the switch IP can be routed unless filtered (the switch does not enforce VLAN boundaries for NSDP). Therefore optional/disabled by default; core backend must not require it.
- Tests: fake UDP responder on loopback with a non-privileged port parameter in the parser/client; parse real captured response fixture; verify 0x0f result handling and timeout.

## 4. Mapping table (UniFi ↔ Netgear)

| UniFi / dragoman concept | Netgear HTTP representation | v1 behavior |
|---|---|---|
| Port enabled | `portConfigEntry` configured speed `Disable`; write `sysStatus` `speed=0` | Read/write; preserve description + flow; re-enable with current configured speed code or Auto |
| Port native VLAN | PVID in `pvid` + port char `U` in that VLAN | Read/write; widen membership before PVID change |
| Port tagged VLANs | Port char `T` in VLAN entries | Read/write via membership POST; raw untagged extras go to `odd` |
| VLAN exists / add / delete | `vlanMem`; add via `addVid`, delete via `delVid` (not VLAN 1/PVID/IGMP-used) | Read/write, max 100 (verify 100 vs 128) |
| Port name | Switch port description in `portConfigEntry` | Not translated; preserved on port state writes; row may show `Port N` |
| Port speed/autoneg/flow | Configured speed label + flow label; only write surface is the same `sysStatus` | Not configured by adapter; reported in rows; forced config noted/preserved when possible |
| STP / edge / BPDU guard / priority | No UI/feature | `fit()` neutralizes; not claimed |
| LAG | `lagMemEntry`; manual LAG config pages exist | Not managed; any active LAG blocks all writes |
| IGMP snooping | `igmpConf`; page + global/per-VLAN config | Not claimed/managed; used VLAN protected from deletion |
| Loop prevention, broadcast filtering, QoS, mirroring, power saving | Separate pages | Not managed; left alone |
| Port table counters | Bytes Received, Bytes Sent, CRC Error Packets | `rx_bytes`, `tx_bytes`, `rx_errors`; no packet/drop counts |
| MAC table, LLDP, PoE, environment, uptime | Not exposed via HTTP pages (MAC/FDB only in firmware CLI/NSDP internals) | Not claimed/reported; empty |
| System model/MAC/serial/firmware | `login.htm` `sysGeneInfor` / `status_switch_info.htm`; NSDP optional | Used for model guard, logging, optional TOFU fingerprint |
| `clear_counters` command | POST `portStatistic` with `portStatic=clear` (the page offers Clear) | Out of v1 or optional later; not needed for core control plan |

## 5. Safety, failure modes, and operational requirements

- **Plain HTTP / replayable login.** The HMAC password value and SID cookie cross the network without encryption. Keep the switch on a dedicated management network/VLAN, restrict who can reach it, and treat the password and SID as sensitive. The adapter must not log them.
- **No transaction / likely immediate persistence.** Do not rely on power-cycling to undo a bad change. Refuse risky changes up front; roll back on mismatch; keep the management path on the uplink's untagged VLAN. The agent host/controller must not depend on a tagged VLAN or a protected port.
- **Uplink protection specifics for this unit.** `NETGEAR_UPLINK=1` protects port 1 from disable/native change; because port 1 also carries tagged VLANs 2,3,4,5,10, set `NETGEAR_PROTECT=1` initially if any of that traffic matters. (TP-Link's default only protects the uplink native VLAN/link; `PROTECT` is the mechanism for tagged traffic.)
- **Odd states.** Current port 15's extra untagged VLAN 10 membership is reported in `odd`; the first push is held and logged. Do not silently drop `odd` entries during comparison; either normalize deliberately through a controller config or leave the port/protected.
- **Session limits.** Login/logout per visit; 600 s cooldown on refused login; no concurrent requests; each request has a short timeout; check session expiry via login-page markers. Manual browser use may conflict with adapter sessions (`ErrorCode0034`/`0035`).
- **Device fragility / slow server.** Unknown pages can hang until timeout; only request known pages; bound bodies; do not parallelize; keep `READ_EVERY=30` (or slower, e.g., 60) and avoid extra diagnostic pages during normal polling.
- **Firmware/page drift.** All parsers validate expected markers and lengths; unknown layouts raise `ValueError` and no writes are sent. Guard model `GS116Ev2` and port count 16. Future firmware or sibling models (`JGS516PE`, 24-port) are out of scope until captured and tested.
- **VLAN deletion hazards.** VLAN 1, PVID-in-use VLANs, and IGMP-snooping VLANs cannot be deleted in the UI/firmware; the planner refuses or orders removals to avoid invalid states. Never delete a VLAN that is still in use; widen-before-narrow ordering protects active native VLANs.
- **No claimed IGMP/QoS/LAG/STP state.** The adapter reads only enough of those pages to avoid clobbering hazards (IGMP used VLAN, active LAG). It must not claim or push features it cannot safely undo.
- **No MAC table / LLDP / uptime.** Controller shows no clients/LLDP/uptime from this backend; documented as a limitation like TP-Link's no-client-table case.

## 6. Testing strategy

### 6.1 Unit tests without hardware

- Pure parser tests from sanitized live page fixtures:
  - `status_status.htm` options: 16-port rows, odd spaces/empty descriptions, descriptions containing `?`/HTML entities, link up/down, configured speed labels, linked speed labels, flow control, `lagMemEntry` empty and enabled forms.
  - `monitoring_port_statistics.htm`: 64-bit byte counts, CRC errors.
  - `dot1based_advanced_vlan_conf.htm` / `vlan_conf` / `pvid`: VLAN table (live includes VLAN 1/2/3/4/5/10), port 15 odd state, pvid list, `vlanType != 4` rejection, token length mismatch rejection.
  - Login page `sysGeneInfor` parse; HMAC token helper verified against the live-derived vector (without storing the real password in tests; use a dummy password and expected hash).
  - NSDP parse of captured response (optional): model, versions, active image, serial TLV, `result=0x0f00`, malformed/truncated packets.
- Fake `ThreadingHTTPServer` (following `tests/test_tplink.py` structure):
  - Enforce ordered `submitId` first / `submitEnd` last, SID cookie, `secureRand`, Content-Type, and exact endpoint/fields; state dict for `raw`; render pages in the firmware's actual JS-variable format from state.
  - Fault injection: dropped writes, partial failures, session expiry (return login redirect page), refused login (no Set-Cookie), slow/hanging 404, connection close mid-response.
  - Operation-order log assertions:
    - No-op config sends zero writes.
    - Add VLAN → membership widen → PVID change → membership narrow → delete VLAN order; old native VLAN never removed/tagged while a port still uses it as PVID; new native is untagged member before PVID moves.
    - Tagged/untagged swaps; multiple ports moving PVIDs; removing last member then deleting VLAN; VLAN 1 never deleted.
    - Protected/uplink refusals produce zero writes; active LAG refusal; no-native refusal; >100 VLANs refusal; IGMP-used VLAN deletion refusal.
    - Port disable: `speed=0`, description & flow preserved; enable: known configured speed preserved or Auto; one-post-per-port behavior.
    - Confirmation readback failure triggers rollback operations and returns `False`; rollback failure returns `None`; cfgversion only advances on `True` (integration with `PolledBackend`/lifecycle).
  - `test_settings.py` and `test_adopt_guard.py` updates; env-table regeneration.

### 6.2 Hardware validation plan (ordered, lab switch only)

1. **Read-only run** (backend temporarily `read_only=True` or a small CLI probe): verify identity guard, port table/counters, VLAN/config mapping, odd port 15, no writes. Confirm session logout and no leftover sessions.
2. **Dry run** (`NETGEAR_APPLY=0`, first-push hold): compare controller config vs live; verify refusals for port 1/protected ports; inspect rollback logs without sending.
3. **Disposable port/VLAN test** (`NETGEAR_APPLY=1`): pick an unused port (e.g., port 11 on this unit), create a new VLAN (e.g., 123), move that port to it, disable/enable the port, and read back. Use a separate admin browser session only when the agent is not mid-write. Capture serial console logs if available.
4. **Reboot persistence test:** after a confirmed write, reboot the switch (via manual button/device reboot) and re-read: determine whether changes persisted immediately or require a save mechanism; adjust `_save` design accordingly.
5. **Failure/rollback test:** disconnect the agent or force fake write failure on a harmless change; confirm rollback, and observe whether lockout recovery needs external access. Never test uplink/protected cutoffs on the live switch.
6. **Only then** expand scope to any optional capabilities (IGMP, etc.) with separate proof and docs.

## 7. Implementation phases

| Phase | Deliverable | Gate |
|---|---|---|
| 0 | Design doc (this file), sanitized page fixtures, parser + transport/login/logout + `read_state`/`read_config` unit tests. Optional read-only backend probe. | Parses live pages identically; no write code enabled. |
| 1 | `NetgearBackend` skeleton `PolledBackend`, settings/registration, read-only capability reporting, dry-run reconciliation, first-push hold. | Runs read-only/dry-run against the lab switch; no POST config requests sent. |
| 2 | Pure translation planner (`target`, `operations`, `refusals`, `fit`) + fake-server tests for all ordering/failure cases. | All fake-server tests pass; operation logs audited against the UI flow. |
| 3 | Write path: `NETGEAR_APPLY=1` on disposable port/VLAN, readback/rollback, persistence test, docs (`docs/netgear-nsdp.md`, `examples/netgear_nsdp.env`), env table. | Writes proven on lab unit; rollback proven; docs record "Proven, and not". |
| 4 (optional) | Reuse the generic NSDP backend's discovery helpers (`docs/netgear/nsdp-design.md`) + TOFU fingerprint in `STATE_DIR`. | Never enables Plus Utility or uses NSDP writes. |

## 8. Open questions to resolve on hardware

1. **Persistence:** Are web-UI settings written to flash immediately, or is there a hidden commit? (No save-to-flash UI was found; Device Reboot help says restart does not clear configuration.)
2. **Port enable/disable encoding:** Does `speed=0` disable admin state, and what code restores a disabled port without changing its intended speed? Is the previous configured speed revealed anywhere when disabled? Does omitting/blanking `description` leave it unchanged or clear it?
3. **Description escaping:** How are descriptions with HTML-special characters encoded in `portConfigEntry`; can the adapter resend the parsed string unchanged?
4. **VLAN limits (resolved live):** NSDP TLV `0x6400` returns `0x0064` = 100; the UI enforces 100; the help text saying 128 is stale. Treat 100 as the hard limit. Remaining minor check: whether the limit counts active VLANs, VLAN IDs or page entries during add-before-delete (the planner already uses the union bound).
5. **PVID/membership wording:** Confirm `member`/`tag` bitmap bit positions (bit p = port p, bit 0 unused) and one-port PVID POST semantics on the real firmware; confirm adding a VLAN creates an empty member set.
6. **Session limits/lockout:** What exactly happens after wrong password, max sessions, or "single user occupied"; how long until recovery? Login page failure responses need capturing once on a disposable session.
7. **Actual duplex:** Is there another page or NSDP TLV that exposes negotiated duplex? If not, document `full_duplex` heuristic/unknown.
8. **Forced speed/autoneg:** What happens on a disabled port with a forced speed when re-enabled via `speed=1` vs the original code? Is preserving forced speed worth reading/storing?
9. **IGMP/QoS pages:** Are there hidden/dynamic per-VLAN or per-interface pages (firmware contains strings for `qos_config_if.htm`, `security_config_storm_control.htm`, etc.) not linked by this model's menu? They returned 404 on this unit; treat as out of scope unless a page is found dynamically.
10. **Other models:** `JGS516PE`/`JGS524Ev2`/`JGS524PE` (24-port) share firmware but have different layouts/capabilities; don't generalize until captured.
11. **`sysStatus` speed codes:** the live 2.6.0.50 page JS maps `Disable=0`, `Auto=1`, `10 half=2`, `10 full=3`, `100 half=4`, `100 full=5`; one prior-art summary reports `Auto=0`, `Disable=1` for a speed field. Verify the POST values against a fake server and then a harmless port toggle before enabling writes. (The NSDP `0x9400` encoding reported in prior art uses the same 0=Disable/1=Auto order as the live JS.)

## 9. References

- Firmware analysis notes and live captures were kept in a private workspace and are not part of this repository.
- dragoman: `agent/tplink.py`, `docs/tplink.md`, `agent/swos.py`, `docs/swos.md`, `agent/polled.py`, `agent/portcfg.py`, `agent/capabilities.py`, `docs/backends.md`, `agent/settings.py`, `tests/test_tplink.py`.
- `cprima-homelab/netgear-switch-inventory`: https://github.com/cprima-homelab/netgear-switch-inventory (auth/page cross-check; read-only; QoS-mode and `vlanType==1` mappings appear wrong vs live UI).
- `foxey/py-netgear-plus`: https://github.com/foxey/py-netgear-plus (JGS516PE 2.6.0.48 page captures; read-only for this family; `/logout.cgi` is wrong here).
- `PotatoMania/prosafe-vlan-manager`: https://github.com/PotatoMania/prosafe-vlan-manager (GS116Ev2 VLAN write-flow prior art).
- `462eng/nsdptool`: https://github.com/462eng/nsdptool (`src/nsdp.h` header/TLV format).
- `nccgroup/nsdp-discover`: https://github.com/nccgroup/nsdp-discover (discovery request).
- `CursedHardware/go-nsdp`: https://github.com/CursedHardware/go-nsdp and `dewi-ny-je/ProSafeLinux-modernised`: https://github.com/dewi-ny-je/ProSafeLinux-modernised (NSDP v2 auth/TLV reference).
- `mithro/python-netgear-switch-library`: https://github.com/mithro/python-netgear-switch-library (facade reference only).
- NCC Group ProSAFE Plus advisory: https://nccgroup.com/research/technical-advisory-multiple-vulnerabilities-in-netgear-prosafe-plus-jgs516pe-gs116ev2-switches
- Netgear GS116Ev2 datasheet (VLAN support count): https://www.netgear.com/images/datasheet/switches/gigabit_ethernet_smart_managed_plus_switches_ds.pdf
