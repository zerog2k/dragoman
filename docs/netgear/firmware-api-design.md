# Design: clean management API options for Netgear GS116Ev2

Status: **design exploration, not implemented**. Companion to `docs/netgear/design.md` (dragoman backend design for a stock switch). Based on the 2.6.0.50 firmware analysis, read-only live mapping of the lab GS116Ev2, and the firmware/repacking work in `work/ANALYSIS.md`.

## 0. Summary and recommendation

There are four realistic ways to get a cleaner management API than the stock web UI/NSDP:

| Option | On-device? | API quality | Dragoman fit | Effort | Risk |
|---|---|---:|---:|---:|---:|
| **A. Companion gateway** (host/container proxy exposing REST, optionally Prometheus/SNMP) | No | High | High | Low–Medium | Low |
| **B. Native REST inside the existing firmware HTTP server** (`/api/v1/*`, JSON) | Yes | High | High | Medium–High | Medium |
| **C. Native SNMP agent in firmware** (v2c, mostly read-only) | Yes | Low–Medium for config; good for NMS monitoring | Low–Medium (needs a new SNMP/REST backend) | High–Very High | High |
| **D. ASP/dynamic-page JSON shim** (reuse existing `#FUN()` web framework) | Yes | Low (not truly RESTful) | Medium | Low–Medium | Medium |

**Recommendation:**

1. **Short term / lowest risk:** build **Option A**, a small companion gateway that speaks to the stock switch using the HTTP adapter design in `docs/netgear/design.md` (and optionally NSDP discovery). It exposes a clean REST API to dragoman and other apps, can add HTTPS/auth/auditing, and can optionally provide Prometheus metrics or an SNMP facade for existing NMS tools. It also centralizes polling so many consumers do not fight over the switch's limited HTTP sessions.
2. **If the API must live on the switch:** build **Option B**, a dedicated `/api/v1/*` JSON router inside the existing HTTP server, reusing its session/auth and HTTP ACL layers. Use **Option D** only as a quick read-only prototype; do not ship it as the public API.
3. **Do not start with native SNMP (Option C).** There is no SNMP stack in the firmware, SNMPv3 is unrealistic on this platform, and SNMP SET is a poor configuration interface. If SNMP is required by monitoring tools, expose it from the companion gateway using the clean REST backend.

## 1. Constraints and assets from the firmware

### 1.1 Hardware/resource envelope

- CPU/platform: Qualcomm Atheros "Music" platform, MIPS32 big-endian MIPS 24K-class core, executing from `0xc0000000`; no MMU/Linux userspace in this firmware. Contiki 2.4/uIP is a cooperative event-driven stack (no threads, single main loop, protothreads).
- Storage:
  - 4 MB SPI flash.
  - App runs from the 2 MB `running_image` partition (`0x1c0000`–`0x3bffff`). Current inner image is `0x1649fc` bytes → **636,420 bytes (`0x9b604`) free** in the running slot.
  - Compressed `.bin` slots `image_a`/`image_b` are `0xc0000` each; current outer `.bin` is ~388 KB; repacked images leave roughly **~0.6 MB / ~400 KB** of compressed headroom.
  - Loader/control block/boot config/user config partitions are separate and unchanged by an app-only extension.
- RAM: small internal SRAM/MMIO region around `0xdd000000` (stack pointer initialised to `0xdd00fffc`, globals and driver state at `0xdd00xxxx`/`0xdd01xxxx`); the exact RAM size and free heap are not stated in the image and must be measured. Existing code has an `alloc`-style allocator (failure logs exist), so new code should avoid relying on large dynamic allocations.
- No public SDK or source tree for this firmware. The app is a flat, statically linked image with absolute addresses (no relocations). Extending it requires binary patching/injecting compiled MIPS32-BE code, not a normal `make` build. `work/fwpack.py` already solves the inner/outer header resealing and gzip wrapping.
- No TLS/HTTPS in stock firmware (vendor cited hardware limitations). The management UI is HTTP/1.0 only; adding modern TLS on this platform is not realistic.

### 1.2 Existing services and internal building blocks

Already in firmware (from the symbol/string tables and prior analysis):

- HTTP server on TCP 80 (Contiki/uIP + custom `httpd`, sessions with `SID` cookie, `secureRand`, HTTP IP ACL, dynamic `#FUN(...)#` page expansion, form `submitId` dispatch via `asp_submit_*`/`dni_asp_submit_*`).
- NSDP discovery/management over UDP 63321/63322 (full TLVs gated by Plus Utility).
- Optional TFTP server on UDP 69; DHCP client; IGMP snooping/querier; loop-detection frames.
- Internal domain helpers whose names appear in the image: `vlan_addVlan`, `vlan_delVlan`, `vlan_setPvidSingle`, `vlan_addPortMembers`, `vlan_setPortEgTag`, `port_set_admin_status`, `app_port_admin_status_set/get`, `usr_cfg_*_restore`, `dni_set_tlv_value`, `tlv_port_admin_status_set`, `tlv_vlan_type_set`, `tlv_8021q_vlan_set`, `tlv_port_pvid_set`, etc. These are the natural service layer for a native API — a REST service should call these/their underlying region functions rather than reimplementing web-form parsing.
- Configuration state is held in RAM and persisted via the existing `usr_cfg`/flash mechanisms. Stock web writes appear to persist immediately (no explicit save-to-flash UI step); this needs confirmation for any API write path.
- Security baseline: web login is a static-key HMAC-MD5 value over HTTP (replayable); sessions are limited (single-user occupied / maximum sessions strings); NSDP has known weak auth; no certificate store or secure element is used by this app.

### 1.3 Implications

- The flash budget is large enough for a small REST/JSON service, an SNMP subset, or both **in bytes**, but RAM and cooperative scheduling are the real limits: keep handlers streaming/static-buffered, cap request body sizes, and avoid blocking operations.
- A native HTTP/JSON service fits the existing architecture far better than SNMP: it reuses TCP/HTTP, session, ACL, and string/JSON-like output paths.
- Any on-device change must preserve the stock web UI; breaking `/config/*` or the login/session machinery would make recovery harder.
- Every modified outer `.bin` must pass the same symmetric header checks (`fwpack.py verify`) and flash-slot size limits; the loader is not part of the image.

## 2. Option A — Companion gateway (recommended first step)

### 2.1 Architecture

```
  monitoring/config apps                   dragoman agent
   (curl, scripts, Ansible,                 (UniFi inform loop)
    Prometheus, NMS, ...)                          |
            |  HTTPS/JSON or SNMP                  |  (uses gateway REST or
            v                                       v   existing Netgear adapter)
   +-----------------------------------------------------------+
   |  netgear-gateway (container / small host service)         |
   |   - REST API: /api/v1/system, /ports, /vlans, /config     |
   |   - Atomic diff/validate/apply/rollback engine            |
   |   - optional Prometheus /metrics and SNMPv2c facade       |
   |   - cache, audit log, token/API auth, HTTPS termination   |
   +-----------------------------------------------------------+
            |  plain HTTP (stock session/CSRF forms) or future native API
            v
       GS116Ev2 on management VLAN
```

### 2.2 What it does

- Uses the same HTTP session/parser and write-planning logic designed for dragoman's `agent/netgear.py` (or a shared library factored out of it) to read the stock switch and apply validated config.
- Exposes a clean REST API (the schema in section 3.3 can be used regardless of whether the server is on the switch or in the gateway), plus optional:
  - **Prometheus `/metrics`** — easiest monitoring integration (no SNMP stack in firmware).
  - **SNMPv2c read-only facade** (`snmpd` extension/AgentX or a small Python agent) for NMS tools that require SNMP; community/source ACL handling lives in the gateway, not on the switch.
- Centralizes polling and login sessions: many consumers query the gateway cache instead of opening multiple limited sessions on the embedded switch. The switch stays on the management network; only the gateway needs access to it.
- Can add HTTPS, API keys, IP allowlists, audit logging and dry-run previews without occupying firmware RAM.

### 2.3 Trade-offs

- Pros: no firmware modification/brick risk; fastest path; works on stock 2.6.0.50; can be upgraded independently; supports apps requiring HTTPS/SNMP/Prometheus; reuses existing adapter work.
- Cons: extra host/container; not "on the switch"; gateway failure removes the clean API (dragoman's direct backend can remain a fallback); gateway must still be trusted and secured.

### 2.4 When to choose it

Choose Option A unless there is a hard requirement that the API terminate on the switch itself (e.g., no companion host, appliance-only deployment, or an external system can only reach the switch IP). It is also the right reference implementation to develop and freeze the REST schema before implementing it in firmware.

## 3. Option B — Native REST API inside the existing firmware HTTP server

### 3.1 Where to hook it

Three sub-approaches, in increasing effort/quality:

1. **B1 — ASP/dynamic-page prototype (low effort, limited).**
   Add an API page using the existing `#FUN(...)#` substitution engine (e.g., a dynamic JSON template) and new `submitId=api...` handlers. Reuses login, `SID`, `secureRand`, HTTP ACL and page transport with minimal patch surface. Downsides: HTML/ASP engine assumes template expansion, CSRF/token form semantics, and page-like error handling; not true REST, awkward methods/status codes/streaming, and mixes API parsing with `asp_submit` dispatch. Good only for a read-only spike or internal diagnostics.
2. **B2 — Dedicated `/api/v1/*` router inside the existing `httpd` (recommended native path).**
   After the existing HTTP session/ACL check and before the page/ASP lookup, match `method + /api/v1/<path>` and jump to a compact API module. Reuse the existing session table/SID handling (plus accept `Authorization: Bearer` mapped to a session), HTTP IP ACL, connection lifecycle and response writer. Keeps the stock `/config` pages unchanged.
3. **B3 — Separate micro HTTP server on another TCP port (not recommended).**
   Add a second uIP listener (e.g., 8080) with its own HTTP parser/auth/ACL. Avoids touching existing `httpd` but duplicates session/auth logic, consumes another TCP connection slot, creates firewall/port ambiguity, and makes token/session integration with the web UI harder. Only consider if the existing `httpd` is too tangled to patch safely.

### 3.2 Internal layering (for B2)

```
HTTP request
  -> existing httpd: method/path capture, size bounds
  -> API transport: route table, tiny query/body reader, method check
  -> auth/ACL: existing session SID/Bearer token + HTTP source-IP ACL
  -> handlers (system, ports, vlans, config)
       -> read: existing state/config accessors
       -> write: validation + plan (widen -> PVID -> narrow) + apply + readback
  -> JSON response writer (static 512B/1KB chunk buffer, streaming chunks)
```

Design rules:

- **Reuse existing config/service functions** (`vlan_*`, `port_*`, `usr_cfg_*`, TLV setters) rather than calling `asp_submit_*` form handlers. Keep a thin adapter between API structs and firmware config structures.
- **No debug/CLI/register/upgrade endpoints** in the API v1. Reboot/factory reset/firmware upload should remain UI/CLI-only (high risk, multipart, long-running). API should be strictly configuration/telemetry scope.
- **Small static memory:** no per-request large malloc; fixed response buffer (e.g., 512–1024 B) flushed in chunks; bounded request body (start with 4 KB max for full-config PUT, or stream-parse if RAM cannot hold it); single request at a time.
- **Cooperative-safe:** handlers should not busy-wait or hold the main loop long; planning/validation is O(ports+VLANs) and tiny; flash writes happen through existing config persistence paths (may pause informs; acceptable for low-rate config changes). Do not process concurrent API requests.
- **Preserve stock behavior:** all existing `/config/*`, login/logout, session timeouts, ACL, and NSDP continue to work; API errors must never crash or reset the switch.

### 3.3 API v1 schema (shared by firmware and gateway)

Use JSON (`application/json`), HTTP/1.0 close-delimited or `Content-Length` if implemented later, and UTF-8. All IDs are 1-based device port numbers/VLAN IDs.

#### Common types

```json
// Port view
{
  "id": 1,
  "description": "uplink",
  "admin": "up",                  // "up" | "down"
  "link": "up",                  // "up" | "down"
  "speed_mbps": 1000,            // 0 when no link
  "configured_speed": "auto",    // "auto" | "10h" | "10f" | "100h" | "100f" | "disabled"
  "flow_control": false,
  "pvid": 1,
  "untagged_vlans": [1],         // includes pvid; captures odd extra untagged memberships
  "tagged_vlans": [2, 3, 4, 5, 10],
  "counters": {
    "rx_bytes": 6188689154,
    "tx_bytes": 167703868,
    "rx_errors": 0              // CRC error packets
  }
}

// VLAN view
{
  "id": 4,
  "untagged_ports": [14, 15],
  "tagged_ports": [1, 3, 4]
}
```

Counters are bytes/CRC errors as exposed by the stock UI. Omit fields that are genuinely unavailable (e.g., packet counts, drops, duplex if not exposed) rather than fabricating zeros. Duplex can be omitted in v1 or documented as only known when forced.

#### Endpoints

| Method & path | Purpose | Notes |
|---|---|---|
| `POST /api/v1/session` | Authenticate and obtain a bearer token | Body carries the same HMAC-MD5 password proof the web login uses; response `{ "token": "...", "expires_in": 300 }`. Reuses existing session store; no new persistent secret. |
| `DELETE /api/v1/session` | Revoke the current token | Optional; tokens also expire/timeout. |
| `GET /api/v1/system` | Identity, firmware versions, active image, IP config, capabilities, config revision | Read-only. No secret fields (never return password/hash, SID, secureRand). |
| `GET /api/v1/ports` | Array of port views + `config_rev` | Use `ETag`/`If-None-Match` if cheap; otherwise poll. |
| `GET /api/v1/ports/{id}` | Single port view | 404 for invalid id. |
| `PATCH /api/v1/ports/{id}` | Change `admin` (`up`/`down`) and/or `description` | v1: only these fields; 422 for unsupported fields (speed/autoneg/flow control). |
| `GET /api/v1/vlans` | Array of VLAN views + `config_rev` | Includes VLAN 1. |
| `GET /api/v1/vlans/{vid}` | Single VLAN view | 404 if not present. |
| `POST /api/v1/vlans` | Create a VLAN with membership | Body `{ "id": 20, "untagged_ports": [...], "tagged_ports": [...] }`; 409 if exists, 422 invalid/limit. |
| `PUT /api/v1/vlans/{vid}` | Replace membership for an existing VLAN | Atomic at API level; cannot delete VLAN 1; IGMP/PVID/management safety rules enforced. |
| `DELETE /api/v1/vlans/{vid}` | Delete an empty VLAN | 409 if PVID/IGMP/management-protected/in use. |
| `GET /api/v1/config` | Full declarative snapshot (ports + VLANs + revision) | Canonical input for dragoman and other config apps. |
| `PUT /api/v1/config` | Validate and atomically apply a full declarative config | Supports `?dry_run=true` (return plan/diff without writing) and optimistic concurrency (`config_rev` / `If-Match`). See semantics below. |
| `GET /api/v1/health` | Liveness/readiness and basic system identity | Minimal, still ACL-limited; no auth bypass for other endpoints. |

Full-config body (compact, 16 ports fits comfortably in a few KB):

```json
{
  "config_rev": 42,
  "ports": [
    {"id": 1, "admin": "up", "description": "uplink", "pvid": 1,
     "tagged_vlans": [2, 3, 4, 5, 10], "untagged_vlans": [1]},
    {"id": 2, "admin": "up", "description": "access", "pvid": 2,
     "tagged_vlans": [], "untagged_vlans": [2]}
  ],
  "vlans": [1, 2, 3, 4, 5, 10]
}
```

`untagged_vlans` exists so the API can faithfully represent odd states such as the live port 15 (untagged in VLANs 4 and 10 while PVID=4). It must contain `pvid`; normal configs use `[pvid]`. `vlans` must contain VLAN 1 and every pvid/tagged/untagged reference. Omitted optional fields keep current values; booleans are explicit.

#### Write semantics (full config and granular endpoints)

- **Auth:** every endpoint except `POST /api/v1/session` requires a valid `Authorization: Bearer <token>` (or existing `SID` cookie for browser-based tools). Source IP must pass the existing HTTP ACL. Tokens are random, short-lived, stored in the existing session table, and revoked on logout/expiry/reboot. No password/hash in URLs or logs.
- **Validation:** reject unknown VLAN IDs, VLAN 1 deletion, PVID not in `untagged_vlans`, >100 VLANs (peak add-before-delete union), active LAG conflicts, removing the management VLAN/last reachable port (configurable safety policy), and fields not writable in v1 — with structured `422`.
- **Optimistic concurrency:** `config_rev` increments on every accepted write (web UI writes too, if hooked). A mismatched `If-Match`/body `config_rev` returns `409 Conflict` plus current revision; do not partially apply.
- **Plan/apply:** compute add/widen memberships → PVID moves → narrow/delete memberships/VLANs → port admin changes, using the same safe ordering as `docs/netgear/design.md`. `?dry_run=true` returns the planned operations and validation result without writing.
- **Confirmation/rollback:** after applying, read back live config; on mismatch attempt rollback to the pre-change snapshot; return `200` only if confirmed. If rollback cannot be confirmed, return `500` with `rollback: "unconfirmed"` and detail; never report success.
- **Errors:** consistent JSON:
  ```json
  {"error": {"code": "validation_failed", "message": "pvid 20 is not in untagged_vlans", "field": "ports[3].pvid"}}
  ```
  Use 400 malformed JSON/body, 401 missing/invalid token, 403 source-IP ACL/forbidden, 404 not found, 405 method, 409 conflict/state conflict, 413 body too large, 422 semantic validation, 500/503 internal/busy. No HTML error pages.
- **Idempotency:** `PUT`/`PATCH`/`DELETE` are idempotent where possible; repeated identical PUT returns `200` (or `304`/unchanged) without flash writes.
- **Telemetry caching:** `GET /ports` reads live state; for multiple consumers the gateway (Option A) is still the better place to cache/poll.

### 3.4 Dragoman integration

Add a new, simpler backend (e.g., `agent/netgear_rest.py`, `DEVICE_BACKEND=netgear_rest`):

- `GET /api/v1/system` for identity/model/capability validation.
- `GET /api/v1/ports` for `read_state()` (byte/CRC counters map to `rx_bytes`/`tx_bytes`/`rx_errors`; admin/link/speed/pvid/membership map to rows).
- `GET /api/v1/config` for `read_config()`; the JSON is already the desired port/VLAN model and avoids HTML parsing, form parsing, CSRF, session quirks and page-layout drift.
- `PUT /api/v1/config` for `push()`: send declared config with `config_rev` (or `If-Match`), let the device validate/plan/confirm; map 409/422 to refusal/drift, 5xx/timeouts to unconfirmed. Reuse dragoman's `fit`/refusal logic for unsupported fields (STP, names, etc.).
- The existing `DEVICE_BACKEND=netgear` web adapter remains for stock switches; a REST-capable switch can select `netgear_rest`. Keep the same `portcfg` mapping/refusal helpers where possible.
- A gateway (Option A) can expose exactly the same `/api/v1` schema, so `netgear_rest` can target either the native firmware implementation or the gateway with only host/port/auth settings changing.

### 3.5 Implementation path for firmware

1. Build a patching toolchain:
   - MIPS32 big-endian C toolchain (`-march=mips32 -mabi=32 -mno-abicalls -fno-pic -G0 -EB -nostdlib`), linker script placing new code/data at a chosen offset in the free `running_image` region (e.g., `0xc0165000` and up; runtime address = `0xc0000000 + file offset`).
   - Minimal freestanding runtime (memcpy/strlen/snprintf subset; no libc dependencies); avoid GP/PIC relocations unless deliberately matching existing thunks.
   - Existing functions called by absolute address from a version-locked symbol map for 2.6.0.50; document that a Netgear firmware update requires re-porting.
2. Reverse-engineer exact hook points:
   - `httpd` request/path state machine (around the `handle_input`/`analysis_url`/`httpd_appcall` area; identify where URL and method are known and where SID/session/ACL are checked).
   - Existing session table structure (for reusing tokens/expiry) or add a tiny fixed token table.
   - Internal service function entry points for port admin, VLAN/PVID operations, readback state, and config persistence (symbol strings exist; map addresses/ABI by disassembly and hardware tests).
3. Implement **read-only first** (`/api/v1/health`, `/system`, `/ports`, `/vlans`, `/config` GET) and test against the fake client/hardware; no writes.
4. Add auth (`POST /session`, bearer token, reuse HTTP ACL) and granular writes on a disposable port/VLAN; then full-config PUT with dry-run/rollback/persistence tests.
5. Reseal and wrap with `work/fwpack.py`; verify headers/gzip/slot limits; flash via web UI/TFTP on a backed-up lab unit.

### 3.6 Testing and recovery

- Host unit tests for JSON parser/serializer, route matching, validation, plan ordering, and error mapping; fake `/api/v1` server for dragoman `netgear_rest` tests.
- On-device tests: read-only sweep, invalid-method/oversize/malformed JSON/auth failure tests, session expiry, concurrent web UI + API, full-config dry-run, disposable VLAN/port apply/rollback, reboot persistence.
- Keep a recovery path: stock image backup, external SPI flash dump/programmer, serial CLI; avoid an API path that can disable the management VLAN/port or reboot/erase config without a separate guarded mechanism.

## 4. Option C — Native SNMP agent in firmware

### 4.1 What it would take

- No SNMP code exists in this image (`snmp` absent; NSDP product type reports no SNMP). A new agent would implement BER/ASN.1 encoding/decoding, SNMPv2c message handling, MIB-II `system`/`interfaces`/`ifXTable` counters, optionally BRIDGE-MIB/FDB (not available from stock web UI) and Netgear private MIBs for VLAN/port config.
- UDP 161 listener, community string config, source-IP ACL integration, traps (optional; no syslog presence).
- SNMPv3 would require USM engine discovery/time sync, HMAC-SHA authentication, AES/DES privacy and key management — not practical on this Contiki/MIPS image without significant RAM/code and security review. SNMPv2c community strings are plaintext, like the rest of this management surface.
- SNMP SET for VLANs is awkward: row creation/deletion (`RowStatus`), multi-table transactions, no native atomic rollback; clients differ widely in private MIB support. Existing NMS tools mostly expect read-only monitoring MIBs.
- Flash budget may fit a compact v2c read-only agent, but porting from lwIP/other embedded stacks to Contiki/uIP and writing MIB handlers is a large integration project; NSDP already covers compact binary telemetry (though gated by Plus Utility for non-discovery TLVs).

### 4.2 Assessment

- **Good for:** read-only monitoring in standard NMS tools (LibreNMS, Zabbix, Observium, PRTG) if a gateway is not acceptable.
- **Poor for:** primary configuration API for dragoman or arbitrary config apps; SNMP security is weak (v2c) or heavy (v3); development risk is highest.
- **Preferred alternative:** implement SNMP as a facade on the **Option A companion gateway**, backed by the clean REST/config engine (or even stock HTTP initially). The gateway can expose SNMPv2c/v3, Prometheus, HTTPS, and API auth while the switch stays simple. If a native SNMP agent is ever required, scope it as read-only v2c with a small fixed MIB subset, separate from the config API.

## 5. Option comparison details

| Criterion | A. Gateway | B. Native REST | C. Native SNMP | D. ASP JSON shim |
|---|---|---|---|---|
| Clean JSON/REST semantics | Yes (can be full REST/HTTPS) | Yes (`/api/v1`) | No (SNMP MIB/SET) | Poor (form/ASP semantics) |
| Works on stock 2.6.0.50 | Yes | No (needs patched image) | No | No |
| Dragoman integration | Excellent (same schema; no switch firmware work) | Excellent (`netgear_rest`) | Needs SNMP backend; config awkward | Medium; still form-ish |
| Monitoring integrations | REST, Prometheus, SNMP facade, HTTPS | REST/JSON direct | Standard NMS only | Limited |
| Firmware flash/RAM impact | None | Moderate code + small static buffers; fits ~636 KB free; RAM must be measured | High (SNMP stack/MIBs); RAM risky | Low–moderate |
| Implementation effort | Low–Medium (reuses adapter logic) | Medium–High (RE hook points/ABI) | High–Very High | Medium |
| Brick/recovery risk | None | Medium (needs backup/recovery; verified reseal exists) | High | Medium |
| Security | Gateway adds TLS/auth/audit; switch link stays on mgmt VLAN | Plain HTTP + bearer token on mgmt VLAN (no TLS); reuse ACL | SNMPv2c plaintext community; v3 infeasible | Plain HTTP/session like existing UI |
| Session/scale pressure on switch | Centralized/cached | Direct clients; limited sessions | Direct; SNMP polling load | Direct; limited sessions |
| Maintenance | Independent of firmware | Version-locked to 2.6.0.50; re-port per firmware | Same + MIB maintenance | Same + UI coupling |

## 6. Recommended roadmap

1. **Define the API schema once** (section 3.3) and implement it in the **companion gateway** first. Factor the switch interaction into a reusable module (the HTTP adapter from `docs/netgear/design.md` or a shared Netgear library) and expose `/api/v1`, optional `/metrics`, and optional SNMP facade. Dragoman's `netgear_rest` backend can target the gateway and later the firmware with minimal changes.
2. **Prototype native read-only REST** via B1 or a minimal B2 hook on a lab image: `/api/v1/health`, `/system`, `/ports`, `/vlans`. Validate JSON streaming/memory use and route patching. No write endpoints yet.
3. **Implement native B2 writes** incrementally: auth/token, ports admin/description, VLAN/PVID operations with dry-run/readback/rollback, then full-config PUT. Test on disposable port/VLAN; confirm reboot persistence; document firmware-version lock and recovery.
4. **Only if required**, add read-only SNMPv2c (prefer gateway facade first). Do not make native SNMP a prerequisite for dragoman or general config automation.

## 7. Open questions / reverse-engineering tasks

1. Actual free RAM (stack/heap/static budgets) at runtime under HTTP sessions; whether a 4 KB request buffer and 1 KB response buffer are safe; allocator limits and heap fragmentation under long-running API use.
2. Exact `httpd` dispatch/session/ACL structures to hook `/api/v1/*` cleanly without breaking stock pages; whether bearer-token auth can map onto existing session objects or needs a small fixed table.
3. Exact internal service call ABI/entry points for port admin, VLAN/PVID set, config readback and persistence; whether write operations immediately persist or need specific config-save calls.
4. Session limits/timeouts (`single user occupied`, max sessions, idle expiry) and behavior when API and web UI/admin coexist; whether API should refuse when another admin session is active or use its own slot.
5. Safe response to concurrent config changes from web UI, API, NSDP and dragoman; how to implement a config revision counter with minimal changes.
6. Flash wear/latency for multi-step full-config PUT; can config operations be batched before the existing persistence commit?
7. If SNMP is later required: exact MIB subset/NMS expectations, v2c-only acceptance, and whether a gateway facade is sufficient.
8. Native API token policy: short-lived session tokens only (recommended, no persistent secret) vs long-lived API keys stored in `user_cfg` (requires config schema/storage work and rotation UI).

## 8. References

- `docs/netgear/design.md` — stock-firmware dragoman backend design (HTTP/NSDP, write planner, safety).
- `work/ANALYSIS.md` — firmware unpacking, memory map, flash partitions, integrity scheme, management surfaces.
- `work/DRAGOMAN_NETGEAR_DESIGN.md` — earlier design notes (private workspace, not part of this repository).
- Live evidence: `work/live/live_snapshot.json`, raw pages in `work/live/pages/`, and `work/live/NSDP_FULL_INVENTORY.md` (read-only inventory after Plus Utility was enabled; confirms all NSDP read domains, 6-counter port stats, 16 ports, max VLANs = 100).
- `work/fwpack.py` — verify/unpack/reseal/repack tool for modified app images.
- Netgear GS116Ev2 firmware 2.6.0.50, flash layout (`running_image` 2 MB; free `0x9b604` bytes), Contiki/uIP HTTP/NSDP/TFTP surfaces.
- Prior art: `PotatoMania/prosafe-vlan-manager` (GS116Ev2 VLAN writes), `foxey/py-netgear-plus` (JGS516PE captures), `cprima-homelab/netgear-switch-inventory` (auth/pages), `462eng/nsdptool`, `nccgroup/nsdp-discover`, `mithro/python-netgear-switch-library` (broader abstractions/NSDP references).
