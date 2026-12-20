# ROADMAP

Status as of v0.1.0, mapped against the [gg (go-graft) support list](https://github.com/daeuniverse/gg#support-list)
(verified from its README — note gg has no literal "roadmap" section; its uncheck-marked
boxes are Linux/386, Shadowsocks v2ray-plugin, and the Surge/Quantumult subscription formats).

## Parity with gg

| gg item | gg-ng | Notes |
| --- | :-: | --- |
| HTTP(S) CONNECT | ✅ | Proxy-Authorization supported |
| SOCKS4 / 4a / 5 | ✅ | RFC 1928/1929; UDP ASSOCIATE in the dialer |
| Shadowsocks AEAD + stream | ✅ | SIP002/SIP004; xchacha20 beyond gg |
| Shadowsocks 2022 | ❌ | gg ✅ — planned (P1) |
| ShadowsocksR | ❌ | gg ✅ — intentionally out of scope (legacy) |
| VMess (AEAD, alterID=0) | ❌ | gg ✅ — `vmess://` links are skipped today; planned (P0) |
| VLESS | ⚠️ | protocol works, but no REALITY / uTLS fingerprinting → modern VLESS servers reject the handshake |
| VMess/VLESS transports: TCP, WS, TLS, GRPC | ⚠️ | TLS via Trojan/VLESS ✓; `ws`/`grpc` params parsed but transports not dialed |
| Trojan / Trojan-go | ⚠️ | trojan-gfw ✓; trojan-go ws/grpc transports not dialed |
| UDP | ⚠️ | SOCKS5 UDP ASSOCIATE exists at the dialer level, but the tracer does not rewrite `sendto`/`recvfrom` yet — DNS-over-UDP and QUIC of the wrapped app do not pass |
| Linux/386 | ❌ | release artifact exists but the tracer relies on the x86-64 `Rax == -ENOSYS` entry convention |
| interactive node selector (TUI) | ❌ | `--select interactive` currently falls back to `first` |
| `cache_last_node`, `test_node_before_use` | ✅ | |
| Base64 / Clash / SIP008 subscriptions | ✅ | no external YAML dependency |
| Surge / Quantumult(X) subscriptions | ❌ | unchecked in gg too |

**gg-ng advantages over gg:** parallel node racing (`--select fastest`), correct
multi-thread tracer (`TRACECLONE/FORK` + `__WALL` + `PTRACE_EVENT_EXEC`), human-readable
TOML config + `GG_*` env overrides, CI + goreleaser for amd64/arm64/386/arm, bilingual docs.

## Priorities

### P0 — protocol coverage (biggest real-world impact)

1. **VMess AEAD (alterID=0)** — the most common scheme in real subscription lists; today
   those links are silently discarded by the parser.
2. **REALITY + uTLS for VLESS** — one dependency (`utls`) restores compatibility with the
   majority of current VLESS deployments; without a browser-like fingerprint REALITY
   servers refuse the handshake.
3. **WS and gRPC transports** for VMess/VLESS/Trojan-go — how nodes survive behind CDNs.
4. **Shadowsocks 2022** (blake3-aes-128/256-gcm, SIP022) — a direct extension of the
   existing SIP004 implementation.

### P1 — tracer architecture (more valuable than any single protocol)

1. **UDP in the tracer** — rewrite `sendto` for DNS datagrams (optionally QUIC). Until
   then, HTTP/3-only endpoints and non-standard resolvers stay unreachable.
2. **`PTRACE_GET_SYSCALL_INFO`** — replaces the `Rax == -ENOSYS` hack and unlocks real
   386/arm (and riscv) support: the box gg itself never checked.
3. **Optional seccomp mode (`SECCOMP_RET_TRACE`)** — trap only `connect()` instead of
   every syscall; large overhead win for syscall-heavy apps (node, java).
4. **Bypass rules** (domain/CIDR/GeoIP) — today the rewrite is all-or-nothing (loopback
   and private ranges already bypass, which is the right base).
5. **Fuzz the parsers** (`link`, `sub`) — subscription payloads are untrusted input from
   a remote server; add race detector + real arm64 execution to CI.

### P2 — ecosystem / parity

1. **SIP003 plugins** (v2ray-plugin, shadow-tls, simple-obfs) — one interface covers an
   entire ecosystem and checks gg's unchecked `v2ray-plugin` box.
2. **Interactive TUI selector** — arrow-key node picker with measured latencies.
3. **Surge / Quantumult(X) subscription formats** — parity with gg's unchecked boxes.
4. Optional: Hysteria2 / TUIC (QUIC-based; changes the tool's dependency profile, so
   kept behind a build tag or separate module).
5. ShadowsocksR: not planned (dead protocol, no security fixes).
