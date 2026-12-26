# ROADMAP

Status as of v0.2.0, mapped against the [gg (go-graft) support list](https://github.com/daeuniverse/gg#support-list)
(verified from its README — note gg has no literal "roadmap" section; its uncheck-marked
boxes are Linux/386, Shadowsocks v2ray-plugin, and the Surge/Quantumult subscription formats).

## Parity with gg

| gg item | gg-ng | Notes |
| --- | :-: | --- |
| HTTP(S) CONNECT | ✅ | Proxy-Authorization supported |
| SOCKS4 / 4a / 5 | ✅ | RFC 1928/1929; UDP ASSOCIATE in the dialer |
| Shadowsocks AEAD + stream | ✅ | SIP002/SIP004; xchacha20 beyond gg |
| Shadowsocks 2022 | ✅ | v0.2.0: SIP022 TCP + per-session UDP, raw base64 PSK |
| ShadowsocksR | ❌ | intentionally out of scope (legacy) |
| VMess (AEAD, alterID=0) | ✅ | v0.2.0: spec-accurate AEAD auth, AES-128-GCM/ChaCha20 payloads, UDP (cmd 0x02) |
| VLESS | ⚠️→✅ | protocol ✓, **REALITY ✓** (uTLS Chrome fingerprint; handshake validated against the XTLS/REALITY reference server). Vision flow padding not implemented |
| VMess/VLESS transports: TCP, WS, TLS, GRPC | ✅ | v0.2.0: WS (RFC 6455) and gRPC (gun/h2) transports dial for VMess/VLESS/Trojan |
| Trojan / Trojan-go | ✅ | trojan-gfw ✓ + ws/grpc transports + UDP ASSOCIATE |
| UDP | ✅ | v0.2.0: tracer rewrites connect()/sendto()/sendmsg(); unified TCP+UDP relay port; per-target proxied UDP sessions (SOCKS5/SS/SS2022/VMess/Trojan) |
| Linux/386 | ⚠️ | tracer now uses PTRACE_GET_SYSCALL_INFO (arch-independent); 386/arm not yet exercised on CI |
| interactive node selector (TUI) | ✅ | v0.2.0: arrow-key picker over latency-sorted nodes (non-TTY falls back to first) |
| `cache_last_node`, `test_node_before_use` | ✅ | |
| Base64 / Clash / SIP008 subscriptions | ✅ | no external YAML dependency |
| Surge / Quantumult(X) subscriptions | ❌ | unchecked in gg too |

**v0.3.0: Windows support (WinDivert NAT + Job Object, no ptrace needed)** — see README "Platform support".

**gg-ng advantages over gg:** parallel node racing (`--select fastest`), correct
multi-thread tracer (`TRACECLONE/FORK` + `__WALL` + `PTRACE_EVENT_EXEC`), human-readable
TOML config + `GG_*` env overrides, CI + goreleaser for amd64/arm64/386/arm, bilingual docs.

## Priorities

### P0 — protocol coverage — DONE in v0.2.0

1. ~~VMess AEAD (alterID=0)~~ ✅
2. ~~REALITY + uTLS for VLESS~~ ✅ (Vision flow padding still open)
3. ~~WS and gRPC transports~~ ✅
4. ~~Shadowsocks 2022~~ ✅

### P1 — tracer architecture — mostly DONE in v0.2.0

1. ~~UDP in the tracer~~ ✅ (connect/sendto/sendmsg rewriting; DNS + QUIC datagrams relay)
2. ~~`PTRACE_GET_SYSCALL_INFO`~~ ✅ (register-convention fallback kept)
3. ~~Optional seccomp mode (`SECCOMP_RET_TRACE`)~~ ✅ (`--seccomp` / GG_SECCOMP=1; amd64/arm64)
4. **Bypass rules**: CIDR lists shipped (`--bypass-cidrs` / bypass.cidrs); GeoIP (mmdb)
   and domain rules remain open (domain rules need DNS handling).
5. **Fuzz the parsers**: fuzz targets shipped (link, sub; 20s smoke runs in dev); race
   detector + arm64 build jobs added to CI; full arm64 *execution* in CI still open.

### Still open (v0.3 candidates)

1. XTLS Vision flow padding (REALITY+vision servers).
2. VLESS UDP (needs the vless UDP mode Xray implements via mux).
3. GeoIP (mmdb) bypass rules + domain-based bypass with DNS handling.
4. arm64/riscv execution in CI (currently build+vet only).

### P2 — ecosystem / parity

1. **SIP003 plugins** (v2ray-plugin, shadow-tls, simple-obfs) — one interface covers an
   entire ecosystem and checks gg's unchecked `v2ray-plugin` box.
2. **Interactive TUI selector** — arrow-key node picker with measured latencies.
3. **Surge / Quantumult(X) subscription formats** — parity with gg's unchecked boxes.
4. Optional: Hysteria2 / TUIC (QUIC-based; changes the tool's dependency profile, so
   kept behind a build tag or separate module).
5. ShadowsocksR: not planned (dead protocol, no security fixes).
