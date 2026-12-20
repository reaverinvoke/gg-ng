# gg-ng

**gg-ng** is a clean-room, next-generation rewrite of the [go-graft](https://github.com/daeuniverse/gg) idea: prefix any command to transparently route its TCP traffic through a proxy — no v2ray install, no LD_PRELOAD, no firewall rules.

```bash
gg-ng --node ss://Zm9vYmFy@example.com:8388 git clone https://github.com/torvalds/linux.git
```

Why **-ng** (like proxychains4-ng)? Because gg-ng fixes the classic limitations of ptrace-based redirectors:

| Limitation in gg / proxychains | gg-ng |
| --- | --- |
| Sequential node testing (50 nodes = 50 timeouts) | `--select fastest` races **all** nodes in parallel and picks the lowest latency |
| Go programs dial from `clone()`-ed threads that escape the trace | `PTRACE_O_TRACECLONE/FORK` + `__WALL` follow **every** thread |
| Opaque binary config store | Human-readable TOML (`~/.config/gg-ng/config.toml`), atomic writes, `GG_*` env overrides |
| tcp-only core | Modern Shadowsocks AEAD (SIP004), Trojan, VLESS relays |
| Crash on exec traps | Correct PTRACE_EVENT_EXEC/CLONE handling; real traps still forwarded |

[README](README.md) | [中文文档](README_zh.md)

## How it works

gg-ng starts your command as a child and follows it with `ptrace`:

1. Every `connect()` syscall is inspected at syscall-entry (detected via the `Rax == -ENOSYS` x86-64 convention).
2. If the target should be proxied, a local relay listener is spun up and the child's `sockaddr` is rewritten in-place to point at it (the app never knows).
3. The relay dials the real target through your proxy node and splices the streams.
4. Loopback/private/multicast traffic and the proxy node itself bypass the rewrite by default.

All threads are followed (`PTRACE_O_TRACECLONE`, `waitpid(-1, __WALL)`), which is what makes Go programs work — the classic proxychains pain point (see [rofl0r/proxychains-ng#199](https://github.com/rofl0r/proxychains-ng/issues/199)).

## Install

```bash
go install github.com/gg-ng/gg-ng/cmd/gg-ng@latest
```

Or build from source (Go 1.24+):

```bash
make            # builds ./gg-ng
make install    # installs to /usr/local/bin (or GOBIN)
```

## Usage

**One-off with a share-link:**

```bash
gg-ng --node ss://Zm9vYmFy@example.com:8388 curl https://ifconfig.me
gg-ng -n socks5://user:pass@proxy:1080 pip install torch
gg-ng -n trojan://pw@host:443?sni=cdn.example.com git pull
```

**With a subscription** (base64 link lists, SIP008 JSON, Clash YAML — auto-detected):

```bash
gg-ng --subscription https://example.com/sub curl https://ifconfig.me
gg-ng -s fastest --subscription https://example.com/sub docker pull caddy
```

**Persist settings** (TOML under `~/.config/gg-ng/config.toml`):

```bash
gg-ng config -w subscription.link=https://example.com/sub
gg-ng config -w node=ss://Zm9vYmFy@example.com:8388
gg-ng config                 # list all
gg-ng config -u node         # unset (back to default)
gg-ng curl https://ifconfig.me   # now uses the stored node
```

**Environment overrides:** `GG_NODE`, `GG_SUBSCRIPTION`, `GG_SELECT`, `GG_LOG_LEVEL`, `GG_NO_UDP`, `GG_CONFIG`.

**Shell session mode:**

```bash
gg-ng bash     # the whole shell is traced; every command goes through the proxy
```

## Supported protocols

| Protocol | TCP | UDP | Notes |
| --- | :-: | :-: | --- |
| SOCKS5 | ✓ | ✓ | RFC 1928, user/pass auth (RFC 1929), UDP ASSOCIATE |
| SOCKS4 / 4a | ✓ | — | hostname-in-band for 4a |
| HTTP(S) CONNECT | ✓ | — | Proxy-Authorization |
| Shadowsocks AEAD | ✓ | — | SIP002 links, SIP004 framing (aes-128/256-gcm, chacha20-ietf-poly1305, xchacha20), HKDF-SHA1 subkeys |
| Shadowsocks stream | ✓ | — | rc4-md5, aes-*-cfb (legacy servers) |
| Trojan | ✓ | — | TLS enforced (refuses to send the password in the clear), SNI, ws/grpc params parsed |
| VLESS | ✓ | — | spec header, XTLS `flow` passed through |

Subscription formats: plain/base64 link lists, SIP008 JSON, Clash YAML (no external YAML dependency).

## Flags

```
-n, --node string          proxy share-link
    --subscription string   subscription URL
-s, --select string        first (default) | fastest | interactive (falls back to first for now, see ROADMAP.md)
-l, --loglevel string      trace|debug|info|warn|error
    --bypass-dns           never route DNS through the proxy
    --no-udp               disable UDP relay support
    --config string        explicit config file path
```

## Limitations

- Linux only (ptrace); amd64/arm64 (enter detection uses the x86-64 `Rax == -ENOSYS` convention today — porting to other arches needs the PTRACE_GET_SYSCALL_INFO op).
- Only AF_INET/AF_INET6 stream `connect()` is rewritten; `sendto()` UDP rewriting (DNS) is not wired yet — use `--bypass-dns` semantics meanwhile.
- Sudo drops the parent, so use `sudo gg-ng ...` (not `gg-ng sudo ...`), same as gg.

## License

MIT — see [LICENSE](LICENSE).

gg-ng is an independent clean-room implementation: only the public documentation and protocol specifications of the original tool were consulted, never its source code.
