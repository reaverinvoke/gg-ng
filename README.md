# gg-ng

**gg-ng** is a clean-room, next-generation rewrite of the [go-graft](https://github.com/daeuniverse/gg) idea: prefix any command to transparently route its TCP traffic through a proxy — no v2ray install, no LD_PRELOAD, no firewall rules.

```bash
gg-ng --node ss://Zm9vYmFy@example.com:8388 git clone https://github.com/torvalds/linux.git
```

Why **-ng** (like proxychains4-ng)? Because gg-ng fixes the classic limitations of ptrace-based redirectors:

| Limitation in gg / proxychains | gg-ng |
| --- | --- |
| Sequential node testing (50 nodes = 50 timeouts) | `--select fastest` races **all** nodes in parallel; `interactive` opens an arrow-key picker |
| Go programs dial from `clone()`-ed threads that escape the trace | `PTRACE_O_TRACECLONE/FORK` + `__WALL` follow **every** thread |
| Opaque binary config store | Human-readable TOML (`~/.config/gg-ng/config.toml`), atomic writes, `GG_*` env overrides |
| tcp-only core | Modern Shadowsocks AEAD (SIP004), Trojan, VLESS relays |
| Crash on exec traps | Correct PTRACE_EVENT_EXEC/CLONE handling; real traps still forwarded |

[README](README.md) | [中文文档](README_zh.md)


## GUI de escritorio (Wails v3) — estilo pywarp

La app de escritorio `ggng-gui` está construida con **Wails v3** (backend Go
+ WebKitGTK) y adapta los modos de [pywarp](https://github.com/saeedmasoudie/pywarp)
a este motor:

| Modo pywarp | Equivalente en gg-ng |
|---|---|
| Proxy local de WARP | **Proxy local**: SOCKS5 + HTTP en un puerto, con detección automática de protocolo |
| Split tunnel avanzado por app (sing-box) | **Aplicaciones**: lanza cualquier programa envuelto por el tracer ptrace de gg-ng, sin sing-box |
| Túnel completo del sistema | **Sistema completo**: proxy de sistema GNOME vía `gsettings` (un túnel TUN total requeriría root) |
| Compartir por LAN | casilla **Compartir en LAN** (bind 0.0.0.0) |
| Smart Route | **Probar nodo**: latencia + IP de salida a través del nodo activo (cloudflare trace) |

**Estado** — nodo activo, latencia, IP de salida y gestión de nodos/suscripciones:

<p align="center"><img src="docs/screenshots/estado.png" alt="Estado" width="720"></p>

**Modos** — proxy local / LAN / proxy del sistema, aplicaciones por-app y sistema completo:

<p align="center"><img src="docs/screenshots/modos.png" alt="Modos" width="720"></p>

**Aplicaciones** — lanzar programas con todo su tráfico TCP por el túnel:

<p align="center"><img src="docs/screenshots/apps.png" alt="Aplicaciones" width="720"></p>

**Registro** — log de actividad en vivo:

<p align="center"><img src="docs/screenshots/registro.png" alt="Registro" width="720"></p>

**Ajustes** — acentos de tema:

<p align="center"><img src="docs/screenshots/ajustes.png" alt="Ajustes" width="720"></p>

La lógica compartida vive en `gui/headless` (misma API que consume el
servidor REST sin cabeza `ggngd --serve`).
## How it works

gg-ng starts your command as a child and follows it with `ptrace`:

1. Every `connect()` syscall is inspected at syscall-entry (detected via the `Rax == -ENOSYS` x86-64 convention).
2. If the target should be proxied, a local relay listener is spun up and the child's `sockaddr` is rewritten in-place to point at it (the app never knows).
3. The relay dials the real target through your proxy node and splices the streams.
4. Loopback/private/multicast traffic and the proxy node itself bypass the rewrite by default.

All threads are followed (`PTRACE_O_TRACECLONE`, `waitpid(-1, __WALL)`), which is what makes Go programs work — the classic proxychains pain point (see [rofl0r/proxychains-ng#199](https://github.com/rofl0r/proxychains-ng/issues/199)).

## Platform support

| Platform | Backend | Status |
| --- | --- | --- |
| Linux amd64/arm64 | ptrace syscall tracer | ✅ stable |
| Windows amd64/arm64 | WinDivert NAT redirector | ✅ new in v0.3.0 |

**Windows**: gg-ng uses [WinDivert](https://github.com/basil00/WinDivert)
(clean-room integration, LGPL) to NAT the child's traffic to the local
relay — Windows has no ptrace. Run from an **elevated (Administrator)
terminal**; WinDivert installs its signed driver on first use. Ship
`WinDivert.dll`, `WinDivert64.sys` (or `WinDivert32.sys`) next to
`gg-ng.exe`, or use the release zip which bundles them. The whole child
process tree is tracked via a Job Object (it dies with gg-ng), and
grandchildren are redirected too.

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
| Shadowsocks AEAD | ✓ | ✓ | SIP002 links, SIP004 framing (aes-128/256-gcm, chacha20-ietf-poly1305, xchacha20), 2017-edition UDP |
| Shadowsocks 2022 | ✓ | ✓ | SIP022, blake3-aes-128/256-gcm, raw base64 PSK, per-session UDP |
| Shadowsocks stream | ✓ | — | rc4-md5, aes-*-cfb (legacy servers) |
| VMess | ✓ | ✓ | AEAD authentication (alterID=0), AES-128-GCM / ChaCha20-Poly1305 / none payloads |
| Trojan | ✓ | ✓ | TLS enforced (refuses to send the password in the clear), UDP ASSOCIATE (cmd 0x03) |
| VLESS | ✓ | — | spec header; REALITY support via uTLS (see below) |

**Transports:** TCP, WebSocket (RFC 6455 client, masked frames, wss) and
gRPC ("gun" framing over HTTP/2, h2c and TLS) for VMess / VLESS / Trojan nodes.

**REALITY** (VLESS/Trojan nodes with `security=reality&pbk=…&sid=…&fp=chrome`):
the ClientHello is built with uTLS (Chrome fingerprint), the auth session ID
is sealed per the reference server contract (HKDF-SHA256 over the x25519
shared secret, AES-GCM with the zeroed-hello as AAD), and the handshake is
validated end-to-end against the XTLS/REALITY reference server. XTLS Vision
flow padding is not implemented yet (plain VLESS works over REALITY).

**Plugins:** SIP003 (`?plugin=obfs-local;obfs=http;obfs-host=…`) launches the
plugin binary with the SS_* env contract and routes the stream through its
local SOCKS5 listener.

**Tracer:** PTRACE_GET_SYSCALL_INFO entry detection (arch-independent;
amd64/arm64 verified, 386/arm/riscv-ready) with the register-convention
fallback, `connect()`/`sendto()`/`sendmsg()` rewriting, a unified TCP+UDP
relay port, and per-target proxied UDP sessions. Optional seccomp mode
(`--seccomp` / `GG_SECCOMP=1`) installs a BPF filter so only
connect/sendto/sendmsg stop the tracee — for syscall-heavy programs this
removes nearly all ptrace stops.

Subscription formats: plain/base64 link lists, SIP008 JSON, Clash YAML (no
external YAML dependency), **Surge `[Proxy]`**, **Quantumult X
`[server_local]`**, legacy Quantumult (base64 KV).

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

- Linux only (ptrace); amd64 and arm64 verified. Entry detection uses
  PTRACE_GET_SYSCALL_INFO (portable to 386/arm/riscv, not yet exercised on CI).
- UDP rewriting covers `connect()`-bound sockets, `sendto()` and `sendmsg()`;
  datagrams ride per-target proxy sessions (SOCKS5 ASSOCIATE, SS UDP,
  SS2022 UDP, VMess cmd 0x02, Trojan UDP ASSOCIATE). VLESS has no UDP mode yet.
- REALITY with XTLS Vision flow padding is not implemented (plain VLESS
  over REALITY works).
- seccomp mode requires PR_SET_NO_NEW_PRIVS and is gated to amd64/arm64;
  other architectures silently fall back to full syscall tracing.
- Sudo drops the parent, so use `sudo gg-ng ...` (not `gg-ng sudo ...`), same as gg.

## Flags

```
-n, --node string          proxy share-link
    --subscription string   subscription URL
-s, --select string        first (default) | fastest | interactive (arrow-key picker)
    --seccomp              seccomp-accelerated tracing (GG_SECCOMP=1)
    --bypass-cidrs string  comma-separated CIDRs that bypass the proxy (GG_BYPASS_CIDRS)
-l, --loglevel string      trace|debug|info|warn|error
    --bypass-dns           never route DNS through the proxy
    --no-udp               disable UDP relay support
    --config string        explicit config file path
```

## License

MIT — see [LICENSE](LICENSE).

gg-ng is an independent clean-room implementation: only the public documentation and protocol specifications of the original tool were consulted, never its source code.

## Arquitectura: librería + CLI + GUI (go.work)

```
go.work
├── (raíz)  github.com/gg-ng/gg-ng      ← LA LIBRERÍA
│   ├── link/       parsing de share-links (ss/ss2022/trojan/vless/vmess/
│   │               ssh/socks/http), parámetros payload/proxy/key comunes
│   ├── transport/  tcp, tls/sni, REALITY (uTLS), ws, grpc, Vision XTLS,
│   │               payload HTTP (HTTPCustom), proxy CONNECT
│   ├── dialer/     protocolos: ss, ss2022, trojan, vless, vmess, ssh,
│   │               socks4/5, http
│   ├── localproxy/ servidor SOCKS4/4a/5 + HTTP CONNECT sobre cualquier
│   │               dialer (auto-detección del primer byte)
│   └── relay/ tracer/ mapper/ sub/ selector/ redirect/ exitcode/
│               config/ buildinfo/
├── cli/    github.com/gg-ng/gg-ng/cli  ← CLI (binario cli/cmd/gg-ng)
└── gui/    github.com/gg-ng/gg-ng/gui  ← GUI web (binario gui/cmd/ggng-gui)
           dashboard embebido + API REST (inicia/para proxies locales,
           prueba conectividad), consumiendo SOLO la librería raíz
```

La librería no importa ni a la CLI ni a la GUI; la GUI no importa la CLI.
`go build ./...` desde la raíz compila los tres módulos (workspace).

### Formatos HTTPCustom soportados

```
ssh://user:pass@host:22                      # SSH direct-tcpip
ssh://user@host:22?key=<pem|b64|path>&keypass=...
ssh://user:pass@host:22?payload=<...>&wait=ok          # inyección + SSH
vless://...?payload=GET / HTTP/1.1[crlf][crlf]&proxy=http://front:8080
```
Placeholders del payload: `[crlf] [cr] [lf] [lfcr] [tab] [method]
[protocol] [host] [port] [ua] [user] [pass] [auth] [rand] [rand=N]
[split] [delay=ms]`. Orden de la cadena: proxy CONNECT → TLS/SNI →
payload → protocolo. `ggng-gui --listen 127.0.0.1:7654` y abre el panel.
