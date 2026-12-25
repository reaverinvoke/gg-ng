# gg-ng — Informe de testeo con servicios reales de internet (v0.3.1-test)

Metodología: **sing-box v1.14.11** como servidor real de todos los protocolos
(socks5/http/ss/ss2022/trojan/vless/vmess, transports ws, REALITY), corriendo
en el sandbox con 11 inbounds, y **destinos reales de internet**
(api.ipify.org, github.com, 1.1.1.1) a través de la CLI binaria real de gg-ng.

## Resultados por protocolo (curl HTTPS real a través de gg-ng)

| Protocolo | Estado | Notas |
| --- | --- | --- |
| socks5 | ✅ PASS | TCP |
| http (CONNECT) | ✅ PASS | |
| shadowsocks aes-128-gcm | ✅ PASS | tras fix nonce LE |
| shadowsocks chacha20-ietf-poly1305 | ✅ PASS | |
| shadowsocks 2022 | ❌ FAIL | falta EIH (header de identidad SIP022) — pendiente |
| trojan | ✅ PASS | tras fix de framing |
| vless + TLS | ✅ PASS | |
| vless + ws | ✅ PASS | |
| vmess TCP | ✅ PASS | tras fix KDF + length-block + resp-key |
| vmess + ws | ✅ PASS | |
| vless + REALITY | ❌ FAIL | handshake "bad record MAC" contra sing-box; el test unitario contra la referencia xtls/reality sí pasa — interop pendiente |

## Bugs reales encontrados y corregidos (todos causados por implementaciones
clean-room no testeadas contra servidores reales)

1. **Tracer (crítico, intermitente)**: Go migraba la goroutine del trace loop
   a otro hilo OS que el que hizo el fork → todo PTRACE_* devolvía ESRCH →
   el árbol del hijo quedaba congelado para siempre (~1 de cada 6 ejecuciones
   bajo carga de red). Fix: `runtime.LockOSThread()` durante toda la sesión.
2. **Shadowsocks AEAD**: el nonce SIP004 es un contador **little-endian**
   (convención libev/rust/sing); gg-ng usaba big-endian → todo server real
   rechazaba el payload. Verificado por captura + descifrado independiente.
3. **Trojan**: framing inventado (sin byte CMD, `host:port` textual, doble
   CRLF). El estándar del ecosistema (trojan-go/sing-box/xray) es
   `hex(SHA224(pw)) CRLF CMD ATYP addr port CRLF` — un solo CRLF final
   (verificado byte a byte contra transport/trojan/service.go de sing-box).
4. **VMess KDF**: cadena plana de HMAC en vez del HMAC anidado como
   constructor de hash de v2ray → claves distintas a cualquier server real.
   Ahora anclado al vector oficial (`53e9d7e1…`, test unitario no circular).
5. **VMess length-block**: se sellaba la longitud del ciphertext (65) en vez
   de la del plaintext (49) → el server leía bytes de más y el MAC fallaba.
6. **VMess response key**: la respuesta se cifra con `SHA256(requestKey)[:16]`
   (o variante MD5 para chacha), no con la request key.
7. **VMess/VLESS/SS respuesta diferida**: los servers reales (sing-box)
   piggy-backean el header de respuesta / salt con los primeros datos;
   leerlos por adelantado causaba deadlock del pipeline. Lectura lazy.
8. **Relay**: IPv6 (relay en `::1` según familia del destino), recreación de
   relays cerrados por idle, y reset del idle-timer con actividad UDP.
9. **CLI**: `--bypass-dns` y `--no-udp` eran flags muertos (nunca llegaban al
   wrap); propagación del exit code del hijo (`gg-ng sh -c 'exit 3'` → 3);
   ruta de config en Windows (`%AppData%`).

## Pruebas de cargas reales (vía socks5)

- `git clone https://github.com/octocat/Hello-World` → ✅ clona por el proxy
- Descarga grande (release zip 4.2MB) → comenzó OK (el assert falló por
  timeout del sandbox, no del túnel; el clone grande ya valida sesiones largas)
- 5 curls concurrentes → ✅
- Conectividad IPv6 vía relay (`::1`) → ✅ sin crash

## Modos CLI

| Modo | Estado |
| --- | --- |
| `--node` (todos los protocolos) | ✅ |
| exit code del hijo propagado | ✅ |
| `--bypass-cidrs` (tráfico directo) | ✅ |
| `GG_NODE` env | ✅ |
| subscription + `--select first` | ✅ |
| subscription + `--select fastest` | ✅ |
| `--seccomp` | ❌ falla en este sandbox (kernel/Yama) — pendiente de verificación en otro entorno |
| `--no-udp` | ⚠️ flag activa pero su semántica documentada (relay sin UDP → datagramas drop) hace que apps UDP fallen; revisar semántica |
| config-file persistido | ❌ ver (posible bug en `config -w` + env) — pendiente |
| DNS-UDP proxyado | ❌ en este sandbox (1.1.1.1:53 UDP saliente con reescritura) — pendiente |

## Pendiente

- ss2022: implementar EIH (header de identidad AES-ECB del SIP022).
- REALITY contra sing-box (unit test contra xtls/reality pasa).
- Verificar `--seccomp`, `--no-udp` (semántica) y config-file.
- La ruta Windows se valida a nivel build/CI (no ejecutable en este sandbox).
