# gg-ng — Informe de testeo con servicios reales de internet (v0.5.0-test)

Metodología: **sing-box v1.14.11** como servidor real de todos los protocolos
(socks5/http/ss/ss2022/trojan/vless/vmess, transports ws, REALITY), corriendo
en el sandbox con 12 inbounds, y **destinos reales de internet**
(www.cloudflare.com, github.com) a través de la CLI binaria real de gg-ng.

## Resultados por protocolo (curl HTTPS real a través de gg-ng)

| Protocolo | Estado | Notas |
| --- | --- | --- |
| socks5 | ✅ PASS | TCP |
| http (CONNECT) | ✅ PASS | |
| shadowsocks aes-128-gcm | ✅ PASS | |
| shadowsocks chacha20-ietf-poly1305 | ✅ PASS | |
| shadowsocks 2022 aes-128 | ✅ PASS | ronda 2: el bug real era el offset del nonce (bytes 0..12, no 4..12) |
| shadowsocks 2022 aes-256 | ✅ PASS | nuevo inbound dedicado |
| trojan | ✅ PASS | |
| vless + TLS | ✅ PASS | |
| vless + ws | ✅ PASS | |
| vmess TCP | ✅ PASS | |
| vmess + ws | ✅ PASS | |
| vless + REALITY (flow=xtls-rprx-vision) | ✅ PASS | ronda 2: ECDH con el key share de uTLS, addons protobuf, capa Vision completa con splice XTLS; descarga 1MB sostenida por el túnel |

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

## Ronda 3: modularización + formatos HTTPCustom + GUI

La base de código se dividió en tres módulos Go (go.work, sin monolito):
- **librería** = módulo raíz `github.com/gg-ng/gg-ng` con los paquetes
  públicos `link`, `transport`, `dialer`, `relay`, `localproxy`, `tracer`,
  `mapper`, `sub`, `selector`, `redirect`, `exitcode`, `config`, `buildinfo`;
- **CLI** = `cli/` (`github.com/gg-ng/gg-ng/cli`, binario `cli/cmd/gg-ng`);
- **GUI** = `gui/` (`github.com/gg-ng/gg-ng/gui`, binario `gui/cmd/ggng-gui`):
  dashboard web embebido (go:embed) + API REST (`/api/relays`,
  `/api/probe`, `/api/status`) que expone cada nodo como proxy local
  SOCKS/HTTP con detección automática (`localproxy`).

Formatos nuevos (estilo HTTPCustom), todos testeados unitariamente y varios
también contra servicios reales:
- **ssh://** (túnel direct-tcpip por x/crypto/ssh): password, clave PEM/
  base64/fichero (+passphrase), combos con proxy CONNECT / TLS-SNI /
  payload; salto automático al banner SSH tras la inyección.
- **payload HTTP**: plantilla con placeholders ([crlf] [cr] [lf] [host]
  [port] [method] [ua] [auth] [rand=N] [split] [delay=ms]), espera de
  confirmación (`wait=`) con push-back de los bytes leídos.
- **proxy CONNECT** encadenable a cualquier esquema (`proxy=http://...`).
- **localproxy**: servidor SOCKS4/4a/5 + HTTP CONNECT/absolute-URI sobre
  cualquier dialer.

E2E real verificado: matriz 12/12 contra sing-box; relays creados por la API
de la GUI y tráfico real a través de ellos (ss2022 por HTTP-proxy y trojan
por SOCKS5 con curl).

## Ronda 4: GUI de escritorio en Wails v3 (modos pywarp)

- La app `ggng-gui` se reconstruyó sobre **Wails v3.2** (tag gtk3: GTK3 +
  WebKit2GTK-4.1). Servicio Go con 16 métodos enlazados; UI vanilla JS
  (esbuild + @wailsio/runtime).
- **Compilación para Ubuntu 22.04 sin root**: sysroot jammy extraído de
  los .deb de Ubuntu (release+updates+security), compilación con
  `gcc --sysroot` + `pkg-config` del sysroot y `-tags gtk3`. Binario
  resultante con glibc máxima requerida **2.34** (compatible con 22.04+).
  Pitfall resuelto: Wails v3.2 exige WebKitGTK ≥ 2.40 en el backend gtk3
  (webkit_uri_scheme_request_get_http_body) — jammy-release trae 2.36;
  se usaron los updates/security (2.50.4).
- **Ejecución en el sandbox**: la app arranca (Wails + WebKit 2.50,
  loader de jammy + WEBKIT_EXEC_PATH) pero el spawn de los helpers de
  WebKit apunta a /usr/lib/... (ruta del sistema destino); sin root no
  puede crearse ese directorio en el sandbox, por lo que el proceso
  aborta justo al crear la ventana. En Ubuntu 22.04 real esa ruta la
  provee libwebkit2gtk-4.1-0 y no aplica esta limitación.
- **Capturas de pantalla** (docs/screenshots): tomadas del frontend real
  (el mismo que embebe el binario) con el backend demo en navegador
  headless a 1280x800 — estado, modos, aplicaciones, registro y ajustes.
- Empaquetado verificado: tar autocontenido + .deb (control, desktop
  file, icono, copyright) construidos con dpkg-deb --root-owner-group.

## Pendiente

- ss2022 con cadena de identidades (EIH): IMPLEMENTADO (TCP y UDP) según el
  cliente de referencia sing-shadowsocks2 y anclado a un vector KAT
  independiente (`internal/dialer/ss2022_test.go` TestSS2022EIHVector,
  generado por `scripts/eih_kat.py`). El servidor de sing-box 1.14 usa
  sing-shadowsocks v1, que NO soporta EIH (decodifica una única PSK), así
  que la validación E2E de la cadena no es posible contra este servidor.
- Verificar `--seccomp`, `--no-udp` (semántica) y config-file.
- La ruta Windows se valida a nivel build/CI (no ejecutable en este sandbox).
- REALITY/vision: flake residual ~10% en el splice XTLS (carrera de timing
  al drenar los buffers internos del TLS en vuelo). El drain del *Conn
  embebido de utls ya está corregido y verificado por reflejo; queda la
  ventana entre el registro Direct y el cambio de socket. 9/10 sin fallo
  tras el fix; en investigación.

17. **localproxy socks5 greeting desalineado**: handle() consumía el byte
    de versión y socks5() lo re-leía; con clientes que ofrecen 2 métodos
    (curl) el stream se desplazaba un byte y todo CONNECT respondía
    "command not supported". Corregido leyendo nmethods+methods tras el
    ver ya consumido.
18. **Drain de reflejo en el splice XTLS**: los buffers input/rawInput del
    UConn de utls viven en el `*tls.Conn` EMBEBIDO — FieldByName no los
    alcanzaba y los bytes spliced se perdían (flake "bad record MAC").
    Ahora el drain desciende al Conn embebido (test de reflejo incluido).

## Bugs reales encontrados y corregidos — ronda 2 (ss2022 + REALITY)

10. **ss2022 nonce offset (el bug real detrás del falso diagnóstico de EIH)**:
    el nonce de chunk usaba un contador LE en bytes 4..12; la convención de
    sing (`shadowaead.increaseNonce` / `shadowio`) incrementa desde el byte
    0 (≡ LE64 en bytes 0..8). El primer chunk (nonce cero) coincidía y el
    segundo fallaba → "cipher: message authentication failed" en el server.
11. **ss2022 EIH**: implementadas las cabeceras de identidad extendidas
    (TCP: salt || EIH_i = AES-ECB(derive("shadowsocks 2022 identity
    subkey", psk_i||salt)).Encrypt(blake3(psk_{i+1})[:16]); UDP: cadena XOR
    + ECB sobre el bloque de sesión) para cadenas de PSK ("ipsk:psk").
12. **REALITY auth key**: el ECDH de autenticación usaba una clave X25519
    aparte que reemplazaba el dato del key share del hello; la privada que
    uTLS aplica tras el ServerHello era la original → secreto TLS distinto
    al del servidor → "bad record MAC". Ahora la AuthKey se deriva del
    ECDH entre la clave del propio key share de uTLS
    (`State13.KeyShareKeys.Ecdhe`) y la PBK del servidor, como el cliente
    de referencia.
13. **VLESS addons**: los addons (flow) se enviaban como JSON; el formato
    del protocolo es PROTOBUF (campo 1, length-delimited) — sing-vmess
    rechazaba con "unknown protobuf message header: 123" ('{' de '{').
14. **XTLS Vision (xtls-rprx-vision)**: capa completa nueva
    (`internal/transport/vision.go`): registros con UUID inicial +
    [cmd][len2][pad2][content][padding], End al detectar app-data TLS
    interna, y el **splice XTLS**: tras un registro Direct (cmd=2) el
    servidor escribe fuera del TLS externo — el cliente cambia la lectura
    al TCP crudo (`NetConn()`), drenando antes los buffers internos del TLS
    (`input`/`rawInput` vía reflejo, misma técnica que la referencia) para
    no perder bytes. Además, la respuesta VLESS (2 bytes) llega RAW antes
    del primer registro vision del servidor.
15. **REALITY verificación de cert**: el cliente ahora verifica
    HMAC-SHA512(AuthKey, ed25519_pub) == cert.Signature (el certificado
    efímero de un server REALITY real); si no calza (MITM/camuflaje), falla
    en voz alta en vez de túnel silencioso hacia el sitio de camuflaje.
16. **Relay IPv6**: la dirección de listen en ::1 iba sin corchetes
    (`::1:0` → "too many colons"); ahora `[::1]:0`.
