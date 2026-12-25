# gg-ng

**gg-ng** 是 [go-graft](https://github.com/daeuniverse/gg) 思想的净室（clean-room）重写与下一代实现：在任何命令前加前缀，即可透明地把它的 TCP 流量转发到代理 —— 无需安装 v2ray，无需 LD_PRELOAD，无需防火墙规则。

```bash
gg-ng --node ss://Zm9vYmFy@example.com:8388 git clone https://github.com/torvalds/linux.git
```

为什么叫 **-ng**（如同 proxychains4-ng）？因为 gg-ng 修复了 ptrace 类转发工具的经典缺陷：

| gg / proxychains 的局限 | gg-ng |
| --- | --- |
| 顺序测试节点（50 个节点 = 50 次超时） | `--select fastest` **并行竞速**全部节点，选延迟最低者 |
| Go 程序从 `clone()` 出的线程发起连接，逃过追踪 | `PTRACE_O_TRACECLONE/FORK` + `__WALL` 追踪**每一个**线程 |
| 不可读的二进制配置存储 | 人类可读的 TOML（`~/.config/gg-ng/config.toml`），原子写入，`GG_*` 环境变量覆盖 |
| 仅支持老协议 | 现代 Shadowsocks AEAD（SIP004）、Trojan、VLESS |
| exec trap 处理不当导致崩溃/卡死 | 正确的 PTRACE_EVENT_EXEC/CLONE 处理，真实 trap 照常转发 |

[English](README.md) | [中文文档](README_zh.md)

## 工作原理

gg-ng 把你的命令作为子进程启动，并用 `ptrace` 跟随它：

1. 在 syscall-entry（以 x86-64 的 `Rax == -ENOSYS` 约定判定）拦截每个 `connect()`。
2. 若目标需要走代理，就启动一个本地中继监听器，并把子进程的 `sockaddr` 原地改写指向它（应用毫无感知）。
3. 中继通过你的代理节点拨号真实目标，双向转发流量。
4. 回环 / 内网 / 组播流量以及代理节点本身默认直连。

全部线程都会被跟随（`PTRACE_O_TRACECLONE`、`waitpid(-1, __WALL)`）—— 这正是 Go 程序能工作的关键，也是 proxychains 的经典痛点（见 [rofl0r/proxychains-ng#199](https://github.com/rofl0r/proxychains-ng/issues/199)）。

## 平台支持

| 平台 | 后端 | 状态 |
| --- | --- | --- |
| Linux amd64/arm64 | ptrace 系统调用跟踪 | ✅ 稳定 |
| Windows amd64/arm64 | WinDivert NAT 重定向器 | ✅ v0.3.0 新增 |

**Windows**：gg-ng 通过 [WinDivert](https://github.com/basil00/WinDivert)
（净室集成，LGPL 许可）把子进程流量 NAT 到本地中继 —— Windows 没有
ptrace。请以**管理员终端**运行；WinDivert 会在首次使用时安装其签名
驱动。需将 `WinDivert.dll`、`WinDivert64.sys`（或 `WinDivert32.sys`）
放在 `gg-ng.exe` 同目录，或直接使用已捆绑这些文件的 release 压缩包。
子进程树通过 Job Object 跟踪（随 gg-ng 一起退出），孙进程同样会被
重定向。

## 安装

```bash
go install github.com/gg-ng/gg-ng/cmd/gg-ng@latest
```

或从源码构建（Go 1.24+）：

```bash
make            # 生成 ./gg-ng
make install    # 安装到 /usr/local/bin（或 GOBIN）
```

## 用法

**一次性使用 share-link：**

```bash
gg-ng --node ss://Zm9vYmFy@example.com:8388 curl https://ifconfig.me
gg-ng -n socks5://user:pass@proxy:1080 pip install torch
gg-ng -n trojan://pw@host:443?sni=cdn.example.com git pull
```

**配合订阅**（base64 链接列表、SIP008 JSON、Clash YAML —— 自动识别）：

```bash
gg-ng --subscription https://example.com/sub curl https://ifconfig.me
gg-ng -s fastest --subscription https://example.com/sub docker pull caddy
```

**持久化配置**（TOML，位于 `~/.config/gg-ng/config.toml`）：

```bash
gg-ng config -w subscription.link=https://example.com/sub
gg-ng config -w node=ss://Zm9vYmFy@example.com:8388
gg-ng config                 # 列出全部
gg-ng config -u node         # 删除某项（回到默认值）
gg-ng curl https://ifconfig.me   # 之后直接使用已保存的节点
```

**环境变量覆盖：** `GG_NODE`、`GG_SUBSCRIPTION`、`GG_SELECT`、`GG_LOG_LEVEL`、`GG_NO_UDP`、`GG_CONFIG`。

**整个 shell 会话模式：**

```bash
gg-ng bash     # 整个 shell 被追踪，其中所有命令都走代理
```

## 支持的协议

| 协议 | TCP | UDP | 说明 |
| --- | :-: | :-: | --- |
| VMess | ✓ | ✓ | AEAD 认证（alterID=0），AES-128-GCM / ChaCha20 / none |
| Shadowsocks 2022 | ✓ | ✓ | SIP022，blake3-aes-128/256-gcm |
| SOCKS5 | ✓ | ✓ | RFC 1928，用户名/密码认证（RFC 1929），UDP ASSOCIATE |
| SOCKS4 / 4a | ✓ | — | 4a 支持带内主机名 |
| HTTP(S) CONNECT | ✓ | — | Proxy-Authorization |
| Shadowsocks AEAD | ✓ | — | SIP002 链接、SIP004 加密帧（aes-128/256-gcm、chacha20-ietf-poly1305、xchacha20）、HKDF-SHA1 子密钥 |
| Shadowsocks 流式 | ✓ | — | rc4-md5、aes-*-cfb（旧服务器） |
| Trojan | ✓ | — | 强制 TLS（拒绝明文发送密码）、SNI、解析 ws/grpc 参数 |
| VLESS | ✓ | — | 规范头部、透传 XTLS `flow` |

订阅格式：纯文本/base64 链接列表、SIP008 JSON、Clash YAML（不依赖外部 YAML 库）。

## 命令行参数

```
-n, --node string          代理 share-link
    --subscription string   订阅 URL
-s, --select string        first（默认）| fastest | interactive（暂回退为 first，见 ROADMAP.md）
-l, --loglevel string      trace|debug|info|warn|error
    --bypass-dns           DNS 永不走路由代理
    --no-udp               禁用 UDP 中继
    --config string        显式指定配置文件路径
```

## 已知限制

- 仅支持 Linux（ptrace）；amd64/arm64（入参检测目前使用 x86-64 的 `Rax == -ENOSYS` 约定，移植到其他架构需改用 PTRACE_GET_SYSCALL_INFO）。
- 目前只改写 AF_INET/AF_INET6 的流式 `connect()`；`sendto()` 的 UDP 改写（含 DNS）尚未接线 —— 期间请使用 `--bypass-dns` 语义。
- sudo 会丢弃父进程关系，请使用 `sudo gg-ng ...`（而不是 `gg-ng sudo ...`），与 gg 相同。

## 许可证

MIT —— 见 [LICENSE](LICENSE)。

gg-ng 是独立的净室实现：仅参考了原工具的公开文档与协议规范，从未阅读其源代码。
