# MoleSSH 使用说明

本文面向 [Release](https://github.com/TonyBeen/molessh/releases) 中的 `molessh` 和 `molesshd` 程序。不同版本的选项以对应程序的 `--help` 输出为准。

## 程序与下载

- **`molesshd`**：运行在需要被访问的设备上，负责接收连接并桥接到本机 SSH 服务，或提供 PTY 终端。
- **`molessh`**：运行在控制端，用于连接设备、传输文件、本地 TCP 端口转发和作为 OpenSSH 代理。

根据操作系统和 CPU 架构选择 Release 中对应文件。Windows 使用 `.exe`；Linux 和 macOS 下载后可重命名并添加执行权限：

```sh
chmod +x ./molessh ./molesshd
./molessh --version
./molesshd --version
```

若下载的文件带平台后缀，请先替换为实际文件名，或重命名为上述名称。将程序放入 `PATH` 后，下文命令中的 `./` 可省略。Windows PowerShell 中可使用 `./molessh.exe --version`。macOS 程序如未经过 Apple 公证，首次运行可能需要在系统设置中确认打开，具体以系统提示为准。

Release 提供 `SHA256SUMS` 时，可在文件所在目录核对下载结果。Linux 使用 `sha256sum -c SHA256SUMS`；macOS 使用 `shasum -a 256 -c SHA256SUMS`。仅下载部分文件时，其他文件会提示不存在，应检查已下载文件对应的结果。

## 工作方式

节点连接支持 TCP、uTP 以及 IPv4、IPv6。程序包含调用在线服务 HTTP API 的客户端，用于节点发现等流程；具体可用性和默认配置以所下载的 Release 为准。也可以直接使用可达的 IP 或域名连接，关闭受控端的 P2P 功能。

P2P 连接的结果受双方网络、NAT、防火墙和服务可用性影响；UPnP 需要网关支持且允许映射。SSH 模式还需要受控端运行 SSH 服务，并使用该服务的用户名、密码或 SSH 密钥登录。

## 配置文件与身份密钥

默认目录如下；Windows 路径可在资源管理器地址栏直接输入。

| 系统 | 配置目录 |
| --- | --- |
| Linux / macOS | `~/.config/molessh/`；如果设置了 `XDG_CONFIG_HOME`，则为 `$XDG_CONFIG_HOME/molessh/` |
| Windows | `%APPDATA%\molessh\` |

受控端配置为 `config.yaml`，控制端配置为 `client.yaml`；默认目录身份密钥为 `identity.key`。可以用 `-c` 指定其他配置文件，或用 `--identity-key` 指定身份密钥。

**`identity.key` 是包含私钥材料的目录身份文件**，程序由它派生稳定公钥和节点身份；它不是 SSH 登录密钥。请安全备份，不要公开或通过不安全的渠道传输。Tracker 节点发现模式下，将受控端使用的身份文件安全复制到控制端；多个受控端可以各用不同身份文件，在控制端分别配置。SSH 登录所用的 `-i` 密钥与此文件不同。配置文件中的身份文件相对路径以该配置文件所在目录为基准，例如 `identity_key: "identity.key"` 指向配置文件同目录；`~/` 使用运行用户的主目录。命令行 `--identity-key` 的相对路径以当前工作目录为基准。

可以预先生成身份文件：

```sh
./molesshd keygen -o /安全目录/identity.key
# 控制端也可以使用 molessh keygen -o 路径
```

未指定 `-o` 时使用默认身份文件路径。已有文件时不要使用 `-f`，除非确定要覆盖：更换密钥会改变由它派生的身份。首次启动受控端时程序也会按需要创建身份文件。

## 快速开始：通过节点名连接

1. 在受控设备启动 SSH 服务，确认本机 SSH 用户可以登录。
2. 启动受控端，例如：

   ```sh
   ./molesshd --node-id test
   ```

   首次启动若配置文件不存在，程序会创建默认配置并生成 `auth_token`。`--node-id` 是本次启动的覆盖值；要固定节点名，请在 `config.yaml` 的 `daemon.node_id` 中保存。保留该配置和身份文件。
3. 将受控端的 `identity.key` 安全复制到控制端默认配置目录，或通过 `--identity-key` 指定其路径。受控端配置了 `auth_token` 时，也要将相同令牌填入控制端 `client.yaml` 的 `auth_token`，或通过环境变量 `MOLESSH_TOKEN` 提供。
4. 在控制端执行：

   ```sh
   ./molessh alice@test -m ssh
   # 指定 SSH 登录私钥：
   ./molessh alice@test -m ssh -i ~/.ssh/id_ed25519
   ```

将 `alice`、`test` 换成实际 SSH 用户和节点名。首次连接时认真核对程序显示的身份或主机密钥指纹，再决定是否信任；后续指纹发生变化时应先核实原因。SSH 登录仍受受控端 SSH 服务的认证和权限控制。

## 受控端配置

示例 `config.yaml`：

```yaml
daemon:
  node_id: "test"
  identity_key: "~/.config/molessh/identity.key"
  local_ssh_port: 22
  allow_jump_host: false
  default_shell: "auto"
  # auth_token: "替换为自己的强随机令牌"

network:
  p2p_enabled: true
  transport: "auto"               # auto、tcp 或 utp
  enable_ipv6: true
  upnp_enabled: true
  upnp_lease_seconds: 3600        # 映射租约，单位秒
  upnp_check_interval_seconds: 10 # 检查间隔，单位秒
  listen_port: 20022              # TCP 监听端口
  bind_port: 0                    # UDP 端口，0 为自动分配

logging:
  level: "info"                   # debug、info、warn、error、off
```

上例路径适用于 Linux/macOS；Windows 请改成实际路径，或省略 `identity_key` 使用默认路径。
`local_ssh_port` 是**受控端本机 SSH 服务端口**。
`listen_port` 是 **MoleSSH TCP 监听端口**，用于TCP打洞。
UPnP 租约范围为 10–86400 秒，检查间隔必须大于零且不超过租约的一半。程序会检查映射并尝试续期或恢复。

`auth_token` 用于相关的 MoleSSH 会话鉴权，和 SSH 账户密码不同。首次自动生成的配置可能已包含令牌；示例中的注释不代表会删除已有配置。受控端配置了非空令牌时，控制端必须提供匹配的令牌；未配置令牌时受控端不启用直连监听。SSH 桥接还需要通过 SSH 服务自身的认证。通过安全渠道保存和分发令牌，不要提交到公开仓库。

常用启动方式：

```sh
./molesshd -c /path/to/config.yaml
./molesshd --node-id test --ssh-port 2222 --no-upnp
./molesshd --help
```

## 控制端配置

示例 `client.yaml`：

```yaml
node_id: "my-client"  # 可省略；未设置时每次启动随机生成 8 位名称
identity_key: "~/.config/molessh/identity.key"  # 全局配置, 所有受控节点的identity_key可以使用一套，也可单独为某个受控节点配置，如下identity_keys字段
network:
  transport: "auto"
  enable_ipv6: true
  upnp_enabled: true

logging:
  level: "info"

identity_keys:
  test: "~/.config/molessh/test.key"  # 保持与受控端test的identity_key内容一致

# 需要 MoleSSH 令牌的会话可按目标配置：
# tokens:
#   home: "替换为受控端令牌"
```

`aliases` 将控制端使用的别名映射为节点名。`identity_keys` 可以为不同目标指定各自的身份文件；`--identity-key` 可临时指定。`hosts` 条目也可以单独设置节点、身份文件、SSH 用户和目标地址等；完整支持的选项可参考源码中的配置结构。

```sh
./molessh alice@test -m ssh
./molessh alice@office -m ssh --identity-key ~/.config/molessh/office.key
./molessh ls                    # 列出配置身份下的在线节点
```

## 两端完整配置示例

下面列出常用配置项及可选项；注释中的地址仅作格式示例，具体默认服务取决于所下载的程序。身份密钥与令牌应按实际节点准备。此处完整示例用于查阅，日常使用可只配置需要覆盖的项目。

受控端 `config.yaml`：

```yaml
# 受控端 config.yaml
daemon:
  node_id: "test"                  # 节点短名
  identity_key: "identity.key"     # 相对于此配置文件所在目录
  auth_token: "replace-with-a-strong-token"  # 与控制端对应令牌一致
  local_ssh_port: 22               # 本机 SSH 服务端口
  default_shell: "auto"            # auto、bash、zsh、sh、powershell、cmd、pwsh

  allow_jump_host: false           # 是否允许 forward，默认关闭
  forward_allow_networks: []       # 默认拒绝；例：["127.0.0.1", "192.168.3.0/24"]
  forward_allow_ports: []          # 默认拒绝；例：["22", "8000-9000"]

network:
  p2p_enabled: true               # false 为仅直连模式
  listen_host: ""                 # 直连监听地址，空为所有接口
  listen_port: 20022              # molesshd 直连端口，不是 SSH 端口
  bind_port: 0                    # P2P UDP 本地端口，0 为自动分配
  transport: "auto"               # auto、tcp、utp
  enable_ipv6: true

  # tracker_url: "https://tracker.example.com:8443" # 示例地址，按所用程序配置
  tracker_fallback_urls: []       # 例：["https://backup.example.com:8443"]
  # tracker_ca: "/path/to/ca.pem" # 自定义 Tracker CA；省略时使用系统信任
  tracker_allow_http: false       # 明文 HTTP，仅用于测试
  # ntrs_host: "ntrs.example.com" # 示例地址
  ntrs_port: 6600
  ntrs_tcp_host: ""               # 空时使用 ntrs_host
  ntrs_tcp_port: 7802
  # nat_host: "nat.example.com" # 示例地址
  nat_port: 7800

  upnp_enabled: true
  upnp_lease_seconds: 3600        # 秒，范围 10..86400
  upnp_check_interval_seconds: 10 # 秒，不能超过租约的一半
  connect_timeout_ms: 15000
  tcp_v6_delay_ms: 150
  utp_delay_ms: 300
  tcp_timeout_ms: 2500

logging:
  level: "info"                  # debug、info、warn、error、off
  # audit_log: "/var/log/molessh/auth.log" # 默认 <日志目录>/auth.log；none 禁用
```

控制端 `client.yaml`：

```yaml
# 控制端 client.yaml
node_id: "my-client"              # 可选；不配置时每次生成 8 位名称
identity_key: "identity.key"      # 默认身份密钥，相对于此配置文件目录
auth_token: "replace-with-a-strong-token" # 默认连接令牌，与受控端一致
ssh_user: "tony"                  # 可选；tony@test 中的用户名优先
ssh_key_path: "~/.ssh/id_ed25519" # 可选；SSH 登录密钥，不是 identity.key
# ssh_password: "example"          # 可选，明文保存；也可交互输入
mode: "auto"                      # auto、ssh、pty
# download_dir: "~/Downloads"      # 可选；ZMODEM 下载目录，默认当前工作目录

network:
  bind_host: ""                   # 本地网络绑定地址；空为默认
  bind_port: 0                    # P2P UDP 本地端口，0 为自动分配
  transport: "auto"               # auto、tcp、utp
  enable_ipv6: true

  # tracker_url: "https://tracker.example.com:8443" # 示例地址，按所用程序配置
  tracker_fallback_urls: []       # 例：["https://backup.example.com:8443"]
  # tracker_ca: "/path/to/ca.pem" # 自定义 Tracker CA
  tracker_allow_http: false
  # ntrs_host: "ntrs.example.com" # 示例地址
  ntrs_port: 6600
  ntrs_tcp_host: ""               # 空时使用 ntrs_host
  ntrs_tcp_port: 7802
  # nat_host: "nat.example.com" # 示例地址
  nat_port: 7800

  upnp_enabled: true
  upnp_lease_seconds: 3600
  upnp_check_interval_seconds: 10
  connect_timeout_ms: 15000
  tcp_v6_delay_ms: 150
  utp_delay_ms: 300
  tcp_timeout_ms: 2500

logging:
  level: "info"                  # debug、info、warn、error、off

# 下面是不同的节点配置方式；示例并不要求全部启用。
aliases:
  home: "test"                    # molessh tony@home 相当于连接 test

identity_keys:
  office: "keys/office.key"       # 可选；该节点使用独立身份密钥

tokens:
  office: "office-token"          # 可选；该节点使用独立令牌

hosts:
  # P2P 节点的所有可用主机级配置
  office:
    node_id: "office-node"        # 受控端节点短名
    transport: "tcp"              # auto、tcp、utp
    user: "alice"                 # 默认 SSH 用户名
    ssh_key_path: "~/.ssh/id_ed25519"
    identity_key: "keys/office.key"
    token: "office-token"
    mode: "ssh"                   # auto、ssh、pty
  # 直连地址写明 molesshd 端口；不写端口时使用 20022
  direct:
    address: "192.168.3.10:20022"
    user: "tony"
    token: "replace-with-a-strong-token"
```

## 完整配置项参考


以下列出建议使用的配置名。`molesshd` 使用 `daemon`、`network` 和 `logging`；`molessh` 使用顶层客户端设置、`network`、`logging`、`hosts`、`aliases`、`identity_keys` 和 `tokens`。表中的默认值指未配置该项时的行为；示例中的具体值仅为示范。公开源码中的 Tracker、NTRS 和 NAT 默认地址为空，Release 可能内置不同地址。

#### 两个程序共有

| 配置项 | 默认值 | 说明 |
|---|---|---|
| `identity_key` | 配置目录下的 `identity.key` | 目录身份密钥。受控端通常写在 `daemon` 下，控制端写在顶层；相对路径以配置文件目录为基准。 |
| `network.transport` | `auto` | P2P 传输：`auto`、`tcp`、`utp`；直连使用 TCP。 |
| `network.tracker_url` | `由程序版本决定` | Tracker 地址；设为 `""` 关闭 Tracker。 |
| `network.tracker_fallback_urls` | 空列表 | 主 Tracker 失败时使用的备用地址列表。 |
| `network.tracker_ca` | 空 | Tracker HTTPS 自定义 CA 文件；空时使用系统或程序默认信任配置。 |
| `network.tracker_allow_http` | `false` | 是否允许明文 HTTP Tracker，主要用于测试。 |
| `network.ntrs_host` / `ntrs_port` | 由程序版本决定 / `6600` | NTRS 地址和端口。 |
| `network.ntrs_tcp_host` / `ntrs_tcp_port` | 跟随 `ntrs_host` / `7802` | TCP 打洞信令服务地址和端口。 |
| `network.nat_host` / `nat_port` | 由程序版本决定 / `7800` | NAT 探测服务地址和端口。 |
| `network.upnp_enabled` | `true` | 启用 UPnP 映射。 |
| `network.upnp_lease_seconds` | `3600` | 映射租约，单位秒，范围 `10..86400`。 |
| `network.upnp_check_interval_seconds` | `10` | 检查和补建映射的间隔，单位秒，必须大于 0 且不超过租约的一半。 |
| `network.enable_ipv6` | `true` | 是否启用 IPv6。 |
| `network.bind_port` | `0` | 本地 P2P UDP 绑定端口；`0` 由系统分配。 |
| `network.connect_timeout_ms` | `15000` | 整体连接超时，单位毫秒。 |
| `network.tcp_v6_delay_ms` | `150` | TCP IPv6 竞速启动延迟，单位毫秒。 |
| `network.utp_delay_ms` | `300` | 单栈场景 uTP 竞速启动延迟，单位毫秒。 |
| `network.tcp_timeout_ms` | `2500` | 双栈场景 TCP 竞速后回退 uTP 的超时，单位毫秒，必须大于 0。 |
| `logging.level` | `info` | `debug`、`info`、`warn`、`error`、`off`；`trace` 兼容映射到 `debug`。 |

#### 仅受控端 `molesshd`

| 配置项 | 默认值 | 说明 |
|---|---|---|
| `daemon.node_id` | 首次生成配置时生成 | 受控节点短名；同一身份密钥下应保持唯一。 |
| `daemon.auth_token` | 首次自动生成配置时生成；已有配置未填写则为空 | 连接令牌。配置非空时控制端必须匹配；为空时直连监听关闭。 |
| `daemon.local_ssh_port` | `22` | 受控端本机 SSH 服务端口，SSH、SCP 和 SFTP 使用此端口。 |
| `daemon.default_shell` | `auto` | PTY 使用的 shell，如 `bash`、`zsh`、`sh`、`powershell`、`cmd`、`pwsh`。 |
| `daemon.allow_jump_host` | `false` | 是否允许 `forward`；还必须通过地址与端口规则。 |
| `daemon.forward_allow_networks` | 空列表，默认拒绝 | 允许转发的目标 IP/CIDR 列表；`"*"` 表示所有地址。域名以解析后的 IP 检查。 |
| `daemon.forward_allow_ports` | 空列表，默认拒绝 | 允许转发的目标端口或闭区间列表，如 `"22"`、`"8000-9000"`；`"*"` 表示所有端口。 |
| `network.listen_host` | 空，监听所有接口 | 直连 TCP 监听地址。 |
| `network.listen_port` | `20022` | molesshd 直连 TCP 监听端口，不是 SSH 端口。 |
| `network.p2p_enabled` | `true` | 启用 P2P、NTRS 和 Tracker；关闭后仅保留允许启用的直连监听。 |
| `logging.audit_log` | 日志目录下的 `auth.log` | 认证审计日志路径；`none` 或 `off` 禁用独立审计文件。 |

#### 仅控制端 `molessh`

| 配置项 | 默认值 | 说明 |
|---|---|---|
| `node_id` | 每次运行随机生成 8 位短名 | 主控节点短名。 |
| `ssh_user` | 未设置 | 默认 SSH 用户名；没有配置时客户端尝试使用当前系统用户名。命令中的 `tony@` 优先。 |
| `ssh_key_path` | 未设置 | 默认 SSH 登录私钥，与目录身份密钥是不同文件。 |
| `ssh_password` | 未设置 | SSH 登录密码；写入配置文件会以明文保存。 |
| `mode` | `auto` | 默认会话模式：`auto`、`ssh`、`pty`。 |
| `download_dir` | 当前工作目录 | ZMODEM 下载目录。 |
| `auth_token` | 空 | 默认连接令牌；节点级令牌可覆盖。 |
| `network.bind_host` | 空 | 本地网络绑定地址。 |
| `aliases` | 空映射 | 将本地别名映射到节点名。 |
| `identity_keys` | 空映射 | 按目标别名或节点名选择不同的身份密钥文件。 |
| `tokens` | 空映射 | 按目标别名或节点名选择不同的连接令牌。 |
| `hosts` | 空映射 | 按目标保存直连地址或节点级设置，见下例。 |

`hosts` 中每个主机支持 `address`（直连 IP/域名及可选端口）、`node_id`、`transport`、`user`、`ssh_key_path`、`identity_key`、`token` 和 `mode`：

```yaml
hosts:
  home:
    address: "192.168.3.10:20022"
    user: "tony"
    ssh_key_path: "~/.ssh/id_ed25519"
    token: "home-token"
  office:
    node_id: "office-node"
    transport: "tcp"
    identity_key: "keys/office.key"
    token: "office-token"
```

运行 `molessh tony@home` 时使用 `home.address` 连接；使用 `office` 时按节点名发现。身份密钥选择顺序为命令行 `--identity-key`、匹配主机的 `identity_key`、`identity_keys` 中匹配的别名或节点名、顶层默认 `identity_key`。令牌依次选择环境变量 `MOLESSH_TOKEN`、匹配主机的 `token`、`tokens` 中的匹配项、顶层 `auth_token`。配置文件中的身份密钥相对路径以配置文件目录为基准；其他路径字段不适用此规则。


## 不开启 P2P：TCP 直连

受控端可只运行TCP：

```sh
./molesshd --no-p2p --listen-port 20022
```

或者在受控端配置中设置 `network.p2p_enabled: false`。控制端通过受控端**可达**的地址连接：

```sh
./molessh alice@192.0.2.10:20022 --direct -m ssh
```

`192.0.2.10` 仅为示例地址。替换为真实的局域网地址、可达公网地址或域名；跨网络直连时需要确保该 TCP 端口可达。首次连接请核对受控端显示的指纹；`--accept-new-host` 会自动信任未知主机，应只在已验证身份的环境使用。

## 文件传输

内置 `scp` 和 `sftp` 使用受控端 SSH 服务的 SFTP 子系统，需有相应的账户及文件权限。

```sh
# 上传、下载和递归复制
./molessh scp ./report.pdf alice@home:/tmp/
./molessh scp alice@home:/tmp/report.pdf ./
./molessh scp -r ./project alice@home:/tmp/project

# 在受支持的情况下继续未完成的传输
./molessh scp --resume ./large.iso alice@home:/tmp/large.iso

# 交互式 SFTP，或执行批处理文件
./molessh sftp alice@home
./molessh sftp alice@home -b commands.sftp
```

`scp` 的 `-p` 保留时间和权限，`-q` 减少输出；这里 `-p` 不是端口，目标 SSH 端口由受控端的 `local_ssh_port` 决定。SFTP 交互命令包括 `ls`、`cd`、`pwd`、`get`、`put`、`mkdir`、`rm`、`mv`、`chmod`、`lls`、`lcd` 和 `help`。`get` / `put` 支持 `-r`、`-p` 和 `--resume`。连接到直接地址时可使用 `--direct` 并将直连端口写在地址中；详细参数请运行 `molessh scp --help` 或 `molessh sftp --help`。

交互终端中的 ZMODEM `sz` / `rz` 也可用于文件传输；使用 `--download-dir` 指定下载保存目录。

## 本地 TCP 端口转发

转发使用独立进程，不会同时登录 SSH。先在受控端配置允许的目标地址和端口，两项必须同时匹配；任一列表为空时默认拒绝：

```yaml
daemon:
  auth_token: "replace-with-a-strong-token"
  allow_jump_host: true
  forward_allow_networks: ["127.0.0.1", "192.168.3.0/24"]
  forward_allow_ports: ["3306", "8000-9000"]
```

控制端提供对应令牌，然后运行：

```sh
molessh forward home -L 13306:127.0.0.1:3306
molessh forward home -L 18080:192.168.3.20:8080 -L 13306:127.0.0.1:3306
```

第一个例子将控制端 `127.0.0.1:13306` 转发到受控端可访问的 `127.0.0.1:3306`。默认只监听控制端回环地址；可写 `[bind_address:]local_port:target_host:target_port`，IPv6 使用方括号。按 Ctrl+C 退出。持有有效转发授权的控制端可以访问受控端可达且在白名单内的 TCP 服务，不依赖 SSH 登录。

## OpenSSH、SFTP 和 VS Code

`molessh proxy` 可作为 OpenSSH 的 `ProxyCommand`。在控制端 `~/.ssh/config` 中添加（将路径、用户名和节点名替换为自己的）：

```ssh-config
Host mybox
    HostName test.mole
    User alice
    ProxyCommand /usr/local/bin/molessh proxy %h %p
```

然后可运行 `ssh mybox`、`sftp mybox`、`scp ./file mybox:/tmp/`，也可在 VS Code Remote-SSH 中连接 `mybox`。此模式下 SSH 主机密钥由 OpenSSH 验证，请在首次连接时核对指纹。

## 其他连接模式与诊断

```sh
./molessh alice@test -m ssh
./molessh test -m pty
./molessh alice@test -m ssh --transport tcp
./molessh alice@test -m ssh --transport utp
```

默认优先尝试 SSH，必要时回退到 PTY；使用 `-m ssh` 可明确要求 SSH。PTY 直接启动受控端 Shell，应确认受控端的访问控制和令牌设置。本地端口转发使用独立的 `forward` 子命令，详见前面的转发示例。

连接失败时先检查：受控端是否运行、节点名与身份文件是否匹配、SSH 服务和账户是否可用、双方网络及防火墙是否允许连接。可用 `molesshd --log-level debug` 查看受控端日志；默认日志位于配置目录的 `logs/`。诊断结束后可恢复 `info` 级别。

## 将受控端设置为系统服务

以下示例以 SSH 模式运行 `molesshd`。先按上文完成配置和身份密钥准备，并确认受控端本机的 SSH 服务可用。服务和手工启动使用相同的运行用户及配置文件，避免意外生成另一份身份密钥。

### Linux：systemd

下面以运行用户 `alice`、程序 `/usr/local/bin/molesshd` 和配置 `/home/alice/.config/molessh/config.yaml` 为例。请先替换成实际用户名和绝对路径，并确保该用户可读取配置、身份密钥及写入日志目录：

```sh
# 将下载的对应架构程序安装到固定路径
sudo install -m 755 ./molesshd /usr/local/bin/molesshd
sudo tee /etc/systemd/system/molesshd.service >/dev/null <<'EOF'
[Unit]
Description=MoleSSH daemon
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=alice
Environment=HOME=/home/alice
ExecStart=/usr/local/bin/molesshd -c /home/alice/.config/molessh/config.yaml
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now molesshd
sudo systemctl status molesshd
```

若下载的程序名带平台后缀，`install` 的源路径需要改为实际文件名。服务启动时会使用指定用户的配置与身份文件。配置修改后可用以下命令管理：

```sh
sudo systemctl restart molesshd
sudo systemctl stop molesshd
sudo systemctl start molesshd
sudo systemctl status molesshd
journalctl -u molesshd -f
```

停止并移除该服务（不会删除配置、身份密钥或程序）：

```sh
sudo systemctl disable --now molesshd
sudo rm /etc/systemd/system/molesshd.service
sudo systemctl daemon-reload
```

确认不再需要程序时，可另外执行 `sudo rm /usr/local/bin/molesshd`。配置和身份密钥请按下方“清理配置与数据”单独处理。

### macOS：launchd 用户服务

以下使用当前登录用户的 LaunchAgent，适合用户登录后运行。先将程序放到 `~/bin/molesshd`，并确保配置和身份文件已准备好：

```sh
mkdir -p "$HOME/bin" "$HOME/Library/LaunchAgents" "$HOME/Library/Logs/molessh"
install -m 755 ./molesshd "$HOME/bin/molesshd"
```

创建 `~/Library/LaunchAgents/com.molessh.daemon.plist`。将示例中的 `/Users/alice` 替换为当前用户的**真实绝对路径**；plist 中不要写 `~` 或 `$HOME`：

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key><string>com.molessh.daemon</string>
    <key>ProgramArguments</key>
    <array>
        <string>/Users/alice/bin/molesshd</string>
        <string>-c</string>
        <string>/Users/alice/.config/molessh/config.yaml</string>
    </array>
    <key>RunAtLoad</key><true/>
    <key>KeepAlive</key><true/>
    <key>StandardOutPath</key><string>/Users/alice/Library/Logs/molessh/stdout.log</string>
    <key>StandardErrorPath</key><string>/Users/alice/Library/Logs/molessh/stderr.log</string>
</dict>
</plist>
```

加载并查看服务：

```sh
plutil -lint "$HOME/Library/LaunchAgents/com.molessh.daemon.plist"
launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.molessh.daemon.plist"
launchctl print "gui/$(id -u)/com.molessh.daemon"
tail -f "$HOME/Library/Logs/molessh/stderr.log"
```

修改配置后重启，或停止并卸载用户服务：

```sh
# 重启服务
launchctl kickstart -k "gui/$(id -u)/com.molessh.daemon"

# 停止并卸载，之后不再随登录自动启动
launchctl bootout "gui/$(id -u)" "$HOME/Library/LaunchAgents/com.molessh.daemon.plist"
rm "$HOME/Library/LaunchAgents/com.molessh.daemon.plist"
```

该 LaunchAgent 在用户登录后启动；需要不登录用户也运行时，应另行配置系统级 LaunchDaemon。若不再需要程序，可执行 `rm "$HOME/bin/molesshd"`。

### 清理配置与数据

停止服务并确认已备份 `identity.key` 后，才按需要删除配置和日志。默认路径下，Linux/macOS 可执行：

```sh
# 删除当前用户的配置目录，包含身份私钥、配置和程序日志
rm -r "${XDG_CONFIG_HOME:-$HOME/.config}/molessh"
# macOS：删除上面 LaunchAgent 示例的标准输出和错误日志
rm -r "$HOME/Library/Logs/molessh"
```

以上目录不存在时 `rm` 会提示错误；如果指定过其他配置、身份密钥或日志路径，需要自行检查对应位置。删除身份文件后，重新生成的身份将不同，旧节点身份无法通过新文件恢复。

## 当前限制

- P2P 穿透和 UPnP 映射无法保证在所有网络环境成功。
- `forward` 子命令支持本地 TCP 转发；远程反向转发、动态转发和 UDP 转发暂不支持。
- 系统服务安装与开机自启需按操作系统自行配置。
- 公开源码的服务默认地址为空，且部分依赖为私有子模块；源码本身不能独立完成公开构建。Release 程序的内置配置与公开源码可能不同。

## 配套配置示例

下面以一台受控端 `test` 和一台控制端为例。受控端的 SSH 服务监听本机 `22` 端口；控制端以别名 `home` 连接它。两端的身份文件路径可以不同，但文件内容必须是同一份。将示例用户名和路径替换为实际值。

受控端 `config.yaml`：

```yaml
daemon:
  node_id: "test"                     # 控制端通过该节点名找到这台机器
  identity_key: "~/.config/molessh/identity.key"
  local_ssh_port: 22                  # 受控端本机 SSH 服务端口
  auth_token: "replace-with-a-strong-token"
  allow_jump_host: false
  default_shell: "auto"

network:
  p2p_enabled: true
  transport: "auto"
  enable_ipv6: true
  upnp_enabled: true
  upnp_lease_seconds: 3600
  upnp_check_interval_seconds: 10
  listen_port: 20022                  # TCP 打洞监听端口
  bind_port: 0                        # UDP 端口；0 表示自动分配

logging:
  level: "info"
```

通过安全渠道将这台受控端的 `identity.key` 复制到控制端；例如保存为 `~/.config/molessh/test.key`。控制端 `client.yaml`：

```yaml
node_id: "my-client"                  # 控制端自己的名称，可省略
identity_key: "~/.config/molessh/test.key" # 与受控端 identity.key 内容相同
auth_token: "replace-with-a-strong-token" # 与受控端令牌相同

network:
  transport: "auto"
  enable_ipv6: true
  upnp_enabled: true

logging:
  level: "info"

aliases:
  home: "test"                        # home 对应受控端 node_id: test，可以在受控端node-id较长的时候使用别名，减少命令行输入
```

在受控端运行 `molesshd`，在控制端运行 `molessh alice@home -m ssh`。这里 `alice` 是**受控端 SSH 服务的用户名**。连接关系为：

```text
控制端 home → 节点 test → 受控端的 127.0.0.1:22 → SSH 服务
```

普通 SSH、SFTP 和 SCP 使用受控端的 `local_ssh_port`。如果 SSH 服务使用 `2222`，只需在受控端将 `local_ssh_port` 设为 `2222`；控制端无需另行指定 SSH 端口。

`network.listen_port: 20022` 是控制端直接连接 molesshd 的端口，例如 `molessh alice@192.0.2.10:20022 --direct -m ssh`；示例地址须换成实际可达地址。

Windows 可省略示例中的身份文件路径，使用默认位置，或填写实际 Windows 路径。仅使用直接 TCP 时，在受控端设置 `network.p2p_enabled: false`。服务地址由所用程序版本决定，此处不列出地址。

### 多台受控端使用不同身份文件

例如两台设备分别命名为 `home-node` 和 `office-node`，各自生成并保存独立的身份文件：

**家中受控端** `config.yaml`：

```yaml
daemon:
  node_id: "home-node"
  identity_key: "~/.config/molessh/identity.key"
  local_ssh_port: 22
  allow_jump_host: false
```

**办公室受控端** `config.yaml`：

```yaml
daemon:
  node_id: "office-node"
  identity_key: "~/.config/molessh/identity.key"
  local_ssh_port: 22
  allow_jump_host: false
```

这里两台机器上的路径相同，但文件是在各自机器上独立生成的，内容不同。分别通过安全渠道复制到控制端，并保存为不同文件：

| 受控端 | 控制端保存的身份文件 | 控制端别名 |
| --- | --- | --- |
| `home-node` | `~/.config/molessh/home.key` | `home` |
| `office-node` | `~/.config/molessh/office.key` | `office` |

控制端 `client.yaml`：

```yaml
node_id: "my-client"

# 未匹配到专用身份文件时使用的默认文件（可按需修改）
identity_key: "~/.config/molessh/home.key"

aliases:
  home: "home-node"
  office: "office-node"

identity_keys:
  home: "~/.config/molessh/home.key"
  office: "~/.config/molessh/office.key"
```

分别连接：

```sh
molessh alice@home -m ssh      # 使用 home.key，连接 home-node
molessh bob@office -m ssh      # 使用 office.key，连接 office-node
```

`identity_keys` 可用输入的别名或解析后的节点名匹配；上例两个条目明确绑定别名。命令行 `--identity-key` 可覆盖所选身份文件；未找到目标专用文件时回退到顶层 `identity_key`。各节点的 SSH 用户名和 SSH 登录密钥可以不同，使用 `-i` 指定的是 SSH 登录密钥，并不会替换目录身份文件。
