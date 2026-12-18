# remote-dev

Linux 下的远程开发连接工具。开发机运行一个 Hub，通过 SSH 连接可达目标，也能接收内网 Worker 主动建立的 mTLS 连接。Agent 只配置一次本地 stdio MCP 服务。

**0.4.0 只读工作区**　用 CLI 或 MCP 浏览目录、分段读取文件、搜索代码。每台主机可以授权多个项目。已在两台 Linux 实机上交换 SSH 与反向 mTLS 接入方式验证，真实公网 NAT 仍待验证。远程编辑、命令执行、交互式调试、自动安装和生产级证书轮换仍在设计中。

[只读工作区用法](#7-只读工作区) · [架构与后续规划](docs/architecture.md) · [验证记录](docs/validation.md)

**断开指定会话**　开发机上执行 `remote-dev session list`，找到目标主机的 `id`，然后执行 `remote-dev session close <ID>`。将 `<ID>` 换成实际值。排障和日常开发使用同一种会话，没有自动到期时间。手动关闭只影响选中的会话，Hub 不会重连它。

## 1. 运行

发布包里 `bin/amd64/remote-dev` 和 `bin/arm64/remote-dev` 均为独立静态程序。在发布包或已构建的项目根目录执行以下命令。ARM64 开发机将 `amd64` 换为 `arm64`。后续终端也要设置 PATH 和 REMOTE_DEV_DIR。

```bash
export PATH="$PWD/bin/amd64:$PATH"
export REMOTE_DEV_DIR="$PWD/keys/hub"
remote-dev demo
```

`demo` 使用本机回环网络、临时证书和一次性 SSH 测试服务，要求开发机已安装 OpenSSH 客户端。演示从同一个 MCP 会话读取两个临时项目，验证断线重接、旧工作区失效、主动关闭和旧 ID 隔离。无需模型账号，不修改现有 SSH 配置。远端直接使用其架构的单个二进制，不需要 Go、Python 或 Node.js。

从源码构建需要 Go 1.26、Make 和首次下载依赖的网络或模块缓存。竞态检查还需本机支持 cgo。

```bash
make build
make test
```

在支持用户和网络命名空间、veth 和 nftables 的 Linux 上，可另运行 `make test-nat`。它从当前源码临时构建本机程序，在隔离网络中验证反向连接、静默断网和重拨。依赖与实测范围见[验证记录](docs/validation.md#本机隔离-nat-回归)。

## 2. 创建 Hub

开发机首次运行 `init`，一次性登记允许反向连接的设备名。使用新的私有目录，不要把证书加入 Git。命令不会覆盖已有目录。

```bash
remote-dev init --dir ./keys --hosts edge-a,edge-b
remote-dev hub --listen 127.0.0.1:9443
```

Hub 在前台运行。这个地址用于本机验证。实际跨机时，显式指定目标机能访问的本机网卡地址和端口，只允许获授权的来源接入。若公网地址由云平台映射，应监听对应的本地地址。仅开放 HTTP 代理的网络需要额外适配。所有开发机子命令都可用 `--dir` 替代 `REMOTE_DEV_DIR`，`init` 和 `reverse` 必须显式提供自己的目录。

**只用 SSH** 时，可跳过证书初始化，使用空的私有目录启动 Hub，无需监听 TCP。在新的空目录环境中执行以下替代步骤。

```bash
mkdir -p -m 700 "$REMOTE_DEV_DIR"
remote-dev hub --listen off
```

## 3. SSH 正向接入

示例使用本地 OpenSSH 配置中已核验的 `build-box` 别名，要求支持非交互登录。先通过可信渠道将符合目标架构的程序放到目标用户目录下。以下示例假设目标为 amd64，主目录未占用同名路径。

```bash
scp ./bin/amd64/remote-dev build-box:remote-dev
ssh -T build-box 'chmod 700 "$HOME/remote-dev"'
```

Hub 已运行后，在另一个开发机终端执行。`open` 立即返回一条 JSON 会话记录，`wait` 等待握手和 MCP 探测成功。示例用 jq 获取 ID，也可以直接从输出复制。

```bash
sid=$(remote-dev session open --host incident --ssh build-box | jq -er .id)
remote-dev session wait "$sid" --timeout 15s
remote-dev probe --host incident
remote-dev session close "$sid"
remote-dev session show "$sid"
```

默认通过 SSH 执行 `./remote-dev worker`，适用于登录后位于用户主目录的机器。若二进制安装在其他位置，可在 `session open` 增加 `--worker /opt/remote-dev`。只接受以 `/remote-dev` 结尾的绝对路径和简单路径字符。登录脚本请把非协议日志输出至 stderr。需要独立 SSH 配置时，为 `hub` 指定 `--ssh-config /path/to/config`。

## 4. 内网反向接入

在开发机上为已登记的反向设备开启会话。

```bash
remote-dev session open --host edge-a --reverse
remote-dev session list
```

将目标架构二进制和 **仅该设备自己的** `keys/edge-a/` 通过可信方式送到目标机。不要发送 `keys/hub/`、其他设备密钥或整个 keys 目录。本机演示可以在另一个终端使用相同目录执行。

```bash
remote-dev reverse --dir ./keys/edge-a --to 127.0.0.1:9443
```

实际内网机器需将 `--to` 替换成开发机可达地址，`--dir` 指向该设备的私有目录。目录权限设为 0700，私钥设为 0600。连接使用实验 CA、独立设备证书和指纹清单。`--to` 是实际拨号地址，程序用固定的逻辑名称 `hub.remote-dev.invalid` 及实验 CA 验证 Hub。证书有效期为 7 天，服务启动时加载凭据。到期不自动切断存量连接。此版本换证需停止相关进程、用新目录初始化并重新分发。

## 5. 会话管理命令

两种接入方式都在开发机上用同一条命令断开。以下示例中的 `ID` 需替换为 `session list` 返回的会话 ID。

```bash
remote-dev session list
remote-dev session close ID
```

关闭时，Hub 立即撤销该会话的授权，断开传输并停止重试或等待。再次使用该主机需重新 `session open`。关闭不会删除二进制、设备凭据或用户独立维护的 SSH 复用主连接。

| 命令 | 含义 |
| --- | --- |
| `session open --host NAME --ssh ALIAS` | 创建正向会话，异步建立连接 |
| `session open --host NAME --reverse` | 授权指定的已登记设备接入 |
| `session list` | 列出活动授权，包括等待上线的会话 |
| `session list --all` | 另含本次 Hub 运行中最近 64 条已结束记录 |
| `session show ID` | 查看连接方式、状态与最后代次 |
| `session wait ID --timeout 15s` | 等待在线，等待超时不会取消授权 |
| `session close ID` | 按唯一 ID 关闭，重复关闭保留原结束状态 |
| `list` 和 `probe --host NAME` | 通过 MCP 查看在线主机并执行新一轮探测 |

活动状态包括 `waiting`、`connecting`、`online` 和 `retrying`。结束状态包括 `closed` 和 `failed`。同一主机只允许一个活动授权。结束后重开会产生不同 ID，旧 ID 不影响新会话。

- SSH 首次接入失败时会话结束。成功上线后若网络中断，Hub 会在 1、2、4 秒后逐步退避重试，最长间隔 30 秒。
- 从当前源码构建的 Hub 每 15 秒探测一次在线 Worker，单次超时 8 秒。一次成功会清零连续失败次数。连续两次失败后，Hub 断开这条连接，按对应的连接方式处理。网络持续缓慢也可能触发断开。
- 反向连接意外中断后会话回到 `waiting`。目标机重新运行 `reverse` 可复用原会话，新连接的代次递增。
- Hub 重启清空动态会话及历史。启动参数 `hub --ssh build=build-box` 会在每次启动时新建指定的 SSH 会话。升级时需使用新版程序重启 Hub。

管理 CLI 通过本机 `admin.sock` 访问 Hub，和 Agent 的 `agent.sock` 分离。两个 socket 都是 0600 权限。需在同一受信操作系统账号下运行。拥有该账号本地命令执行权限的程序也能调用管理 CLI，隔离不互信的用户需使用不同账号。Hub 异常退出后若 socket 文件残留，请先核对进程归属再处理。

## 6. 配置 Agent

以下为 Codex 配置示例。请替换为开发机的绝对路径。Hub 先启动，Agent 仅需注册一次。

```toml
[mcp_servers.remote_dev]
command = "/opt/remote-dev/bin/amd64/remote-dev"
args = ["mcp", "--dir", "/home/dev/remote-dev/keys/hub"]
```

让 Agent 调用 `list_hosts`，再分别对每个目标调用 `probe`。会话创建和关闭后重新查询即可，无需重启 Agent。MCP 接口不提供管理操作。未授权目录的主机可探测，项目列表为空。

## 7. 只读工作区

先在开发机和目标机使用 0.4.0 程序。按上文启动 Hub 和准备凭据。每个主机名只能开启一个活动会话，修改 SSH 授权前先按 ID 关闭旧会话。

**选择授权范围。** 同一 Hub 下受信账号的所有 Agent 都能读取授权目录中的普通文件，包括隐藏文件、环境配置、Git 历史和私钥。请使用低权限账号，只授权需要的项目。项目内的挂载点和硬链接也属于可访问范围。避免授权系统目录、凭据目录或不可信挂载。远端内容只作数据处理。

### 授权目录

SSH 在开发机打开会话时传入目标机上的绝对路径。

```bash
remote-dev session open --host build --ssh build-box \
  --root api=/srv/api --root web=/srv/web
```

反向连接先由开发机执行 `remote-dev session open --host edge-a --reverse`，再由目标机运行以下命令。将 `HUB_ADDRESS` 替换为开发机的可达地址。

```bash
remote-dev reverse --dir ./keys/edge-a --to HUB_ADDRESS:9443 \
  --root api=/srv/api --root web=/srv/web
```

项目别名以小写字母开头，可包含小写字母、数字和连字符，最长 31 字符。每台主机最多 32 个别名。SSH 管理请求总大小上限为 8192 字节。请使用已存在的规范目录绝对路径，路径各层均需为真实目录。如果项目入口是软链接，请先核对其实际目录并直接授权。Worker 通过 Linux 的 `/proc/self/fd` 打开已固定的目录。别名重复或目录打不开时授权失败。SSH 启动采用支持单引号的 POSIX 风格登录 shell。授权项目时，Hub 不转发 SSH 子进程的标准错误，以免调试输出打印项目路径。排障时可先单独验证登录及目标目录权限。Hub 的 `--ssh` 启动预设仍只用于探测。反向授权随 Worker 启动参数生效，变更时重启 Worker。

### 命令行

主机上线后在开发机执行。以下示例假设 api 项目有 src/main.go。

```bash
remote-dev roots --host build
remote-dev ls --host build --root api --path src --limit 20
remote-dev read --host build --root api --path src/main.go --start-line 1 --end-line 50
remote-dev search --host build --root api --path src --query '^func ' \
  --regex --ignore-case --glob '*.go' --context 2 --limit 10
```

### MCP

1. 通过 `list_hosts` 确认目标，调用 `list_roots({"host":"build"})` 获取别名。
2. 调用 `open_workspace({"host":"build","root":"api"})`，保存响应中的 `workspace`。CLI 在每次操作时自动执行此步。
3. 将下列示例中的 HANDLE 换成该值。可附加匹配的 host。工作区随连接失效，重连后重新列出项目并打开。不要继续使用旧游标和旧偏移量。

| 工具 | 参数示例 |
| --- | --- |
| `list_dir` | `{"workspace":"HANDLE","path":"src","limit":20}` |
| `read_file` | `{"workspace":"HANDLE","path":"src/main.go","start_line":1,"end_line":50}` |
| `search_code` | `{"workspace":"HANDLE","query":"func ","glob":"*.go","context":2}` |

### 读取和续页规则

返回 JSON 中的 `host`、`generation`、`root` 和 `workspace` 标识本次操作目标，`data` 是结果。路径使用 UTF-8 和项目相对路径，目录默认 `.`，支持 `./go.mod` 和 `src/` 等写法。禁止绝对路径和 `..` 路径段。可直接读取指向项目内文件的相对软链接。目录列表显示软链接类型，递归搜索跳过遇到的软链接和特殊文件。

- **目录与搜索**　按文件系统顺序返回，每页默认最多 100 条，`limit` 取 1 至 200。响应接近大小上限或扫描时间较长时提前分页。只要 `data.next_cursor` 存在，即便本页无命中，也要用相同参数加 `--cursor TOKEN`（MCP 的 `cursor`）继续。游标只能使用一次，闲置 2 分钟后失效。过期或响应丢失时重新开始。目录中的非 UTF-8 文件名和获取属性时已消失的目录项计入 `skipped_entries`。
- **读取**　行号从 1 开始，两端均包含。起始行与字节偏移量互斥，即使偏移量为 0 也只能选一种。每次最多 8192 原始字节，可用 `--limit` 调低。存在 `data.next_offset` 时，移除 `--start-line`，保留 `--end-line`，用 `--offset N`（MCP 的 `offset`）从该字节继续。根据每块 `encoding` 解读 `content`。二进制和无法完整表示为 UTF-8 的块使用 Base64。需要原始字节时可指定 `--base64`，每块单独解码后拼接。
- **限行续读**　指定结束行且有后续块时，若文件未变，可把 `data.next_cursor` 作为临时书签传回。例如上一块的 `next_offset` 为 8192、结束行为 50，续读时使用 `--offset 8192 --end-line 50 --cursor TOKEN`，将 TOKEN 换成书签。MCP 对应参数为 `offset`、`end_line` 和 `cursor`。每次使用最新书签。省略书签、书签已用过或失效时，Worker 会重新统计偏移量之前的换行。文件可能改动时，请丢弃旧书签和偏移，从所需起始行重新读取。
- **搜索**　默认逐行、区分大小写、按字面匹配。可启用 Go 正则和忽略大小写，对应 MCP 的 `regex`、`ignore_case`。查询最长 1024 字节，`glob` 按文件名匹配，`context` 为每侧 0 至 5 行。每个可返回的命中行只出现一次。单条命中经 JSON 转义后超过一页的容量时，先从距离命中最远的上下文开始逐行移除，再按需缩短摘要，优先保留匹配文本。裁短时带 `truncated`。如果连完整路径和行号等必要字段都放不下，该命中行计入 `skipped_lines`，搜索继续。首 8 KiB 内含 NUL 或存在起始于该范围的非法 UTF-8 序列时，默认按二进制跳过整个文件。跨边界的字符会检查到字符结尾。检查每页的 `skipped_files` 和 `skipped_lines`，它们包括无法访问的条目、超过递归深度限制的子目录，超过 1 MiB 或非文本的行，以及正则匹配工作量超限的行。对正则或忽略大小写的搜索，在编译前估算正则展开规模，超过 8192 时拒绝查询。如果行字节数乘以估算值超过 16,777,216，则跳过该行并计数。可以改用区分大小写的字面搜索减少跳过。需要完整内容时用 `read_file` 分段读取。

分页期间文件可能变化，结果不提供快照一致性。读取或搜索时发现权限或项目发生变化，请重新核对目标并重新发起操作。
