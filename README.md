# remote-dev

在开发机上运行一个 Hub，让本地 Agent 通过同一个 stdio MCP 服务访问多台 Linux 机器的只读项目。开发机能登录目标机时用 SSH 自动部署。只能出网的目标机用离线包安装，Worker 主动连接 Hub。

**0.5.0** 新增设备登记、证书管理、双向部署及升级、反向待命和在线目录切换。请使用新的私有目录初始化，旧实验凭据和协议不再使用。远程编辑、命令执行和调试暂未提供。

[设备管理任务](docs/device-management.md) · [架构](docs/architecture.md) · [验证记录](docs/validation.md)

## 1. 准备程序

开发机与目标机支持 Linux amd64、arm64，远端无需 Go 或 Python。构建需要 Go 1.26、Make，打包另需 Bash、tar、gzip、grep、sha256sum 等常用 Linux 工具。首次构建需模块缓存或下载权限。

```bash
make package
export PATH="$PWD/bin/amd64:$PATH"
remote-dev demo
```

版本号须为 1 至 64 字节的单行 UTF-8 文本，不能包含首尾空白。`VERSION` 文件末尾的换行不计入长度。构建、打包、加载发布目录和配对都会检查版本号。交叉编译时校验程序在开发机上运行。

- 手动指定版本可用 `make package VERSION=0.5.0-test`。命令行 `VERSION=` 优先，GNU Make 会在校验前去掉等号后的前导空格和制表符，例如 `'VERSION= alpha'` 等同于 `VERSION=alpha`。美元符号用 shell 单引号保留，例如 `make package 'VERSION=a$b'`。
- 脚本从外部读取版本时，请用 `REMOTE_DEV_VERSION="$label" make package` 原样传入，避免误覆盖同名包。可先用 `REMOTE_DEV_VERSION="$label" make check-version` 校验。空值或带首尾空白的值会被拒绝。

版本号含空格或制表符时，Go 链接参数不能同时容纳单、双引号，这种组合会在编译前被拒绝。制作安装包时，仅在输出文件名中将 `%` 和 `/` 分别编码为 `%25` 和 `%2F`，程序与清单保留原版本。

ARM64 开发机改用 `bin/arm64`。构建输出目录 `OUT` 默认为 `bin`，显式空值会被拒绝。保留整个输出目录，其中包含两个架构的程序、`checksums.sha256` 和 `VERSION`。`make package` 在编译前检查这四个输出，已有的文件必须是普通文件。构建和离线打包都会拒绝这些文件本身是符号链接的情况。打包前会核对两个架构的校验清单和程序内容。`dist/remote-dev-v0.5.0-linux.bin` 是两种架构通用的自解压安装包，可复用，内不含设备邀请。演示使用本机临时 SSH 服务及反向设备，需要 OpenSSH 客户端。

`make test` 执行模块验证、vet 和竞态测试。`make test-nat` 在独立命名空间模拟静默断网和自动恢复，需要权限及依赖，见[验证记录](docs/validation.md)。

## 2. 创建 Hub

```bash
export REMOTE_DEV_DIR="$HOME/.remote-dev-hub"
remote-dev init --dir "$REMOTE_DEV_DIR" --cert-ttl 720h
remote-dev hub --listen 127.0.0.1:9443
```

`init` 只运行一次，创建新的私有目录并保存 CA。请使用实际的私有目录路径。若化简 `..` 会指向不同位置，命令会在访问前拒绝。设备证书默认有效 30 天，`--cert-ttl` 支持 30s 至 8760h。后续终端也要设置 PATH 和 REMOTE_DEV_DIR。Hub 前台运行，使用 `--listen off` 可关闭反向入口。跨机时换成可达的网卡地址，按需限制来源。若监听通配地址或通过地址映射对外提供服务，创建邀请时显式传 `--to`。

默认从程序所在架构目录的上一级寻找发布文件。也可用 `hub --bin-dir /opt/remote-dev/bin --ssh-config /path/to/config` 指定发布目录和 OpenSSH 配置。发布目录中的 `VERSION`、`checksums.sha256` 和各架构的 `remote-dev` 都须为非空普通文件。版本文件和校验清单各不超过 64 KiB，每个架构的程序不超过 128 MiB。管理 CLI 传给 Hub 的 `--bin-dir` 和 `--identity` 完整路径必须能用 UTF-8 表示。相对路径以执行该命令的目录为准，符号链接和 `..` 按文件系统顺序解析。

## 3. SSH 自动部署

选用下面一种登录方式。先核对 SSH 主机指纹，再确认信任。SSH 别名使用预设的非交互登录方式，可复用私钥、代理和跳板机配置。显式 IP 登录独立于别名配置，私钥模式只用指定文件。为避免 OpenSSH 展开路径，`--identity` 的绝对路径（含上级目录）不能包含 `%` 或 `${`，可使用带空格的文件名。密码在管理 CLI 的交互终端输入，仅保留在本次会话内存。Hub 无需图形环境或交互终端。请避免登录脚本向非交互 SSH 命令输出额外内容，平台和摘要探测的标准输出超过 4 KiB 会被拒绝。

```bash
remote-dev device add --host build --ssh build-box --root api=/srv/api
remote-dev device add --host test --ip 192.0.2.10 --user dev --port 22 --identity "$HOME/.ssh/id_ed25519"
remote-dev device add --host lab --ip 192.0.2.11 --user dev --password
```

管理 CLI 检查架构，向远端登录账号的 `$HOME/.remote-dev/<设备 ID>` 部署静态程序，校验 SHA-256，启动 Worker 并打开首个会话。需有可写主目录、`/bin/sh`、常用命令及 sha256sum。部署脚本由 `/bin/sh` 解释，无需更改账号的登录 Shell。安装目录所在的挂载点必须允许执行。首次上传的最终执行检查失败时，远端会清理本次创建的文件和设备目录。SSH 服务要允许非交互命令，登录脚本请把日志写到 stderr。不会自动追加 SSH 公钥。

每台设备的主机公钥单独保存在 Hub 的 `known_hosts/`。手动连接发现变化时会列出新旧指纹。请通过目标机控制台或其他可信渠道核对后再接受，拒绝会保留旧记录。后台遇到主机密钥变更或 SSH 明确拒绝认证（含认证次数过多）时会结束会话。若程序已上传但启动时登录被拒绝，Hub 不再登录清理，目标机可能留有上传的文件。如果断网重连时原项目目录已不可用，会话也会结束。可用 `session open NAME --root api=/new/path` 重新授权。密码认证每次新开会话需再输入。更新同一台已部署主机的 SSH 连接信息时，先关闭会话，再使用 `device update build --ssh new-alias` 或完整的 IP 登录参数，探测成功后保存。显式传入空别名、空地址、空用户名或空私钥路径会报错。只更新连接时保留原默认目录。

## 4. 内网反向接入

在开发机生成一次性邀请。将示例地址换成目标机可访问的 Hub 地址。

```bash
remote-dev device invite edge-a --to 192.0.2.30:9443 --ttl 24h --root api=/srv/api
```

默认保存为 `edge-a.invite`，不覆盖旧文件。可用 `--out FILE` 指定路径。默认自动审批，请通过可信渠道分别将邀请和已核实来源的安装包送到目标机。邀请等同配对权限，切勿提交到 Git。目标机本地生成私钥。

```bash
bash remote-dev-v0.5.0-linux.bin --invite edge-a.invite --mode systemd --user developer
```

| 模式 | 使用方法 |
|---|---|
| `foreground` | 默认前台运行，Ctrl+C 停止 |
| `background` | 需要 nohup 和 sleep。确认监护进程启动后写入 worker.pid，运行日志见 worker.log。用 device show 检查是否已连接 Hub |
| `systemd` | 以 root 安装并启用开机自启，默认服务 remote-dev.service。配对前用 systemctl 确认服务不存在，查询失败会中止安装 |

默认以执行安装命令的账号运行。root 可以用 `--user` 选择已存在的低权限用户，切换账号需要 runuser。安装目录必须尚不存在，父目录要存在且运行账号可访问。以 root 运行时请使用 root 控制的真实上级目录，安装器拒绝符号链接及其他用户能替换的路径。默认前台和后台安装到目标用户主目录的 `.remote-dev-worker`，系统服务使用 `/opt/remote-dev`。省略 `--dir` 时使用默认位置。指定 `--dir` 时须传入非空且不含 `..` 路径段的绝对路径，用 `--service remote-dev-test` 区分安装实例。安装时需要 grep 和 sha256sum，先核对载荷，再检查清单包含两个架构并校验各自的程序。SHA-256 不提供发布者身份认证，执行安装包前请单独核实来源。

已有同架构程序时也能手动安装。准备专用的 0700 目录，运行 `remote-dev enroll --dir DIR --invite FILE`，再用 `remote-dev reverse --dir DIR` 启动。登记会将当前程序放入安装目录。请保留 `device.json`、`remote-dev` 和私有更新目录 `.remote-dev-updates`。首次安装时若无法连接 Hub，恢复网络后可用仍然有效的邀请重试。

创建邀请时加 `--require-approval` 可要求人工审批。安装端会打印设备公钥指纹并等待。审批轮询期间短暂断网会保留原密钥并重试到邀请过期。在开发机执行 `remote-dev device pending`，核对指纹后用 `remote-dev device approve edge-a` 批准，或用 `device reject edge-a` 拒绝。邀请默认 24 小时有效，可用 `device revoke edge-a` 提前撤销。

首次配对时，若已收到的设备证书尚未生效，安装进程会保留本次密钥，在邀请期限内等待并重新校验。请保持进程运行并检查两端时钟。签发时邀请已消耗，中途退出或超时后需要清除旧登记并重新邀请。

配对成功后，反向设备自动连接并待命。设备证书默认在剩余约四分之一有效期时自动续签，短证书会更早续签并缩短断网检测时间。`device rotate edge-a` 可主动换证。若 Worker 检查到新证书尚未生效，或写入失败且确认旧证书未被替换，手动换证会报错，现有连接保持可用，自动续签在旧证书有效期内退避重试。请在旧证书到期前核对两端时钟或恢复安装目录的写权限。过期、吊销或丢失凭据后需重新配对，先清除旧登记并停用旧实例，使用新的私有安装目录。设备私钥、Hub 的 CA 私钥和邀请文件均须妥善保护。

## 5. 设备、会话及升级

```bash
remote-dev device list
remote-dev device show edge-a
remote-dev session open --host edge-a
remote-dev session list
remote-dev list
remote-dev probe --host edge-a
```

`device list` 展示全部设备，`online` 表示已连接并完成就绪确认，`build_sha256` 为最近确认的程序摘要，`authorized` 表示存在会话。`list` 和 MCP 只列出当前可用且有授权的设备。每台设备只有一个活动会话。用 `session show ID` 查看详情，`session wait ID --timeout 15s` 等待上线。等待超时不会撤销会话。`session list --all` 同时列出本次运行中最近 64 条结束记录。

- `session close ID` 立即撤销授权。SSH 连接断开，反向设备保留待命连接。按旧 ID 关闭不影响新会话。再次执行 `session open --host NAME` 使用保存的设备配置。
- 临时断网后自动退避重连。开机时若本地时间早于证书生效时间，Worker 会等待并重试验证。同一 Hub 保留有效的会话授权，恢复连接会更换工作区句柄。反向设备离线且所有可重连证书都已过期时，会话转为 `expired`，需重新配对。同一私有目录一次只能运行一个 Hub，重启前等待旧进程退出。Hub 重启保留设备和默认目录，需重新开会话。反向 Worker 会自动回到待命状态。
- `device upgrade NAME` 主动部署 Hub 发布目录的版本，或通过 `--bin-dir DIR` 指定另一套本地发布目录。显式传入空目录参数会在 CLI 连接 Hub 前被拒绝。SSH 需要可登录，反向设备需要在线。先核验包和目标架构。SSH 每个不同的构建保留一份 `remote-dev.<SHA-256>` 文件，新进程通过探测和目录校验后才接手。即使升级到当前运行的同一构建，也会检查磁盘程序的执行权限和摘要，必要时补传，保留原在线会话。可根据 `device show` 的 `build_sha256` 核对当前版本。反向 Worker 升级到同一构建时也会核对安装程序，必要时用经校验的当前程序恢复原入口。切换到其他构建时，在激活前先检查能否回滚到当前程序。激活后由 Hub 校验运行中的版本、摘要和授权目录，候选程序在替换前验证失败时自动回滚。程序已切换但目录同步失败时，命令会报告持久化错误。反向设备在下次重连时重试同步。升级会中断在途请求，不自动重放，成功后复用仍有效的会话授权。请核对设备版本和探测结果。
- `device revoke NAME` 停用设备并撤销会话。`device remove NAME` 删除登记并释放名称。移除登记不卸载远端程序，也不会清理用户自己的 SSH 配置。重装服务前请在目标机停用并移除旧服务，确认安装目录归属后再处理。

## 6. 配置 Agent

管理 CLI 通过 `admin.sock` 操作 Hub，MCP 使用 `agent.sock`，两者权限均为 0600。仅适用于同一受信系统用户。具有该用户本地执行权限的程序也可以操作管理 CLI。以下 Codex 示例请换成实际绝对路径。

```toml
[mcp_servers.remote_dev]
command = "/opt/remote-dev/bin/amd64/remote-dev"
args = ["mcp", "--dir", "/home/dev/.remote-dev-hub"]
```

每个 Agent 只需注册一次，无需随设备增删重启。Hub 重启后重新连接本地适配器。

## 7. 只读工作区

两种连接都由开发机管理员安排目录。以下示例先保存默认值，再开启临时授权，最后在线替换本次会话全部项目。

```bash
remote-dev device update build --root api=/srv/api --root web=/srv/web
remote-dev session open --host build --root demo=/srv/demo
remote-dev session roots build --root api=/srv/api
```

只更新默认目录时，`device update NAME` 不带任何连接或目录选项会清空保存的默认目录。更新默认目录不影响当前会话，`session open` 要求尚无活动会话。临时覆盖和 `session roots` 不修改默认值。省略 `session roots` 的所有 `--root` 会清空本次授权，仅保留主机探测。每次成功替换后重新打开工作区，旧句柄与游标失效。

项目别名以小写字母开头，可包含小写字母、数字和连字符，最长 31 个字符，每台主机最多 32 个别名。使用规范绝对路径，各层都需为真实目录。Worker 通过 Linux 的 `/proc/self/fd` 打开已固定的目录。

**选择授权范围**　开发机可指定运行账号能访问的任意目录。同一 Hub 下受信账号的所有 Agent 都能读取授权目录中的普通文件，包括隐藏文件、环境配置、Git 历史和私钥。请使用低权限账号，避免授权凭据、挂载点、含敏感硬链接的项目或 Worker 安装目录。远端内容只作数据处理。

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

1. 通过 `list_hosts` 确认目标。每页最多 64 台，若有 `next_cursor`，将它作为 `cursor` 继续查询。CLI 的 `list` 自动合并各页。调用 `list_roots({"host":"build"})` 获取别名。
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
