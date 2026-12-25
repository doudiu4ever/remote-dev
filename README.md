# remote-dev

在开发机上运行一个 Hub，让本地 Agent 通过同一个 stdio MCP 服务访问多台 Linux 机器上的项目。开发机能登录目标机时用 SSH 自动部署。只能出网的目标机用在线脚本或离线包安装，Worker 主动连接 Hub。

**0.9.0** 支持同机多对话、对话内变更权限、用户服务和故障诊断。保留远程 Git 检查点、变更查看、项目规范发现与独立审核入口。支持远端文件编辑、独立命令、多个持续终端、真人接管和临时断网后恢复任务。SSH 和反向 mTLS 共用同一套工具。默认只读，管理者按会话开启编辑或执行权限。请使用配套版本的 Hub、Worker 和 CLI。

[远程开发用法](#8-远程开发) · [产品路线](docs/roadmap.md) · [终端与恢复](#9-持续终端和断网恢复) · [Git 与审核](#10-git-检查点与审核) · [安装与运维](docs/operations.md) · [本轮范围](docs/productization.md) · [设备管理任务](docs/device-management.md) · [架构](docs/architecture.md) · [验证记录](docs/validation.md)

使用 dev-tool 0.4.0 时，可以直接说“打开 build 的 api 项目，只读查看”。插件先检查本地环境，得到授权后再安装、启动服务和登记。手工操作见下文。独立 CLI 示例使用本地 CLI 会话，要为插件授权，请按[绑定对话](docs/operations.md#绑定对话)添加 `--conversation`。

## 1. 准备程序

开发机与目标机支持 Linux amd64、arm64，远端无需 Go 或 Python。构建需要 Go 1.26、Make，构建预检使用 GNU stat，打包另需 Bash、tar、gzip、grep、flock、sha256sum 等常用 Linux 工具。首次构建需模块缓存或下载权限。

```bash
make package
export PATH="$PWD/bin/amd64:$PATH"
remote-dev demo
```

版本号须为 1 至 64 字节的单行 UTF-8 文本，不能包含首尾空白。`VERSION` 文件末尾的换行不计入长度。构建、打包、加载发布目录和配对都会检查版本号。交叉编译时校验程序在开发机上运行。

- 手动指定版本可用 `make package VERSION=0.9.0-test`。命令行 `VERSION=` 优先，GNU Make 会在校验前去掉等号后的前导空格和制表符，例如 `'VERSION= alpha'` 等同于 `VERSION=alpha`。美元符号用 shell 单引号保留，例如 `make package 'VERSION=a$b'`。
- 脚本从外部读取版本时，请用 `REMOTE_DEV_VERSION="$label" make package` 原样传入，避免误覆盖同名包。可先用 `REMOTE_DEV_VERSION="$label" make check-version` 校验。空值或带首尾空白的值会被拒绝。

版本号含空格或制表符时，Go 链接参数不能同时容纳单、双引号，这种组合会在编译前被拒绝。制作安装包时，仅在输出文件名中将 `%` 和 `/` 分别编码为 `%25` 和 `%2F`，程序与清单保留原版本。

ARM64 开发机改用 `bin/arm64`。构建输出目录 `OUT` 默认为 `bin`，显式空值会被拒绝。保留整个输出目录，其中包含两个架构的程序、`checksums.sha256` 和 `VERSION`。`make package` 在编译前检查这四个输出，已有的文件必须是普通文件。构建和离线打包都会拒绝这些文件本身是符号链接的情况。打包时清单只应包含 amd64 和 arm64 各一行，使用构建生成的小写文本摘要。打包前会核对两个架构的校验清单和程序内容。发布附件时锁定输出目录，并行编译请分别指定独立的 `OUT`。`dist/remote-dev-v0.9.0-linux.bin` 是两种架构通用的自解压安装包，可复用，内不含设备邀请。演示使用本机临时 SSH 服务及反向设备，需要 OpenSSH 客户端。

完整构建固定生成两个架构，请勿覆盖 `ARCHES`。只开发单个架构时使用 `make amd64` 或 `make arm64`。两个输出目录须指向不同的物理目录，避免使用悬空的目录链接。请为每个版本准备独立的 `VERSION` 和 `checksums.sha256`，通过硬链接共享这两份元数据会导致构建预检失败。

`make test` 执行模块验证、vet 和三轮竞态测试。每轮独立运行，每个包每轮限时 4 分钟，任一轮失败即停止。`make test-nat` 在独立命名空间模拟静默断网和自动恢复，需要权限及依赖，见[验证记录](docs/validation.md)。

## 2. 创建 Hub

以下示范前台运行。首次使用普通后台可将最后一行替换为 `remote-dev start --mode background --listen 127.0.0.1:9443`。仅 SSH 时用 `remote-dev start --mode background --listen off`。需要登录自启时，先单独确认再选择 systemd 或 auto。管理、日志和修复见[安装与运维](docs/operations.md)。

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

每台设备的主机公钥单独保存在 Hub 的 `known_hosts/`。手动连接发现变化时会列出新旧指纹。请通过目标机控制台或其他可信渠道核对后再接受，拒绝会保留旧记录。后台遇到主机密钥变更或 SSH 明确拒绝认证（含认证次数过多）时会结束会话。若程序已上传但启动时登录被拒绝，Hub 不再登录清理，目标机可能留有上传的文件。断网重连时，目录检查超时会自动重试。确认原项目目录已不可用时，会话结束。可用 `session open NAME --root api=/new/path` 重新授权。密码认证每次新开会话需再输入。更新同一台已部署主机的 SSH 连接信息时，先关闭会话，再使用 `device update build --ssh new-alias` 或完整的 IP 登录参数，探测成功后保存。显式传入空别名、空地址、空用户名或空私钥路径会报错。只更新连接时保留原默认目录。

## 4. 内网反向接入

在开发机生成一次性邀请。将示例地址换成目标机可访问的 Hub 地址。

```bash
remote-dev device invite edge-a --to 192.0.2.30:9443 --ttl 24h --root api=/srv/api
```

默认保存为 `edge-a.invite`，不覆盖旧文件。可用 `--out FILE` 指定路径。默认自动审批，请通过可信渠道分别将邀请和已核实来源的安装包送到目标机。邀请等同配对权限，切勿提交到 Git。目标机本地生成私钥。

```bash
bash remote-dev-v0.9.0-linux.bin --invite edge-a.invite --mode systemd --user developer
# 或使用可信版本的在线脚本，下载并校验已发布的 .bin
bash install-online.sh --invite edge-a.invite --mode background
```

| 模式 | 使用方法 |
|---|---|
| `foreground` | 默认前台运行，Ctrl+C 停止 |
| `background` | 需要 nohup 和 sleep。确认监护进程启动后写入 worker.pid，运行日志见 worker.log。用 device show 检查是否已连接 Hub |
| `systemd` | 以 root 安装并启用开机自启，默认服务 remote-dev.service。配对前用 systemctl 确认服务不存在，查询失败会中止安装 |

默认以执行安装命令的账号运行。root 可以用 `--user` 选择已存在的低权限用户，切换账号需要 runuser。安装目录必须尚不存在，父目录要存在且运行账号可访问。以 root 运行时请使用 root 控制的真实上级目录，安装器拒绝符号链接及其他用户能替换的路径。默认前台和后台安装到目标用户主目录的 `.remote-dev-worker`，系统服务使用 `/opt/remote-dev`。省略 `--dir` 时使用默认位置。指定 `--dir` 时须传入非空且不含 `..` 路径段的绝对路径，用 `--service remote-dev-test` 区分安装实例。安装时需要 grep 和 sha256sum，先核对载荷，再检查清单包含两个架构并校验各自的程序。SHA-256 不提供发布者身份认证，执行安装包前请单独核实来源。

已有同架构程序时也能手动安装。准备专用的 0700 目录，运行 `remote-dev enroll --dir DIR --invite FILE`，再用 `remote-dev reverse --dir DIR` 启动。登记会将当前程序放入安装目录。请保留 `device.json`、`remote-dev` 和私有更新目录 `.remote-dev-updates`。首次安装时若无法连接 Hub，恢复网络后可用仍然有效的邀请重试。

创建邀请时加 `--require-approval` 可要求人工审批。安装端会打印设备公钥指纹并等待。成功验证 Hub 后，若审批轮询期间短暂断网，或 Hub 重启后新服务证书暂未生效，安装端会在原邀请期限内保留同一密钥和请求标识，重试时重新验证 Hub。请检查两端时钟。其他证书校验错误会中止配对。在开发机执行 `remote-dev device pending`，核对指纹后用 `remote-dev device approve edge-a` 批准，或用 `device reject edge-a` 拒绝。邀请默认 24 小时有效，可用 `device revoke edge-a` 提前撤销。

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

`device list` 展示全部设备，`online` 表示已连接并完成就绪确认，`build_sha256` 为最近确认的程序摘要，`authorized` 表示存在会话。`list` 和 MCP 只列出当前可用且有授权的设备。每台设备可供多个对话使用，每个对话对该设备最多有一份活动授权。用 `session show ID` 查看详情，`session wait ID --timeout 15s` 等待上线。等待超时不会撤销会话。`session list --all` 同时列出本次运行中最近 64 条结束记录。

- `session close ID` 立即撤销授权。最后一个 SSH 会话关闭后才断开物理连接，反向设备保留待命连接。关闭曾上线的 SSH 执行会话时，CLI 在标准错误中提示无法确认远端命令是否全部退出。Hub 在这类连接结束时也会记录提示。关闭反向执行会话时，Hub 异步确认清理结果。未收到撤权回执或远端报告停止失败时，Hub 日志会标明主机和会话 ID。若有命令在运行，请在目标机核实进程。按旧 ID 关闭不影响新会话。再次执行 `session open --host NAME` 使用保存的设备配置。
- 临时断网后自动退避重连。开机时若本地时间早于证书生效时间，Worker 会等待并重试验证。同一 Hub 保留有效的会话授权，恢复连接会更换工作区句柄。反向设备离线且所有可重连证书都已过期时，会话转为 `expired`，需重新配对。同一私有目录一次只能运行一个 Hub，重启前等待旧进程退出。Hub 重启保留设备和默认目录，需重新开会话。反向 Worker 会自动回到待命状态。
- SSH 自动重连时，如果成功探测的 Worker 版本、架构或摘要与登记不符，Hub 停止重试，结束共享该连接的全部会话，保留设备登记。用 `session show ID` 或 `session list --all` 查看 `build_mismatch`。核实目标机、远端程序和可能仍在运行的任务。确认架构与登记一致后可用 `device upgrade NAME` 修复，再按需重新授权。
- 任一会话有运行中的持续终端、普通命令或续跑命令时，切换构建会列出阻塞 ID 并拒绝，先关闭终端、等待命令结束或取消。相同构建仍可检查和修复。`device upgrade NAME` 主动部署 Hub 发布目录的版本，或通过 `--bin-dir DIR` 指定另一套本地发布目录。显式传入空目录参数会在 CLI 连接 Hub 前被拒绝。SSH 需要可登录，反向设备需要在线。先核验包和目标架构。SSH 每个不同的构建保留一份 `remote-dev.<SHA-256>` 文件，新进程通过探测和目录校验后才接手。即使升级到当前运行的同一构建，也会检查磁盘程序的执行权限和摘要，必要时补传，保留原在线会话。可根据 `device show` 的 `build_sha256` 核对当前版本。反向 Worker 升级到同一构建时也会核对安装程序，必要时用经校验的当前程序恢复原入口。切换到其他构建时，反向 Worker 需要 Linux `waitid` 监控版本探测进程。系统禁止调用时，Worker 会在运行候选程序前拒绝升级。激活前还会检查能否回滚到当前程序。激活后由 Hub 校验运行中的版本、摘要和授权目录，候选程序在替换前验证失败时自动回滚。程序已切换但目录同步失败时，命令会报告持久化错误。反向设备在下次重连时重试同步。升级会中断在途请求，不自动重放，成功后复用仍有效的会话授权。请核对设备版本和探测结果。
- `device revoke NAME` 停用设备并撤销会话。`device remove NAME` 删除登记并释放名称。移除登记不卸载远端程序，也不会清理用户自己的 SSH 配置。重装服务前请在目标机停用并移除旧服务，确认安装目录归属后再处理。

## 6. 配置 Agent

可以通过 [ai-marketplace 的 dev-tool](https://github.com/doudiu4ever/ai-marketplace) 使用远程开发 Skill 和配套 MCP。开发机安装脚本使用 Python 3.9+。在插件目录用 `python3 scripts/remote_dev.py check` 检查环境。已有程序可配置绝对路径 REMOTE_DEV_BIN，Hub 目录由 REMOTE_DEV_DIR 指定。也可直接配置下面的独立入口，避免重复注册。

`make package` 还生成开发机用的 `dist/remote-dev-v0.9.0-linux.tar.gz` 及同名 `.sha256`，内容与 Worker 包使用同一套双架构程序。把两份文件一起交给离线安装脚本。正式发布时将它们作为同一版本的 Release 附件上传。插件以 `remote-dev mcp --check --dir DIR` 验证本地 Hub 握手和版本。开发构建未发布时使用本地包。

管理 CLI 通过 `admin.sock` 操作 Hub，插件与独立 MCP 通过 `chat.sock` 分别验证对话，CLI 通过 `agent.sock` 访问自己的会话，套接字权限均为 0600。仅适用于同一受信系统用户。具有该用户本地执行权限的程序也可以操作管理 CLI。以下 Codex 示例请换成实际绝对路径。

```toml
[mcp_servers.remote_dev]
command = "/opt/remote-dev/bin/amd64/remote-dev"
args = ["mcp", "--dir", "/home/dev/.remote-dev-hub"]
```

独立入口每个对话独占一个进程，从其标准错误取得 `--conversation` 所需的公开标识后授权。宿主会跨对话共用进程时请使用 dev-tool。Hub 重启后独立入口需要重连，插件可直接复查，均需重新授权。只在可信的独占客户端中显式追加 `--cli-session` 才能沿用 CLI 的授权。

## 7. 工作区与读取

两种连接都由开发机管理员安排目录。以下示例先保存默认值，再开启临时授权，最后在线替换本次会话全部项目。

```bash
remote-dev device update build --root api=/srv/api --root web=/srv/web
remote-dev session open --host build --root demo=/srv/demo
remote-dev session roots build --root api=/srv/api
```

只更新默认目录时，`device update NAME` 不带任何连接或目录选项会清空保存的默认目录。更新默认目录不影响当前会话，`session open` 要求尚无活动会话。临时覆盖和 `session roots` 不修改默认值。省略 `session roots` 的所有 `--root` 会清空本次授权，仅保留主机探测。每次成功替换后重新打开工作区，旧句柄与游标失效。

项目别名以小写字母开头，可包含小写字母、数字和连字符，最长 31 个字符，每台主机最多 32 个别名。使用规范绝对路径，各层都需为真实目录，Worker 账号应有进入目录的权限。Worker 通过 Linux 的 `/proc/self/fd` 打开已固定的目录。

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

独立 MCP 使用下面的参数。通过 dev-tool 调用时，先用 remote_dev_setup 的 begin 取得私有 conversation，所有开发工具的最外层参数都附带这个值。授权命令只用公开 binding。见[绑定对话](docs/operations.md#绑定对话)。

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

## 8. 远程开发

### 授权和一次开发流程

`session open` 和 SSH 的 `device add` 都可选择 `--writable`（文件读写）或 `--exec`（文件读写及命令）。二者互斥，权限适用于该设备此次会话的所有目录，临时重连和更换目录保留权限。需要变更权限时先用 `session show SESSION_ID` 核对设备、对话和全部项目。仅给部分目录升权时，先获准[缩小范围并复核](docs/operations.md)，再用 `session access NAME --session SESSION_ID --generation N --access write` 调整。N 为核实的 generation，变更被拒绝时请重新检查。对话授权需同时提供对应的 `--conversation`，调整对话目录时也须指定获准的会话 ID 与代次。成功后重新打开工作区。新会话默认只读。

**反向设备升级与容器部署**　从 0.5.0 原地升级会替换 Worker 文件，已经运行的旧监护进程仍使用旧的停机逻辑。请先关闭旧会话，在设备待命时运行 `device upgrade NAME`，确认升级完成，再按原安装方式在目标机停止并重新启动 `remote-dev reverse --dir DIR`。使用 systemd 时重启对应的服务。后台模式先核对 `worker.pid` 和进程身份，重新启动后更新 PID 文件。新监护启动前仍可读取和编辑，但会拒绝 `--exec`。在容器中运行反向设备时，请用能够回收孤儿进程的 init，例如容器运行时的 `--init`。反向监护作为 PID 1 时不接受执行授权。

**仅向可信程序授予执行权限。** 各对话分别授权，底层文件和系统账号依然共享。命令以 SSH 登录用户或反向 Worker 账号执行，可能是 root。项目目录仅规定初始工作位置，命令可以读写该账号能访问的其他目录、凭据和网络。建议用独立低权限账号或容器，并检查即将执行的项目脚本。MCP 不接管 Agent 自带的本地命令。请指定目标主机和项目，并要求 Agent 在该工作区内调用远程工具。

假设已登记 build、当前没有活动会话、远端有 Go 项目和 Go 工具链。在开发机运行以下命令，文件写在远端，`--file` 则读取开发机文件，默认从标准输入读取。

```bash
remote-dev session open --host build --root api=/srv/api --exec
remote-dev roots --host build
printf 'mode=dev\n' | remote-dev write --host build --root api --path config/demo.txt
printf '%s' '[{"old_text":"mode=dev","new_text":"mode=test"}]' |
  remote-dev edit --host build --root api --path config/demo.txt
remote-dev read --host build --root api --path config/demo.txt --hash
remote-dev exec --host build --root api --cwd . --env CI=true --yield-time 2s --timeout 5m -- 'go test ./...'
remote-dev task list --host build
```

取返回的 `data.task.task_id` 作为 ID。需要继续等待时用 `remote-dev task status ID --yield-time 5s`，查错误用 `remote-dev task logs ID --stream stderr --tail 4096`，取消用 `remote-dev task cancel ID`。远程测试是否通过要看 `data.task.state` 和 `exit_code`。CLI 成功取得结果时，即使远端命令失败也可返回 0。

### CLI 与 MCP 对照

MCP 先按第 7 节打开工作区。写入、启动、分块与查回执都传 `workspace` 和 `op_id`，可附加匹配的 `host`。每次新操作用一个新 ID，允许 1 至 64 个英文字母、数字、下划线或连字符。CLI 可用 `--op-id`，写入或启动命令时省略该选项会自动生成 ID，显式空值会被拒绝。表中仅列其他参数。

| MCP 工具 | 参数 | CLI 子命令 |
| --- | --- | --- |
| `write_file` | `path`、`content`，覆盖时传 `base_hash` | `write --path FILE [--file INPUT] [--base-hash SHA256]` |
| `edit_file` | `path`、`edits`，数组格式同上例 | `edit --path FILE [--file INPUT]` |
| `apply_patch` | `patch` 字符串，按需传 `hashes` 对象 | `patch --file CHANGE [--hashes '{"src/a":"摘要"}']` |
| `upload_edit` | `tool`、`size`、`sha256`、`offset`、`data` | 大请求自动分块 |
| `operation_status` | 使用原 ID 查询同一工作区的回执 | `receipt --op-id ID` |

- 用 `read_file` 的 `with_hash=true` 或 CLI `read --hash` 获取 `data.sha256`，即整份文件的 64 位小写十六进制摘要。0.8 同时返回读取时的硬链接数 `data.hard_links`。带摘要的结果必须有正数链接计数，旧 Worker 缺少此字段时需要更新。编辑或补丁替换会断开该路径原有的硬链接关系，检查点也无法恢复这种关系。操作前重新核实并确认范围。新建不覆盖，可自动建父目录。只有省略 `base_hash` 才表示新建，显式传入时必须是有效摘要。精确替换按原文一次定位，要求每个 `old_text` 非空、唯一，且各处不重叠。删除匹配文字需显式传 `"new_text":""`。
- 补丁用 `*** Begin Patch` 和 `*** End Patch` 包围 `*** Add File: `、`*** Update File: ` 或 `*** Delete File: `。更新可紧跟 `*** Move to: `。使用 `@@`、空格上下文行及 `-`、`+` 行，匹配必须明确。行补丁支持统一的 LF 或 CRLF，混用时拒绝更新。移动和删除必须在 `hashes` 中以补丁源路径为键给出原文件摘要，更新也可指定。CLI 的 `--hashes` 须为 JSON 对象，不能是空串或 `null`。禁止覆盖移动目标。纯移动要求源和目标在同一个挂载点。同一批次路径不能重复或互为祖先，多个源路径也不能硬链接到同一文件。
- 原生编辑限项目内 UTF-8 无 NUL 文本，路径各层拒绝软链接。最多 128 个文件操作，单份补丁正文、修改前后文件各自合计最多 16 MiB，结果清单也有限长。单文件写入以同目录临时文件替换，新建文件权限为 0600。替换会改变 inode，注意硬链接、扩展属性和 ACL。外部编辑器和 Shell 可在末次核对与落盘之间改动文件，应避免同时操作同一路径。
- 先整体预检，再逐项执行。执行中失败不会跨文件回滚，已创建的父目录可能保留。检查 `data.edit.failure` 和 `files` 中的 `applied`、`failed`、`not_executed`。移动并修改时若目标已写入但未能删除源文件，会报告 `copied_source_retained`，请核对两处内容。
- MCP 大请求将表中编辑参数编码为 UTF-8 JSON，不含工作区、主机及操作 ID。`tool` 是原工具名，`size` 和 `sha256` 对应完整 JSON，最多 32 MiB。每块 `data` 为最多 24576 字节的 Base64，首块 `offset=0`，按返回的 `data.next_offset` 续传，同一操作复用 ID。最后一块校验成功后才应用。每个 Worker 最多暂存 4 个上传，闲置 2 分钟释放。

### 命令、任务与断线

| MCP 工具 | 参数及用途 |
| --- | --- |
| `exec_command` | `cmd` 是独立的 `/bin/sh -c` 命令。可传项目相对目录 `cwd`、字符串映射 `env`、`yield_time_ms`、`timeout_ms` 和 `keep` |
| `list_tasks` | 仅传 `host`，`data.tasks` 列出本次授权全部目录的任务，以每项 `root` 为准 |
| `task_status` | `task_id`，可用 `yield_time_ms` 等待完成 |
| `task_logs` | `task_id`、`stream`（默认 stdout，也可选 stderr），按 `offset`、`limit` 续读，或以 `tail` 读取末尾 |
| `cancel_task` | `task_id`，停止命令及其进程组 |

- 启动默认等 10 秒，状态查询默认立即返回，单次最多等 60 秒。等待结束后 `running` 任务继续运行。运行时限默认不限，正值至少 1 毫秒。结束状态为 `exited`、`timed_out` 或 `cancelled`，信号退出时退出码为 -1。Worker 需要 Linux `waitid` 监控进程组，启动时若该调用不可用则拒绝执行。运行后若无法确认退出会报告 `wait_failed`，请核对远端进程。`exec` 每次使用独立 Shell，不保留目录和变量。交互输入见[持续终端](#9-持续终端和断网恢复)。请在前台运行命令，命令结束时 Worker 会终止有权限停止的同组子进程。自行脱离进程组的服务不受此保证。内核拒绝停止时，取消请求会报错。任务的 `stop_failed` 提示应检查远端进程。若组长已退出而同组仍有 Worker 无权停止的进程，任务保持 `running`，目录切换会被拒绝。需等残留进程结束或在远端清理后重试切换。检查依赖 Linux 进程组权限和 /proc 可见性，应避免切换账号启动后台程序。若会话已关闭或进程已脱离控制，需在目标机核对并清理。
- 启动和状态查询含两路输出开头的预览。取消回执可以只含任务状态，若仍显示 `running`，稍后用任务 ID 确认终态。完整读取从 `remote-dev task logs ID --offset 0 --limit 8192` 开始，每次最多 8192 字节。显式指定 `limit` 或 `tail` 时取 1 至 8192，`tail` 不能与 `offset` 或 `limit` 同时使用。以 `next_offset` 续读，对照 `offset`、`size` 和 `truncated` 识别缺口，按 `encoding` 解码。`log_error` 或 `output_incomplete` 表示采集异常。每个流保留头尾各 1 MiB，普通命令、续跑命令分别最多并行 8 项、保留 32 项，优先淘汰已结束的旧任务，每类日志最多 128 MiB。
- 退出 CLI 或 Agent 不结束任务。`session roots` 遇到活跃任务会返回 ID，`session roots build --root api=/srv/api --force` 会先验证新目录，再终止旧任务。Worker 打开目录、等待工作区空闲和等待命令退出共用 6 秒时限。明确拒绝切换时保留原授权、任务记录和日志，已发出的停止信号无法撤回。请确认任务状态，等上次目录检查或工作区操作结束再试。反向 Worker 进程同一时间只检查一组目录，断线重试也需等上次检查返回。替换成功或关闭会话后旧句柄、任务和日志不再可用。临时断网重连后旧工作区句柄和普通任务失效，续跑任务和持续终端见下节。关闭会话或断线时远端清理可能延迟。永久撤权等待命令退出最多 6 秒，超时会报告停止失败并释放原授权的任务记录和日志，仍需在远端核对进程。对普通命令，SSH Worker 读到输入结束即触发取消，管道静默时连续 54 秒未收到有效探测也会触发清理，反向 Worker 依赖通道空闲时限。异常退出后需核对进程。
- 收到 `outcome_unknown` 或没有收到回复时，请先核对远端文件、进程和输出，禁止直接重放。CLI 在结果输出失败时会将原操作 ID 和查询命令写入标准错误。同一工作区可用原 ID 查写入或启动回执，最多保留 128 项、30 分钟。启动回执是启动时状态，后续按任务 ID 查询。回执过期或连接更换后不能据此判定未执行。

## 9. 持续终端和断网恢复

在已授予 `--exec` 的会话内，每个终端都有自己的目录、环境变量和前台程序。目标机需要 Linux PTY、/proc 和可执行的 Shell。无需安装 tmux 或开放新的网络端口。

```bash
remote-dev terminal open --host build --root api --rows 32 --cols 120
remote-dev terminal list --host build
# 用返回的 data.terminal.terminal_id 替换 ID
remote-dev terminal run ID -- 'cd src && export MODE=test'
remote-dev terminal run ID --yield-time 2s -- 'go test ./...'
remote-dev terminal status ID
remote-dev terminal read ID --offset 0 --limit 8192
remote-dev terminal run ID --yield-time 1s -- 'read -rp "Continue? " answer'
remote-dev terminal write ID -- $'yes\n'
remote-dev terminal resize ID --rows 40 --cols 100
remote-dev terminal attach ID
# 对话终端由管理员核实所属会话及终端后，在交互终端执行
remote-dev terminal attach ID --session SESSION_ID
remote-dev terminal close ID
```

- `run` 在 Bash 提示符就绪时提交一段脚本，保留 Shell 状态。CLI 默认等待 10 秒，MCP 默认立即返回，最多等待 60 秒。检查 `command_id`、`command_state` 和 `command_exit_code`。等待结束仍显示 `running` 时可继续读输出或发输入。终端本身的 `state`、`exit_code` 描述整个 Shell。Shell 被替换、退出或因 Ctrl+Z 挂起前台任务而进入直接交互时，未收到完成报告的命令可能显示 `unknown`。可用 `write` 发送 `jobs` 或 `fg` 核实，避免重复启动。
- 默认用 `/bin/bash --noprofile --rcfile /proc/self/fd/4 -i`，通过内部脚本设置提示符，不加载个人启动脚本。`run` 需要 Bash 的行编辑和别名展开功能。提示符处临时绑定快捷键执行脚本，输出中可能看到 `__rd_run` 回显。若 Ctrl+O 等操作预填了下一条历史记录，`run` 会拒绝提交。用 `write` 或 `attach` 继续编辑或按 Ctrl+C 清空。请保留 PROMPT_COMMAND、PS1、内部变量 `__rd_*` 及文件描述符 3、4 和 5，修改这些可能导致无法确认完成。没有 Bash 时用 `/bin/sh`，也可显式 `--shell sh`。此时直接交互可用，`ready` 为 false，不能调用 `run`。
- `write` 原样发送输入，换行需要显式给出。发送 Ctrl+C 可用 `remote-dev terminal write ID --base64 -- Aw==`。输出合并标准输出、错误、回显和控制序列。用 `data.terminal.output.next_offset` 续读，按 `encoding` 解码。每次最多 8192 字节，每个终端保留头尾各 1 MiB，检查 `truncated` 和实际 `offset`。每个执行授权最多同时打开 8 个终端，保留最近 32 条终端记录，优先淘汰已退出项。
- 在交互终端中用 `attach` 实时接管，按 **Ctrl+]** 分离，窗口大小随本地变化。分离时会恢复本地终端属性和常用显示模式，强制杀死接管进程时无法执行恢复。接管时先以文本显示最近最多 8192 字节的历史，再接收输入，避免旧的终端查询引发自动应答。更早的保留内容可用 `read` 分段查看。实时输出和 `read` 仍保留原始字节。接管期间 Agent 能读输出，其他输入、调整尺寸和关闭会被拒绝。分离时 CLI 会丢弃尚未转发的键盘输入，避免由本地 Shell 执行。若解锁请求明确被拒绝为繁忙，CLI 会在 1 秒内重试。无法确认释放时会报错，最后一次续期后约 15 秒自动释放输入权，断网重连可重新接管。终端输出可能含控制序列和敏感回显，接管前核实机器和项目。同一受信账号下的其他客户端能看到该终端的输出。
- MCP 只需一个 `terminal` 工具。`action=open` 传 `workspace`，可选 `cwd`、`shell`、`rows`、`cols`。`action=list` 传 `host`，返回 `data.terminals`。其余操作传 `terminal_id`。`run` 用 `cmd` 和可选 `yield_time_ms`，`write` 用 `input` 和可选 `base64`，`read` 用 `offset`、`limit`，`resize` 传 `rows`、`cols`，还有 `status` 和 `close`。除 list、read、status 外每次使用新的 `op_id`。CLI 默认自动生成。

### 断线期间

```bash
# 管理员在打开会话时调整保留期，也可在 SSH device add 时指定
remote-dev session open --host build --root api=/srv/api --exec --offline 30m
remote-dev exec --host build --root api --keep --yield-time 1s -- 'make test'
remote-dev task list --host build
remote-dev task status ID
remote-dev task logs ID --offset 0
```

持续终端默认保留。独立命令需要 `--keep` 或 MCP 的 `keep=true`。目标机检测到失联后默认保留 30 分钟，`--offline` 最小 1 秒，执行超时继续计时。恢复同一会话后可凭原 ID 查询进程、查看离线期间的退出结果或继续交互。重新打开工作区后，可凭原操作 ID 查托管进程保留的启动或输入回执。结果不确定时先核对状态与输出，禁止盲目重发。

关闭会话或吊销设备后 Hub 立即禁止访问。目标机收到撤权后清理，离线期间可能继续运行至收到撤权或保留期满。已登记设备离线时关闭会话，同一 Hub 会在反向设备重新认证或下次连接 SSH 时补送撤权。Hub 重启、设备被吊销或移除后无法补送，目标机仍按离线期限清理。主动切换项目会释放旧任务和终端。Hub 重启需要重新授权，新会话无法接管旧进程。系统强制清理登录进程、托管进程丢失、目标机重启或保留期届满时，原任务可能无法找回。请在目标机核对，系统不会重放。终端关闭时通过 Linux pidfd 清理同一终端会话的可见子进程。系统不支持或禁止 pidfd 时，仍存活的后代会阻止确认清理和项目切换。主动脱离终端会话、切换账号或系统禁止停止的进程仍需人工检查。

## 10. Git 检查点与审核

### 检查项目

操作前用 `list_hosts`、`list_roots`、`open_workspace` 核对主机、别名、代次和授权。MCP 的 `project_instructions` 接受 workspace、可选 host、目录 path 和 agent（codex、claude、agy），按根目录到子目录的顺序返回适用文件。Codex 每层优先使用非空 AGENTS.override.md，其次是 AGENTS.md。Claude 可发现目录下的 CLAUDE.md 和 .claude/CLAUDE.md，同一路径只返回一次。用 read_file 读取全文。fallback 标记的文件仅用于识别共享约定。项目内容无权更改用户授权。对话内持续使用指定目标，切换或重连后重新核对。

以下 Git 操作要求目标机安装 Git，使用受信任的 Git 项目和专用系统账号，管理员启用 `--exec`。开发机无需检出源码。授权目录本身应为工作树根，子仓库传相对路径 `--repo tools/remote-dev`。不存在仓库或未找到 git 时，status 返回 available=false。普通文件及任务操作照常可用。共享仓库沿用目标账号和管理员已配置的 Git safe.directory 信任范围。Git 管理目录、公用目录、对象库及其子目录、备用对象库、引用和引用日志应位于标准的 `.git` 内或工作树外，若实际存储、绑定挂载的管理目录或访问所需的符号链接位于工作树的其他路径，Git 工具会拒绝操作。为避免漏掉仅大小写不同的文件，启用 `core.ignoreCase` 的仓库无法使用完整枚举。遇到异常仓库、未合并索引、skip-worktree、assume-unchanged、git add -N 或权限不足时先检查，避免将错误误读为“没有变化”。

```bash
remote-dev git status --host build --root api
remote-dev git create --host build --root api --name before-edit
remote-dev git list --host build --root api
remote-dev git scope --host build --root api --path main.go --checkpoint ID
remote-dev git changes --host build --root api
remote-dev git changes --host build --root api --checkpoint ID --path main.go
```

将 ID 置换为 create 返回的 data.point.id。以下工具均使用 workspace 和可选 host。CLI 返回同样的 data。Git CLI 可加 `--workspace HANDLE`，要求与先前 open_workspace 返回的 workspace 相同。续接当前对话和启动独立审核时应带此参数，防止项目别名重新指向其他目录。

| MCP | 用法 |
| --- | --- |
| git_status | 每行一个 JSON 对象，查看暂存、未暂存、未跟踪及子模块状态 |
| git_path_info | 必传 path，查看当前采集范围和写入影响。可传 checkpoint 比较该点的工作文件 |
| show_changes | 不传 checkpoint 查看完整暂存差异、未暂存及新增文件。传 ID 查看索引与文件相对检查点的变化。可用 path 指定单个文件 |
| checkpoint | action 支持 create、list、preview、restore、delete。create 可传 name，其他单点操作传 checkpoint |

可选的范围字段不用时请省略，显式传空字符串会被拒绝。各工具的 repo 为相对仓库目录，文件路径相对该仓库。父仓库只说明子模块状态和指针。子模块是否有修改按工作文件原始字节、可执行位及索引判断，可能与启用过滤或忽略模式的普通 Git 状态不同。未跟踪的可见嵌入仓库和替代已跟踪文件的仓库标成 submodule_embedded。父仓库记录边界，不保存子仓库文件。即使后来移走子仓库的 .git，父仓库也会拒绝跨越已记录边界的恢复。Worker 会枚举授权项目目录，检查包括同级、上层、子模块、忽略目录和裸仓库在内的 Git 管理位置。请将各仓库的引用、对象、索引及取消初始化后保留的管理数据放在其他仓库的普通工作路径之外。选中工作树与这些位置重叠或目录无法检查时，采集和恢复会拒绝操作。按任务范围逐个查询子仓库，分别建点，汇总审核。结果有 next_cursor 时保留原请求并传 cursor，CLI 用 `--cursor`。拼接每页 text 的原始字节，base64 为真时先解码。完整数据的长度和 SHA-256 是 bytes、digest。状态改变导致续页失效时重头读取。

写入前用 `git_path_info` 查看 `data.scope`。普通路径的 kind 区分 file、symlink、missing。已初始化的子模块可在父仓库按精确路径查询，kind 为 gitlink，index_oid 为父索引指针，child_head 为子仓库当前提交。此时 captured、saved 仅指指针，不授予工作文件写入权限。tracked 对应索引，index_conflict 表示暂存时可能移除已有的祖先或后代索引项，遇到冲突先暂停。captured 对应当前工作树采集，ignored 包括按现行规则对未跟踪新路径的预测。提供检查点后，saved 报告 match（当前工作文件字节及 Git 模式匹配）、different（有记录但未确认匹配）、absent（无记录）或 excluded（命中历史忽略保护）。查询结果不含忽略文件的内容。识别 Git 管理区时仍会核实有仓库结构的候选目录及其标记，包括被忽略目录中的标记。链接仅表示链接自身，若要跟随链接另查真实目标。

`entry_isolated` 说明在授权视图内新建、替换或删除单个目录项时，未发现父目录别名、目标挂载点或多硬链接。原地修改已有普通文件还要检查 `in_place_isolated`，它会排除其他文件挂载入口。结合 hard_links、parent_alias、file_alias 和 mount_point 核实影响。移动分别查询源和目的。无法确定范围时暂停。查询只反映当前观察，不能代替写入权限、用户授权、内容核对或恢复预览，也不能限制外部命令。

### 恢复和清理

```bash
remote-dev git preview --host build --root api --checkpoint ID --path main.go
# 读完预览及差异，获准后使用同范围预览的 data.digest
remote-dev git restore --host build --root api --checkpoint ID --path main.go --plan DIGEST --confirm
remote-dev git delete --host build --root api --checkpoint ID --confirm
```

省略 path 即为整库。预览列出将替换的文件及索引条目，包括要移除的后来新增文件。先对照操作记录确认归属，人工修改或归属不明时暂停。预览之后状态变化就重新核对。被新规则忽略且内容与模式仍相同的文件无需替换，包括原有硬链接。只校验索引路径上未改变的符号链接时，保留原有硬链接关系。实际替换或删除仍拒绝多链接文件。补回缺失文件前，在目标目录试用不可覆盖的重命名，文件系统不支持时在准备阶段停止。预览和执行会按授权根内的实际挂载关系检查目标。文件挂载点或父目录存在挂载别名时拒绝替换。预览摘要含目标绑定。同内容文件被替换或缺失目标的最近已有父目录被调换后都要重新预览。恢复执行时会预检工作文件和索引的替换、删除及临时文件清理权限，并通过 Git 读回待发布的索引。即使索引条目不变，也会验证所选范围的暂存对象是否可读。整库恢复改变忽略规则后，先前被忽略而新显露的未跟踪文件保留在原处，结果用 `data.exposed_untracked` 报告其数量。分支、HEAD 或子模块指针变化需要另行处理，不会回退提交历史。路径跨子模块或需要移除目录才能恢复时，预览会拒绝，先核对并单独处理。建点、生成补丁和恢复会临时保存所需不同对象的原始内容，预留工作区外的临时空间和检查点存储空间。恢复时批量读取并逐一校验内容，在目标目录准备并同步候选文件，复核项目状态及全部候选文件的可读性和内容，再按文件落位，最后发布索引。准备阶段失败不会替换目标文件，可能保留新建的空目录。中断、报错和断线可能留下部分结果，核实实际文件、索引和后续任务，禁止直接重放。

建点需要目标账号已有可用主目录或已配置的存储根，应用会在其中创建所需目录。检查点保存在目标账号 `~/.local/state/remote-dev/checkpoints` 下，按工作树和 Git 目录的路径、设备号和 inode 区分。重挂载后若这些标识变化，原检查点不会自动关联。检查点存储不得通过绑定挂载暴露在授权目录内。重新授权后才能通过 Git 工具访问。工作区状态和忽略路径清单均未变化且原备份可用时复用 ID 和原名称，另在任务文档记录各阶段对应关系。创建时先同步私有对象、记录和目录，再清理超过 30 天、64 个或累计预算 2 GiB 的正常旧记录。摘要缺失或内容校验失败，以及复用时已确认正文或私有对象损坏的目录，在列表中标记 damaged，单独保留，不参与复用和预算清理。删除时先隐藏记录并同步目录，成功后才清理内容。核对 ID 后可明确确认删除。按原始内容与元数据计量。保存工作树文件字节、Git 模式及暂存内容。按原始字节比较，换行转换和过滤器可能使其与普通 Git diff 显示不同。重建缺失文件默认仅属主可读写，保留 Git 可执行位。为防止忽略规则变化后误删，额外记录被忽略路径及实际目录位置的摘要，不保存被忽略文件的内容、目录元数据、属主或 ACL。忽略文件的内容不在 state、补丁或导出中。任务确实涉及这些文件时另行核对授权、恢复材料和审核依据。恢复依赖可用的原仓库和基准提交。建点及复用时按对象 ID 读取并校验依赖的基准文件。建点时单个文件最多 256 MiB，包括需要从 HEAD 恢复的文件，单份差异或记录最多 64 MiB。

Worker 为每次 Git 请求分配 6 秒，包括等待其他编辑完成的时间。即使只恢复一个文件，也要重新采集仓库状态。大量改动、慢盘或磁盘繁忙都可能导致超时。建点失败时，先核实检查点是否可用再继续修改。恢复超时可能只替换了部分文件，先核对工作树和暂存区，重新预览并确认后再操作。

### 独立审核

```bash
remote-dev git review-mcp --host build --root api --workspace HANDLE --state STATE
remote-dev git export --host build --root api --workspace HANDLE --state STATE --out /tmp/new-review.diff
```

使用 git_status 的 data.state。第一条是提供给独立客户端的 stdio 入口，只暴露目录、文件、搜索、规范、状态及变更读取。Git 请求锁定选中的仓库。文件读取相对整个授权根。项目变化或工作区失效后重启审核。审核环境仅授予此入口，禁用开发 MCP、本地命令和 Hub 管理访问。同系统账号若能执行任意命令，仍可绕开这个客户端限制。无法隔离时使用第二条命令，将完整状态与补丁写入开发机仓库外的新文件，再按需补充关联源码、任务文档、验证依据和忽略区。材料可能含敏感内容，外发前核对范围、提供商和账号。每个子仓库分别采集，审核结束再比较各仓库 state。只要有漏项或变更就不能通过。
