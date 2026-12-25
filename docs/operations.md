# 0.9 安装与运维

适用于 Linux amd64 与 arm64，配套 dev-tool 0.4.0、CLI、Hub 和 Worker 0.9.0。目标机可只装静态程序。开发机用插件时需要 Python 3.9+。所有示例中的名称、路径和标识都要换成核实的实际值。

## 选择程序与启动方式

已有完整发布目录可直接用对应架构的程序。插件优先读取绝对路径 REMOTE_DEV_BIN，其次使用托管的 current，最后查 PATH。发布包未上线时，使用可信的本地 tar.gz 和同名追加 .sha256 的文件。在插件目录执行下列命令。先看 plan，再获准安装。设备或会话为 null 时，对应清单未知。停服后核对上次在线计划，管理协议不兼容时改用原版 CLI 核对。saved_listener 为保存的监听，listener 为运行中的实际地址。曾保存非 off 的监听时必须为 activate 明确传 --listen off 或获准的监听地址。activate 会切换托管程序、首次初始化并启动用户服务。只安装文件时不传 --confirm 和 --mode。离线执行 `python3 -I scripts/remote_dev.py install --archive /opt/packages/remote-dev-v0.9.0-linux.tar.gz`。发布且获准下载后可执行 `python3 -I scripts/remote_dev.py install --download`。

同一用户的各个 Hub 共用托管版本。切换前逐个核对使用该安装的 Hub、会话和任务，获准后再停止相关服务。插件会给两个架构的程序目录放置同一个 .remote-dev-use 文件的硬链接。只要有 Hub 仍持有共享锁，安装或回退就不会切换版本。旧版没有共享锁时 plan 显示 legacy_stop_confirmation_required。仅在确认所有使用旧安装的 Hub 都已停止后，才为 install 或 activate 添加 --confirm-legacy-stopped。

```bash
python3 -I scripts/remote_dev.py plan
python3 -I scripts/remote_dev.py activate --confirm --mode background --archive /opt/packages/remote-dev-v0.9.0-linux.tar.gz
# 发布后也可选择 activate --confirm --mode background --download
python3 -I scripts/remote_dev.py check
```

手工管理时在各终端设置相同的 PATH 和 REMOTE_DEV_DIR。示例的 /opt/remote-dev 为含 VERSION 和两架构程序的完整发布目录。首次使用全新的目录运行 init。已通过 activate 启动时直接检查 status。启动与停止前确认授权范围。

```bash
export REMOTE_DEV_DIR="$HOME/.remote-dev-hub"
remote-dev init --dir "$REMOTE_DEV_DIR"
remote-dev start --mode background --listen off --bin-dir /opt/remote-dev
remote-dev status
remote-dev doctor
remote-dev logs
remote-dev session list
remote-dev restart --listen 127.0.0.1:9443
remote-dev stop
```

start、restart 和插件 activate 省略 --ssh-config 会沿用保存的自定义配置。activate 会固定开始时的 SSH 配置路径或默认选择。若文件已移走或需要恢复 SSH 别名的默认配置，核对目标并获准后追加 --reset-ssh-config。两个选项互斥，不能传空路径。恢复默认配置可能改变别名对应的主机，重新核对连接和指纹。

plan 的 saved_mode 显示保存的启动方式，未配置时为 auto。激活前核对并明确传入获准的 --mode。示例使用普通后台。只有用户明确同意登录自启时才可选择 systemd 或 auto。省略时沿用激活开始时的选择。首次安装时保持目标父目录和短链接稳定。下载期间原 Hub 目录被移动、替换或服务配置发生变化会停止切换，重新核对 plan 并确认授权。

从 systemd 切换到普通后台时，若在禁用自启前后中断，plan 会显示 `pending_disable` 为 true。旧单元仍可能按原监听启动。先核对 status、活动会话和用户服务配置，暂停安装切换。确认仍要完成原先的切换后，可用 stop 停服并完成禁用，或在服务已停止时重试 `start --mode background`。restart 会先按停服规则处理当前实例。命令会核对原单元、实际启动命令和自启状态，确认 disabled 后清除标记。doctor 和 doctor --start 只提示中断。恢复后再查 plan，勿手改标记。

替换已有用户单元时若中断，plan 会显示 `pending_unit` 为 true。此时 saved_listener 可能仍是旧值。请先对照实际单元的 --dir、监听、配置、程序路径及当前会话，确认后再用 stop 或重试启停。CLI 核实服务文件及管理器的实际启动命令后，按中断前后哪份单元已写入来恢复对应的配置。遇到文件或覆盖配置不符时先排查差异，保留 service.pending.json。两类中断都会阻止插件切换共享安装，检查并处理提示中对应的 Hub 后重试。旧版没有共享锁的安装需要先确认所有相关 Hub 均已停服，缺少确认时会在下载前拒绝。

有托管程序或托管发布目录参与用户服务启停时，CLI 会在相应的共享安装目录中记录单元路径，文件名以 .remote-dev-unit- 开头。这些文件只保存路径，保留到清理该安装时。安装器核对当前及默认配置目录和已记录的单元，用户管理器可用时还会向它查询。若找不到用户总线且仍有相关单元，先恢复原用户环境并核实服务状态，不要删除记录来跳过检查。

插件 plan 报告 pending restart、installation_blocker 或无法核实 systemd 状态时，暂停切换安装。installation_blocker 提示共享安装正被占用、用户服务待重启或管理器状态无法确认。当前 Hub 自己也会占用托管安装。独立程序用 --bin-dir 指向托管发布目录时同样需要核对。先核对运行中的 Hub 和安装操作，处理阻塞，下载期间有新服务启动时也不能切换。激活中按 Ctrl+C 后等 CLI 完成清理，再用 plan 和 status 核实当前选择及服务状态。doctor --start 只恢复已保存的服务，保留现有登录启动设置。常规 start、restart 选择 systemd 时会开启持久登录启动，须提前说明并获准。用户服务正在自动重启时，先查状态并等待恢复，确需停止时另行取得授权。若管理器实际启动命令或主进程与目标 Hub 不符，先核对用户服务实际启动命令和覆盖文件，不能强制停服。若管理器加载的服务文件与当前路径不符，请核对 XDG_CONFIG_HOME 和用户管理器配置，确认原监听与托管方式后再处理。

自动模式优先启用用户级 systemd，随用户管理器启动，异常退出后重启。缺少 systemctl 或用户总线时，首次启动改用普通后台，后者没有自动重启。查询超时或权限不足时先检查用户管理器。已由 systemd 托管时，auto 保持原方式。可显式指定 --mode systemd 或 --mode background。前台调试用 `remote-dev hub --listen off`。只在需要反向连接时启用监听，跨机要选可达网卡并限制来源。用户单元按 Hub 私有目录的真实路径命名。若真实路径过长，可用稳定的父目录短链接访问套接字和启动服务，服务运行和下次登录时都要保留该入口。显式传入或已保存的 --bin-dir 会在启动前核对双架构发布文件及本机程序摘要。切换版本或原目录失效后需显式选择新的完整发布目录。指定的 SSH 配置必须是可读的普通文件。启动前检查配置、日志和目标单元，试写 Hub 目录并试绑定监听地址。使用普通后台替换用户服务时，先核实自启状态。若禁用失败则尝试恢复原自启状态和配置，仍需检查服务是否运行。使用 systemd 时会在单元目录试写并清理临时文件。原 Hub 正在使用的同一监听可以重启。若新旧地址重叠而无法确认新地址可用，请先核查监听和活动会话。预检无法保留端口，启动后仍需确认状态。若提示找不到已配置的服务单元，核对 XDG_CONFIG_HOME 和 systemctl --user 的实际状态，不能假设自动重启已取消。服务参数保存在私有目录的 service.json。logs 最多读取 hub.log 尾部 64 KiB，分享前核对设备名和路径。

stop 只会关停查询时核实的实例。若提示实例已更换，重新核对状态和活动会话。在 systemd 模式下，stop 停止当前进程，保留已有的登录自启设置。要取消下次登录启动，确认无会话后 stop，再按单元文件中的 --dir 核对 `systemctl --user list-unit-files 'remote-dev-hub-*.service'`，对相应单元执行 `systemctl --user disable 单元名`。切换到普通后台会禁用原用户单元。停止和重启默认拒绝打断活动会话。--force 影响所有对话和任务，必须单独授权。Hub 重启后保留设备、证书和默认目录，需要重新授权项目。

## 绑定对话

新对话默认在本地。用户指定远程目标后由插件调用 remote_dev_setup，action 取 begin。保留返回的 conversation 在原对话内，每次调用开发工具都携带该句柄。下面命令中的 BINDING 使用返回的 64 位公开 binding。独立 MCP 入口从专用进程标准错误读取该值。直接使用 CLI 开发时不带 --conversation，CLI 授权不会自动提供给插件。

```bash
remote-dev device list
# 首次登记 SSH，使用核实过的别名和通过其他可信渠道取得的指纹
remote-dev device add build --ssh build-box --fingerprint SHA256:实际指纹 --root api=/srv/api --conversation BINDING
# 已登记的设备在新对话中使用
remote-dev session open build --conversation BINDING --root api=/srv/api
# 调整已有会话前先检查完整范围，记下 generation 作为 N
remote-dev session show SESSION_ID
# 若还包含其他项目，且已获准仅保留 api，处理完回执、上传、任务和终端后再执行以下两行
remote-dev session roots build --conversation BINDING --session SESSION_ID --generation N --root api=/srv/api
remote-dev session show SESSION_ID
# 核实仅有 api=/srv/api 且已获准写入，M 为刚核实的 generation
remote-dev session access build --conversation BINDING --session SESSION_ID --generation M --access write
remote-dev session show SESSION_ID
remote-dev session close SESSION_ID
```

SSH 密钥确认和密码输入使用本地管理终端。首次登录或密钥变化时可省略 --fingerprint 查看候选指纹，独立核实后再确认。不要把密码、私钥或邀请正文发给模型。反向机器使用[独立邀请与在线或离线安装](../README.md#4-内网反向接入)，用 device show 核实已上线，再 session open。在线安装只下载版本固定的程序和校验文件，不发送邀请。

默认 read。变更前用 `session show SESSION_ID` 核对 host、conversation（本对话的公开 binding）、generation、access 和 projects 中的全部别名及绝对目录。对话变更用 --session 和 --generation 指定获准的会话 ID 与代次。变更后复查，若提示已变化则停止，重新核实范围和授权，禁止自动重试。session access 影响整个会话，session roots 替换全部项目并保留原权限。明确取得变更后完整范围的授权。仅批准部分项目升权时，须先获准缩小范围，核实并处理回执、上传、任务和终端的影响，缩小后复查再升权。write 可改文件。exec 包含编辑、Git、命令和终端，可访问整个远端账号。升权前明确取得同意，选择最小权限。权限和目录变更保留会话 ID，成功后旧句柄、回执、未完成的分块上传及任务记录会失效。升权前也要先查回执，核对文件并结束分块上传。若有运行中的命令或终端，先列出阻塞 ID。等待结束或经同意关闭，另获授权才可追加 --force。不能撤回已经发出的信号。切换后重新执行 list_hosts、list_roots、open_workspace 并核实权限和项目规范。

同机同路径或父子路径已有可写会话或写入申请时，即使只读进入也要核对冲突范围，获准后才能追加 --allow-shared。单纯降权无需这个选项。管理连接断开时会取消还在排队的会话加入和权限变更，已发给 Worker 的变更仍可能生效。中断后先查 session show 和实际工作区，不能直接重发。该提醒仅比较规范路径，不能识别不同挂载入口或外部程序。多个对话操作真实共享文件，写入前复查摘要和 Git 状态。需要隔离时用不同工作树和低权限账号。同一开发机账号可以使用管理 CLI，只适合互信场景。

需要真人接管对话的终端时，由用户核实终端 ID 和 session list 中的会话 ID，在交互终端执行 `remote-dev terminal attach TERMINAL_ID --session SESSION_ID`。仅此终端可用，按 Ctrl+] 分离。旧会话或工作区失效后需重新核实。切换 read、write、exec 会轮换执行租约，原会话已配置的离线保留时长仍有效。

## 掉线、恢复与诊断

- 插件进程仍在时以原 conversation 调用 remote_dev_setup，action 取 status。安装或 Hub 恢复后继续使用同一个入口。没有项目时核对 session list 的 ID、绑定、权限、状态和最后活动，禁止自动采用其他会话。
- 插件进程丢失后先创建新绑定。管理员核实是原对话，确认目标和影响后才运行 `remote-dev session bind SESSION_ID --from-conversation OLD_BINDING --generation N --conversation NEW_BINDING --confirm`。OLD_BINDING 和 N 分别取自管理员核对项目和权限时的 `session show SESSION_ID` 输出中的 conversation 和 generation。会话尚未首次上线且没有 generation 字段时填 0。绑定或代次有变化就停止，重新核实并取得授权。成功后旧绑定失效。无法验证时只可申请独立新授权。不要把句柄写入项目或跨聊天复制。
- 默认对话离开后仍保留授权。open 或 add 可选 --idle 30m，已受理的请求完成后才开始计算空闲时间，等待任务或终端返回也算使用，doctor 诊断及过期工作区或任务句柄的无效查询不延长授权。闲置到期会撤权并清理任务。另一个计时器 --offline 控制 exec 下托管任务与终端失去 Worker 控制连接后的保留时间，默认 30 分钟。普通命令不续跑。断线后先核对任务、终端、回执和文件现场，不重发结果未知的命令或输入。
- `remote-dev doctor --host build` 核对运行构建、双架构清单、CLI 和对话两条 MCP 入口、设备状态、证书、活动目录身份和阻塞 ID。无 SSH 会话时不会试登录。离线反向设备检查监听、网络、时钟和 worker.log。目录身份变化时核对实际项目，再决定是否重新授权。遇到故障时命令返回非零，未授权项目只提示状态。
- 先诊断，再获准修复，随后复查。已初始化但服务停止时，先检查 service.json。仅需 SSH 时传入 `--listen off` 并明确选择已获准的启动方式。未保存服务配置时，须先明确选择启动模式和监听。只有确认沿用已保存的配置及监听时才用 `remote-dev doctor --start`。用 status 核实实际监听并运行 doctor 复查。版本不一致时先按下节核查。查看管理日志时不要粘贴敏感信息。未确认服务身份或清理结果时在原终端或服务管理器核对。

## 升级与发布

同一托管安装供多个 Hub 使用时，分别设置 REMOTE_DEV_DIR 执行下列检查。切换版本前逐个记录监听、SSH 配置、发布目录、用户单元及自启状态。在 systemd 模式下，stop 保留登录启动。核对单元文件中的 --dir 并用 `systemctl --user is-enabled 单元名` 检查。经逐项授权停服后，对已启用的旧单元另行取得同意再执行 `systemctl --user disable 单元名`，仅本次登录启用的用 `disable --runtime`。禁用后再检查 is-enabled 输出。若仍有另一种启用方式，需单独核对并获准处理，直至确认为 disabled。无法安全处理其他单元时暂停切换。

只在选定的第一个 Hub 执行一次 activate。对每个其余 Hub，在核对其目录、监听及自启方式并获准后，使用新版 CLI 执行 `start --mode systemd --bin-dir 新发布目录 --listen 已批准的监听`，新发布目录取 current 指向的含 VERSION 的实际目录。该命令会启用持久登录启动，需要用户明确同意。原为普通后台的用 --mode background。暂不启动或不更改自启方式时让旧单元保持禁用，待授权后更新并按原约定恢复。逐个核对 status 的 bin_dir 和摘要、用户单元的 ExecStart 及启用状态，再执行 check 和 doctor。所有保留的旧目录在回退期内不删除。

1. 插件目录运行 plan，核对版本、所有对话及设备，先用原 CLI 检查需要保留的任务。获准后关闭会话，先记录 0.8 前台 Hub 的 --listen 和 --ssh-config，再从原终端停止它。升级不清空 Hub 私有目录或重新初始化。REMOTE_DEV_BIN 为空或恰好指向托管路径 `~/.local/share/remote-dev/current/架构/remote-dev` 的绝对路径时可用 activate。其他自定义路径需独立更新。
2. 使用对应包执行 activate 或切换到另一套完整发布目录，手工 start 时明确指定 --bin-dir。旧前台参数不会自动保存。获准后为 activate 或 start 追加原 --listen 和 --ssh-config。用 status 核实 bin_dir、监听及端口映射，再等反向设备上线。核对 check 和 doctor。安装先验包及两个程序再原子切换 current。单元发布失败会尝试恢复原单元。只有确认在服务提交前失败、服务配置和用户单元都没有变动、旧链接存在且 Hub 仍停服时，安装器才自动恢复旧链接。已提交启动或超时时保持当前选择，先核对 status 和用户单元。必要时停服并使用保留的旧程序和匹配配置恢复，不直接删除旧包。
3. 让原反向设备重连。0.8 Worker 缺少独立授权支持，在升级前不能打开项目。核对设备和目标版本并获准后执行 `python3 -I scripts/remote_dev.py upgrade-workers --confirm edge-a=登记ID1 build=登记ID2`，把示例替换为已确认 plan 的 host 和 id。登记变更时重新确认，不能自动改用新 ID。首台部署前记录两个架构的目标摘要，批内通过 --hub-sha256 固定 Hub 构建，切换构建会拒绝升级。Hub 用 --worker-sha256 和本版版本号核对读入的 Worker 载荷，核实后从内存部署相同内容。插件预检查验发布文件的类型、大小及摘要，实际传输由 CLI 按进度刷新空闲时限。doctor 按设备架构核对在线 Worker 的实际构建。离线反向机器推迟到重新上线并获准后，未连接的 SSH 机器在管理终端用 `remote-dev device upgrade build`。不同构建切换会检查同机所有会话，任一活跃任务或终端都会阻止升级。doctor 若报告升级持久化未确认，即使版本相同也应核对实际构建并等待重新连接后复查。失败先核对实际版本和摘要，见[升级细节](../README.md#5-设备会话及升级)。
4. 正式发布另需授权。推送匹配版本的 v 标签才会触发 GitHub Actions，依次检查源码和脚本版本、格式、测试、打包、演示和摘要。通过后仅创建草稿，附 .bin、.tar.gz、各自的 .sha256 和 install-online.sh。发布前人工核对来源、标签、附件及插件配套版本。摘要不代替可信的分发渠道。
