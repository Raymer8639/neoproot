# 变更历史

本项目从 Gitee 上游 [proot-scicat](https://gitee.com/scicat-team/proot-scicat) 接手维护。
以下版本记录整理自上游 git 历史。

## [v6.0.5.0] - 2026-12-06

**Fast 后端绑定查找、管道和 Netlink 改进**

- 大型 guest 绑定表按路径首组件的首字节缩小查找范围，保留最长前缀匹配和原有失效规则。真机交错 A/B 中，128 条绑定的查询中位耗时约从 594 ns 降到 111 ns。该数据衡量热缓存查找。
- 管道读端的临时引用改在 `pipe2()` 成功返回时建立，省去 `close()` 上的管道探测。路径别名和描述符状态清理仍使用原有停靠。
- Netlink 仿真按 `CLONE_FILES` 共享描述符表，`fork` 和 `dup` 保留同一 socket 的待收回复与 port ID。处理 `exec`、`CLOEXEC` 和 fd 复用，保留 `SOCK_NONBLOCK`。
- 包含上游同步 PR #107 的兼容性修复，包括绑定列表析构、路径尾点、`chdir` 错误码、F2FS 探针、ELF 程序头批读、信号退出码和 `statx` 错误传递。见[上游同步记录](proot/UPSTREAM-SYNC-2026-12-05.md)。
- ARM64 构建、Termux 原生候选的 8 组回归和 Arch 启动脚本验收通过。新改动无需 Android root。试用版沿用原有系统调用追踪路径。

## [v6.0.4.1] - 2026-11-15

**修复：Release metadata 为空时一键安装中断**

- 四段版本规则 `x.y.z.a` 的小补丁位 a+1。v6.0.4.0 的事务安装器在向 GitHub
  查询 Release metadata 后，用 `set -- $_me_out` 拆分"大小 摘要"两个字段；若该
  资产在 JSON 里存在但缺少 `size`/`digest`（空响应、限流桩、截断下载都会这样），
  awk 只会输出空白，词法拆分得到 0 个字段，随后 `META_SIZE=$1` 在 `set -u` 下
  报 `parameter not set` 并中断——此时事务已经备份完文件但尚未提交，真机更新
  即停在这一步（回滚正常，设备仍停在旧版本）。
- 现在把"没有字段"当作"没有 metadata"：metadata 只是交叉校验，缺失时继续用
  Release 的 SHA256SUMS 校验内容，不再把安装打断。
- 新增判别性回归：构造"资产条目存在但缺 size/digest"的 API 响应，旧脚本报
  `$1: unbound variable`，新脚本正常完成安装。安装器事务套件由 20 项增至 21 项。

## [v6.0.4.0] - 2026-11-15

**事务化一键安装、短性能门禁、no_new_privs 与 sendmmsg 修复**

- 按四段版本规则 `x.y.z.a` 将新功能位 z 从 3 增至 4，版本 **v6.0.4.0**。
- **一键安装是事务**：每个下载资产按 Release 的 `SHA256SUMS` / UM `MANIFEST` 校验大小与
  sha256；全部先落同前缀 staging；逐文件用"同目录临时文件 + rename"换新 inode，绝不 `cp`
  覆盖正在映射的 live shim；事务日志 `begin/done` 逆序回滚；SIGKILL 后任何 action 先恢复，
  `--recover` 可显式回滚；前缀锁与 guest 锁防并发。下载到但校验不符 → 硬失败并回滚；
  下载不到或 ABI 不符 → 按既有语义警告跳过，runtime 组整体跳过且不写 current。
- **安装器锁改为 `mkdir` 原子目录**：Android/Termux 禁止 `link(2)`，原"临时文件 + ln"的
  锁在真机上永远创建失败，随后每次安装都会被判"锁被占用"而拒绝。现在锁目录含
  `owner`（pid/starttime/purpose），死 pid 或 pid 复用才清理，释放只删自己那把锁。
- **新增短性能门禁**：`tools/benchmark-short-probe.c`（guest 单 ELF）+ `tools/benchmark-short.py`
  （JSON argv、ABBA 交错、每样本独立目录、marker/JSON/count/checksum 严格校验、median+MAD+
  配对块、样本不足或噪声大时 inconclusive）+ 63 项 host 自测，已接入 Make/CI。
- **no_new_privs 只在成功时提交**：入口不再乐观置位；`PR_prctl` 出口仅在 ORIGINAL 参数合法、
  `MODIFIED` 仍是 `prctl`、真实返回 0 且已过初始 execve 时提交。基线在 guest 自行用 seccomp
  拒绝 SET 的全停靠场景会错误返回 1，新版本返回 0（有判别性回归）。
- **sendmmsg 快路径**：`sendmmsg` 不再被无条件强制出口停靠；入口改用一次
  `process_vm_readv` 读整批 7-word msghdr（读不全才退回逐条），仅在确实需要逐消息处理时
  才申请停靠。connected 批次的停靠次数 2→1、逐条预读 256→1，translated 目的语义与只读
  msg_len/部分发送行为不变。
- 已验证范围：真机（untraced Termux）集成候选 **0 失败**（24 个脚本 + 4 个 Python 套件，
  仅 `fchmodat2` 按宿主能力 SKIP125）；容器内 bench 63 项、installer 事务 20 项/更新 8 项/
  链接与 shim ABI 全过。未声明长 soak、真实故障注入或生产 SLA。

## [v6.0.3.0] - 2026-11-14

**上游兼容性同步、UM 网络实态检查与一键安装更新**

- 按 Neoproot 的四段版本规则 `x.y.z.a` 将新功能位 z 从 2 增至 3，版本为
  **v6.0.3.0**。品牌保持 Neoproot，ARM64/Android、fast/UM、stat shim/USER_NOTIF
  和 L2S 定制继续保留。
- 逐项核对 termux/proot `52d65a4dc140ca554d241a1438ddd4f6b00c9813`
  （v5.1.107.102，自旧基点 77 提交）和 proot-me/proot
  `25dc6a3134891f98a79f57ce1c2c1b23ff15cad1`（v5.5.0），采用适用修复与已有等价实现，
  保留架构和策略差异，没有用上游整树替换本地实现。
- fast 兼容性更新涵盖 fork/exec 生命周期与丢事件恢复、ARM64 映射布局、Unix socket
  目的路径翻译与 sendmmsg 部分发送、readlink 返回长度及只读页保护、AT_EMPTY_PATH/statx、
  AT_EXECFN/auxv、no_new_privs 参数校验与继承，以及 Android SysV SHM 的 memfd 优先/ashmem 回退。
- L2S 仅在内核操作成功后提交计数与覆盖迁移，保留失败、同 family no-op、EXCHANGE 的语义；
  保留 9999 容量上限和 `--link2symlink-dirent` 独立 opt-in，不给默认目录枚举增加停靠。
  可选 `-DUSERLAND` 元数据仍存 tracer 内存，chmod 失败不污染状态，目录 rename/EXCHANGE
  按子树迁移，不向 guest 写 sidecar。
- UM 一次性 hostfs/ext4 wrapper 的 `--net-auto` 改按实态确认：vec0 必须同时具备全局
  IPv4 地址和该接口的默认 IPv4 路由；udhcpc 返回 0 本身不算配网成功。缺项则尝试静态回退，
  仍失败会诊断但继续执行 guest 命令；IPv6 配置继续执行，不被 DHCP 返回提前截断。
- 已包含 `tools/benchmark-first-output.py`：在未被追踪宿主上交错执行 fast/UM JSON argv，
  只认 stdout 的唯一完整 guest marker 行，按 monotonic 时钟记录首输出、退出/超时和双流字节数，
  并回收独立进程组。10 项 host 工具回归已接入 Make/CI；工具自测不代表新增真机延迟数据。
- 一键安装器 `scripts/install.sh` 默认固定 UM `um-arm64-v0.4.1` 和 passt `v0.4.0`，
  两者由各自仓库发布。优先取 UM Release 配套的 passt-bionic，下载失败才取指定 standalone
  passt。Termux 在 Neoproot 已是目标版本时，也会刷新旧 runtime pin 或补齐缺失/不可执行的
  kernel、stub、umnet、passt；完整且 pin 相同时跳过，不重编译 tracer，fast-only 安装保持禁用 UM。
  下载先暂存再替换；不完整时不记录为新 runtime pin，后续更新会重试。
- guest shim 继续拒绝未知或不匹配 ABI（包括 bionic 缓存进入 glibc/musl guest），tracer/shim
  必须来自同一 Release，更新后重启容器。一键脚本支持 `--update`、版本选择及自动 runtime 下载；
  仓库根目录源码安装器仍使用本地 runtime 路径参数，不接受 `--update`。

**已有隔离验证与边界**

- 默认候选在未被追踪 Termux 宿主原生构建成功；23 个相关 host 脚本最终为 **21 PASS、2 SKIP125**。
  两项跳过分别因缺少 Linux runtime-bindings 布局和宿主不支持 fchmodat2，不写成全项通过。
  readlink canary/只读页、sendmmsg 部分发送与页权限、statx 空 cwd 等新增兼容性回归均通过。
- USERLAND 独立构建与真实单 tracee 元数据集成通过，涵盖 stat/fstat/statx、自定义 UID/GID、
  chmod 失败、rename/no-op/EXCHANGE、子树迁移、native owner 可写和无 sidecar；仅 raw452 能力
  子项因宿主 SIGSYS/ENOSYS 跳过，其余继续执行。Bionic fchmod(O_PATH) 的 libc 包装行为与 raw
  SYS_fchmod 断言分开验证。
- 网络生成器的 8 个 host 场景通过，范围是一次性 wrapper，未扩展成常驻 session 结论。
  本次发布准备仅新增安装器/脚本检查，不重跑已通过核心测试；既有网络实测使用隔离的旧 UP 内核
  与候选 passt，不冒充新 runtime Release 的完整组合验收。没有新增长 soak、真实故障注入或
  当前 fast/UM 首输出性能对比。
- guest 自设 seccomp 拒绝合法 SET_NO_NEW_PRIVS 时，既有入口乐观更新虚拟位的边界仍存在；
  本次 GET/继承/非法参数回归不宣称覆盖该条件。UM 的默认 UP/ptrace 与安全边界保持原口径。

## [v6.0.2.2] - 2026-11-08

**`--shim-rootfs` 不再把 bionic 库装进 glibc guest**

- 事故：在 Termux 上跑 `install.sh --update --shim-rootfs <rootfs>`，Release 资产拉取失败
  （当天多次 504）后回退到 prefix 缓存，而缓存里是 **Termux/bionic** 版的 `libstatfast.so`
  （`NEEDED libdl.so` + `libc.so`）。它被复制进 glibc guest 后，容器里**所有程序都起不来**：
  先报 `libdl.so: cannot open shared object file`，补上 `libdl.so` 后又报
  `/usr/lib/libc.so: invalid ELF header`（glibc 的 `libc.so` 是链接脚本，不是 ELF）。
- 原因：`_shim_file_abi` 把 bionic 构建判为 `unknown`，而旧的守卫只拒绝「已知不匹配」，
  `unknown` 直接放行；缓存分支也完全没有 ABI 检查。
- 现在：缓存**必须与目标 ABI 一致**才会被使用；`unknown` 与不匹配一样**拒绝安装**，并指明
  是哪个文件、为什么；缓存不可用时给出明确 warn。装进 guest 的库必须 `NEEDED libc.so.6`
  （glibc）或 `libc.musl-aarch64.so.1`（musl）。
## [v6.0.2.1] - 2026-11-08

**启动不再刷警告；一键安装器两处修复**

- 容器每次启动都会打两条 WARNING（`stat-shim: ... newfstatat/statx/fstatat64 are NOT
  traced`、`seccomp-notify: USER_NOTIF listener ready`）。这两条描述的其实是正常路径，
  天天看到只会教人忽略警告。现在合并成一条 INFO，**只在 `-v 1` 打印**：
  `neoproot info: fast path: stat shim + seccomp USER_NOTIF`；默认启动完全静默。
- 修复 `neoproot-um` 不随安装更新：`neoproot` 本身就带 UML supervisor，`neoproot-um` 是
  同一二进制换名字（argv[0] 分发），但安装器只写 `neoproot`，升级后 `bin/neoproot-um`
  仍是旧版独立二进制。现在 `WITH_UM=1` 时刷新为 `-> neoproot` 相对链接（旧文件备份
  `neoproot-um.prev-<时间戳>`），已有 `uproot` 一并维护；`--without-um` 时旧文件改名
  `.stale-<时间戳>`，避免跑到错误的程序。新增 `tests/test-installer-links.sh`。
- 修复 `--shim-rootfs` 静默失效：`_install_shim_into` 曾把 rootfs 里**已有的**
  `libstatfast.so` 当作源文件，更新时源=目标，`cp` 报 `are the same file` 又被
  `2>/dev/null || return 0` 吞掉 —— 结果没有任何日志、旧 shim 原封不动，而新 tracer 配旧
  shim 会让 guest 进程崩溃。现在优先下载当前 tag 的 Release 资产，失败才回退 prefix 缓存，
  最后才保留同 ABI 的旧文件，每条失败路径都有 `log`/`warn`。
## [v6.0.2.0] - 2026-11-08

**stat shim：符号链接与相对名不再回退 tracer**

- `--link2symlink` 下以前**每个符号链接结果**都要经 USER_NOTIF 回退一次（96,650 条 stat
  的负载里 10,782 次往返，其中 9,668 次 tracer 无事可做）。现在改为读链接目标判定
  （basename 以 `.l2s.` 开头、或结果名是 `.l2s.*`、或读失败才回退）；为此 `seccomp.c`
  增加 tag 化 `readlinkat` ALLOW 规则（tag 在 `args[0]` 高 32 位），老 tracer 不设
  `NEOPROOT_STATSHIM_RL_TAG` 时 shim 自动退回旧行为。往返 **10,782 → 355**（剩下全是真
  `.l2s.` 链）。
- `AT_FDCWD` 相对名以前**一律回退** tracer（`du -s .` 2,021 次往返）。现在用缓存的 guest
  cwd 就地翻译并发裸系统调用；`chdir`/`fchdir`/`syscall` 清缓存，`..`、cwd 不可翻译、
  裸调用失败仍然回退。往返 **2,021 → 0**。
- 新增 `NEOPROOT_STATSHIM_STATS=1`：打印总调用、绝对/相对、裸调用、探测、回退按原因拆分
  与 bind 命中分布，用于判断 shim 是否还在走回退路径。
- 实测（Termux，Alpine 3.21 guest，4.0 GB 树，交错 5 轮中位）：
  `--link2symlink` 下 `du -s` **7,622 → 5,094 ms（−33%）**；
  `cd /bench && du -s .` **17,618 → 3,949 ms（4.5×）**；
  绝对路径无 L2S 不变（本来就没有回退）。
- 验证：Alpine guest 33 个用例开/关 shim 逐字节相同（相对路径、`..`、dirfd、`/bin/sh`
  符号链接、断链、`-b` bind、`--change-id=0:0`、L2S 硬链接链、`chdir` 后相对名），
  Arch glibc guest 抽查一致；`test-stat-shim-raw-stat.sh`、`test-link2symlink-stat-guard.sh`
  通过。
## [v6.0.1.0] - 2026-11-08

**Alpine/musl guest 也有 stat shim 了**

- 新增 `stat-shim/build-musl.sh`：从 Alpine 源取 musl/musl-dev 建 sysroot，用
  `clang --target=aarch64-linux-musl --sysroot=... -nostdlib` 交叉构建
  `libstatfast-musl.so`，不需要 guest chroot。
- `stat-shim/shim.c`：glibc 专用符号（`fstatat64`/`stat64`/`lstat64`/`fstat64`、
  `__xstat*`、`eaccess`）收进 `#ifdef __GLIBC__`；glibc 版导出的符号集不变。
- `stat-shim/MUSL.md` 记录两种 ABI 的差异、构建与验证方法。
- 实测（Termux + Alpine 3.21 guest，4.0 GB 目录树，`du -s`）：
  `--seccomp-notify` 17,683 ms → **4,503 ms（3.9×）**；不加速的 plain ptrace 是 20,359 ms。
  这台设备上 `fstatat64` 占全部 tracer 停靠的 89%（96,650/108,473），所以收益基本来自它。

**启动开销：164 ms → 137 ms（−16%）**

- `execve`：loader 跨调用缓存。以前每次启动都把 67,272 B 的 loader 重写到临时文件，
  而 `PROOT_MEMFD_LOADER` 变量被 export 却无人读取；现在按内容哈希命名发布，复用前做
  `O_NOFOLLOW`/属主/大小/逐字节校验，`mkstemp`+`rename` 原子落盘，`PROOT_MEMFD_LOADER=0`
  可回退。顺带发现旧实现从不 unlink 临时 loader。
- `seccomp`：USER_NOTIF 探针不再 fork 子进程，改用 `SECCOMP_GET_ACTION_AVAIL(USER_NOTIF)`
  与 `SECCOMP_GET_NOTIF_SIZES` 两次只读查询。
- 启动器：去掉 `sh -c` 一跳，在 C 里完成非阻塞 wake-lock、soft `RLIMIT_NOFILE=16384`、
  清 `LD_*`；保留一次 `/proc/self/exe` re-exec（Termux 预加载的 libtermux-exec 无法
  `unsetenv` 卸载）。`neoproot-um`/`uproot` 的名字分发不受影响。
- 新增 `tests/test-loader-cache.sh`、`tests/test-launcher-environment.sh`。

**按 guest ABI 安装 stat shim**

- `install.sh --shim-rootfs=DIR` 不再盲目复制 glibc 版：先看 rootfs 的
  loader（`lib/ld-musl-aarch64.so.1` 对 `lib/ld-linux-aarch64.so.1` /
  `lib64/ld-linux-aarch64.so.1`）判断 musl/glibc，再选
  `stat-shim/build-musl.sh` 的 `libstatfast-musl.so` 或
  `stat-shim/build.sh` 的 `libstatfast.so`。复制到 guest 时仍统一叫
  `/opt/neoproot/libstatfast.so`，tracer 的自动发现不变。
- 新增 `--shim-abi=musl|glibc`：rootfs 同时有两种 loader 或都没有时安装器
  会明确报错，不再猜测；这个选项用于不寻常的 rootfs 布局。
- `scripts/install.sh`（一键安装器）按 ABI 下载 Release 资产：
  glibc 用 `libstatfast.so`，musl 用 `libstatfast-musl.so`；Release 没有
  musl 资产时说明需要源码构建（`stat-shim/build-musl.sh`）或手动放置，
  并用 `readelf` 核对下载/缓存的库 ABI，避免把另一种 libc 的库装进 guest。
- 新增 `tests/test-shim-abi.sh`：用两个带空 loader 文件的临时 rootfs 跑真实
  `install.sh`，断言复制进 guest 的 `.so` 的 `NEEDED` 分别是
  `libc.musl-aarch64.so.1` 和 `libc.so.6`；同时覆盖双 loader/无 loader
  的报错与 `--shim-abi` 覆盖。
- README、`stat-shim/README.md` 与 `stat-shim/MUSL.md` 补充按 ABI 安装的
  说明。

**发布产物带上 musl 版 shim**

- 发布 workflow 在 `ubuntu-24.04-arm` 上用 `stat-shim/build-musl.sh` 额外构建
  `libstatfast-musl.so`，作为独立 artifact 进入 Release，并计入 `SHA256SUMS`。
  一键安装器因此能在 Alpine/musl rootfs 上直接拿到可用的 shim，不再需要用户
  自己编译。

## [v6.0.0.0] - 2026-10-31

**Out of the box: one command, every piece fetched from where it is published**

Version numbering changes to **x.y.z.a**: x for a change that breaks the way
you use the project, y for a large addition, z for a new feature, a for a fix.
This release is x=6 because the install layout and the release contents both
changed: it replaces v5.17.0 and v5.19.0, which are withdrawn. Their version
numbers also collided with the upstream PROOT series, which is what made them
confusing to talk about.

### One command

```sh
sh install.sh
```

It asks, in your language, and then does the rest:

- **Language first** -- `--lang en|zh`, or it follows `$LANG`, or it asks.
  Every prompt goes through one lookup, so the choice changes what follows.
- **Where to install**, and whether to include the UML backend and the stat
  shim. A summary and a confirmation come before anything is written.
- **The runtime comes with the backend.** Turning the UML backend on is the
  whole answer: the kernel, `stub_exe`, `umnet` and `passt` are downloaded from
  the releases that publish them. There is no kernel path to type.

### Where the pieces come from

Each project releases its own artifacts, so this repository builds and
publishes only neoproot:

| Artifact | Published by | Release |
| --- | --- | --- |
| `linux-bionic`, `stub_exe`, `umnet`, `passt-bionic` | [linux-um-arm64](https://github.com/Raymer8639/linux-um-arm64) | `um-arm64-v0.3.0` |
| `passt-android-arm64` | [passt-android](https://github.com/Raymer8639/passt-android) | `v0.3.1` |

That keeps a neoproot release about neoproot, and keeps neoproot CI from
cross-compiling a kernel on every commit. The versions are pinned to the set
this release was tested with; `NEOPROOT_UM_KERNEL_TAG` and
`NEOPROOT_UM_PASST_TAG` override them.

### It runs on older phones

- The build hard-coded `-march=armv8.2-a+dotprod+lse+crypto`, which is an
  illegal instruction on a pre-8.2 CPU: the link succeeds and the binary dies
  before printing anything. `build.sh` now reads `/proc/cpuinfo` and falls back
  to `-march=armv8-a`, saying which one it chose.
- `ulimit -S -n 16384` instead of `ulimit -n 16384`: the hard limit is left
  alone, so a lower one no longer prints an error on every run.
- The source build fetches the tag explicitly instead of `clone --branch`,
  which used to warn "not a commit" and land in detached HEAD.

### Updating

- `sh install.sh --update` replays the recorded choices, replaces the binary
  and the runtime, and does nothing when the recorded version is current.
  `--force` reinstalls anyway. The runtime is refreshed on its own when only
  its tag moved.
- `neoproot-um` is a link to `neoproot`; the dispatcher picks the command line
  from `argv[0]`, so `session` still reaches the supervisor.
- `--help` prints the resolved runtime paths, which is the first thing to check
  when a boot fails.
## [v5.16.0] - 2026-10-31

**Out-of-the-box install: optional UML backend, options everywhere, shim wired up**

The UML backend used to be something you had to know about: a second binary
nobody built, a shim you had to pass by hand, and an install script with one
argument. It is now a build option and an install option, and the shim
configures itself.

- Add `WITH_UM=1|0` to the build (`make WITH_UM=0`, `sh build.sh
  --without-um`, `meson setup -Dum=false`). The default keeps the UML
  backend, so nothing changes for existing users; `WITH_UM=0` leaves the
  supervisor and the session daemon out of `neoproot` (402 K instead of
  468 K) and does not build `neoproot-um` at all.
- A build without the UML backend still explains itself: `--backend=um` says
  the build has no um backend and points at `WITH_UM=1`, and `--backend=auto`
  never selects a backend that is not there.
- The switch reaches make's dependency graph through a generated
  `um-config.h`. Carrying it only in `CPPFLAGS` was wrong: make does not
  track variable changes, so switching `WITH_UM` reused objects compiled with
  the other setting and the link failed on `neoproot_um_supervisor_main`.
- `install.sh` takes options: `--prefix=DIR`, `--with-um`/`--without-um`,
  `--with-shim`/`--without-shim`, `--shim-rootfs=DIR` (repeatable) and
  `--help`. It builds with the same choice it installs, so the flag cannot
  disagree with the binary. With `--without-um` an older `neoproot-um` is
  renamed rather than left behind claiming a backend that is not there.
- `--shim-rootfs=DIR` copies the stat shim into that container rootfs at
  `/opt/neoproot/libstatfast.so`. The shim is a guest-ABI library, so
  installing it on the host does nothing for the guest.
- neoproot now finds the shim by itself: with `--seccomp-notify` on and
  `/opt/neoproot/libstatfast.so` present in the rootfs, stat is served
  in-process without anyone passing `--stat-shim`. `NEOPROOT_NO_STAT_SHIM=1`
  opts out.
- `build.sh` gained the matching `--with-um`/`--without-um`/`--help`.

## [v5.15.0] - 2026-10-30

**Persistent UML session daemon**

Boot a UML guest once and run commands in it, instead of paying a boot per
command. The end-to-end path runs on a real kernel with an ext4 root.

- Add `neoproot-um session start|run|stop|status`. `start` forks a daemon that
  holds the UML process and a control socket in a 0700 state directory;
  `run` passes one command to the live guest and returns its stdout, stderr
  and exit status; `stop` shuts the guest down and removes the state.
- The guest side is a real shell file, `src/backend/um_session_loop.sh`, which
  the build embeds as a C string. It can be checked with `sh -n` and run
  directly, which is why `tests/test-um-session-loop.sh` needs no kernel.
- Exchanges are files in the session directory that the guest already mounts:
  `channel/queue/<id>` in, `channel/results/<id>/` out, with `status`
  published before `done` so a reader never sees a half-written result. The
  request is claimed by rename, so it cannot be started twice.
- Exit codes follow the shell convention: 124 on timeout, 126 when the working
  directory cannot be entered, 127 when the command is not found, 128+n when
  the caller is interrupted. A session stays usable after a timeout.
- One session per name; a second `start` exits 125 with BUSY rather than
  queueing. The daemon ignores SIGHUP and SIGPIPE so it outlives the shell
  that started it.
- Measured on a phone, ext4 root, one vCPU: 15.3 s to start a session and
  0.54–0.68 s per command afterwards, against 10.1–13.7 s for a one-shot boot
  per command. The break-even is about three commands; a fifteen-command
  batch drops from roughly 178 s to 28 s.
- The guest loop polls rather than blocking on a FIFO. A FIFO created on a
  hostfs mount belongs to the guest kernel, so the host cannot write to it:
  `open` fails with ENXIO and a guest waiting on it waits forever. The
  intervals are adaptive (50 ms just after a command, 200 ms once idle)
  because waking a UML guest costs a host context switch and polling flat out
  measured slower per command than polling slowly.
- `session` is a front end of `neoproot-um`, not a mode of the one-shot
  command line: it decides whether this process becomes a daemon or a client,
  and only the daemon reaches the supervisor with `--session`.
- Known limits: one command at a time, no output cap, and the guest needs
  `setsid` for a kill to reach the whole process group.

## [v5.14.0] - 2026-10-24

**UML seccomp, SMP CPUs, and ext4 mount options**

- Add `--seccomp=off|auto|on` to the UML supervisor. The default stays
  `off`, which is the kernel's ptrace mode; `auto` uses seccomp when the host
  allows it and `on` requires it. Two syscall-heavy device A/B runs measured
  43-61 s with ptrace versus 4.2-5.1 s with seccomp; one-shot startup improved
  much less (roughly 0.8–1.1 s with ptrace vs 0.7–0.8 s with seccomp)
  because kernel boot dominates.
- seccomp mode is not a security boundary: the kernel documentation says its
  filter does not stop guest userspace from reading or writing all physical
  memory. The option is opt-in and the help text says so.
- Add `--quiet` to pass `quiet loglevel=1` to the UML kernel. This only
  suppresses boot messages; it is independent of the syscall mode.
- Tests cover the default (no seccomp argument), both explicit modes,
  `off`, `--quiet`, the combined form, and pass-through through the
  `neoproot` dispatcher with a mock kernel.
- Add `--cpus=N` for an SMP-enabled UML kernel. It passes `ncpus=N`, defaults
  to one CPU, and requires seccomp for more than one CPU because ptrace
  userspace can only drive one CPU thread.
- Add `--rootflags=OPTS` for extra ext4 mount options (for example
  `commit=60,data=writeback`). Read-only runs keep `noload` first and append
  caller options; hostfs rejects the option.
- Mount cgroup2 at `/sys/fs/cgroup` in the reference ext4 init so container
  runtimes see the expected hierarchy when the kernel provides cgroups.

## [v5.13.1] - 2026-10-18

**`--backend=auto` routes an image rootfs to the UML backend**

- `auto` used to choose from the guest command alone, so `-r <ext4 image>` with
  an ordinary command selected the default PRoot backend -- which cannot use an
  image at all, because PRoot translates guest paths into host paths and a block
  device has none. The run failed while PRoot bound the image as a rootfs, and
  `--cow-file` failed even earlier as an unknown option.
- The dispatcher now looks at what `-r` names before choosing: a regular file is
  a filesystem image, which only the UML backend can boot, so `auto` selects
  `um` for every command and `--auto-um-commands` cannot override it. A
  directory rootfs keeps the command-based choice.
- The other backends refuse an image rootfs, and `--cow-file` without the UML
  backend, with a message that names the cause and the way out
  (`--backend=um`, `--backend=auto`, or a directory rootfs) instead of
  `unknown option` or a failure inside path translation.
- Tests: the auto policy unit test covers directory/image/no-rootfs cases; the
  dispatch tests use a fake ext4 image (magic at 1024 + 0x38) with the mock
  kernel, and the CLI test checks all three backends' diagnostics plus that the
  UML backend really receives the image. All run on the Termux host and in CI.

## [v5.13.0] - 2026-10-18

**UML backend defaults to ext4, console fixes, `--net-auto`**

- Put the caller's terminal into raw mode while a UML run owns it. Three
  symptoms had one cause: the guest's line editor asks for the cursor
  position (`ESC [ 6 n`) and the answer was echoed back as `^[[r;cR`; input
  was echoed two or three times; and control characters were interpreted by
  the host terminal before the guest could see them. Pipes and redirected
  files are untouched.
- Run a hostfs guest command under `setsid -c`, so the console becomes its
  controlling terminal. The kernel execs the wrapper as PID 1 without calling
  `setsid()`, so `/dev/tty` could not be opened and every login shell printed
  `/bin/sh: can't access tty; job control turned off`, with no Ctrl-C, Ctrl-Z
  or job control. A missing `setsid` keeps the previous behaviour.
- Add `--net-auto` (implies `--net`): configure the guest side of the link.
  `--net` builds the link but leaves `vec0` down, because in UML the guest
  owns its interfaces and the DHCP server only answers a client that asks.
  `--net-auto` runs `udhcpc` first and falls back to the configured static
  address and gateway; neither failure stops the run. It works for both root
  kinds (the wrapper is generated by the supervisor and run from the guest's
  init either way), and `--net-ipv6` gets its address configured too.
- Bring the guest's loopback up for every hostfs run. Nothing did it before: the
  kernel does not configure interfaces and the wrapper is the guest's init, so
  `lo` stayed down and anything that talks to itself over `127.0.0.1` failed with
  `Network unreachable` -- which reads like a broken network path rather than a
  missing interface.
- Document that a hostfs root passes host ownership through unchanged. Files
  appear in the guest with the Termux app uid and `chown` cannot succeed (no
  `CAP_CHOWN` on the host side), so `apk add` reports `Failed to set ownership`
  for each file it installs; an ext4 root is the answer when guest-side ownership
  matters.
- Make the UML backend's default root an **ext4 image with a COW file**, and
  drop the hostfs-only restriction on `--net-auto`, the loopback bring-up and
  the `setsid -c` session wrapper so all three work on ext4 too. Hostfs remains
  available with `--hostfs` and is still what the PRoot backends use.
  Reason, measured on the phone: an ext4 root is faster for sequential IO
  (295 vs 242 MB/s write, 1.1 GB/s vs 672 MB/s read) and -- the part that
  matters -- it gives the guest real file ownership, so `chown` succeeds and
  `apk add` works instead of printing `Failed to set ownership` per file.
- Mount `devpts` in the ext4 reference init (and the UM harness init).
  `devtmpfs` provides `/dev/ptmx` but not `/dev/pts`, so allocating a pty failed
  with ENXIO: `sudo: unable to allocate pty: No such file or directory`, and
  the same would hit sshd, screen and any terminal multiplexer.
- `--net-ipv6` together with `--net-auto` now configures the guest's IPv6
  address and route as well. The auto path used to return as soon as DHCP
  succeeded, so the second, IPv6-only helper was started but the guest never
  got an address on it.

## [v5.12.0] - 2026-10-17

**`--backend=auto` chooses by what the command needs, and the UML guest can have IPv6**

- Make `--backend=auto` capability-aware. It used to be one question --
  "are the UML prerequisites configured?" -- so a caller who had set a kernel
  up for one container got the UML backend for every command, including the
  ones PRoot runs faster. auto now decides in two steps: first the
  prerequisites (a kernel, a stub and a rootfs, unchanged -- a command cannot
  make auto start a backend that was never configured), then the guest
  command. PRoot stays the default; UML is selected for a command that needs a
  real kernel.
- The default set is `docker dockerd podman podman-remote nerdctl containerd
  ctr runc crun systemd-nspawn machinectl mount umount losetup swapon swapoff
  unshare nsenter ip iptables nft bpftool`. It is a list of names, not a guess:
  the guest command's basename is compared, simple wrappers (`env`, `sudo`,
  `command`, `exec`, `nohup`, `time`, `stdbuf`) are looked through, and
  `VAR=value` arguments and value-taking wrapper options are skipped.
- Add `--auto-um-commands=LIST` (comma-separated basenames) and
  `NEOPROOT_UM_AUTO_COMMANDS` to replace the set; the option wins. An empty
  value means the default set and `none` means no command ever selects UML.
  The option is neoproot's own and never reaches a backend.
- Report both outcomes: `selected the um backend (command 'docker' needs a real
  kernel)`, `selected the default backend`, and -- when a command needs a
  kernel and none is configured -- `would use the um backend for 'docker', but no
  kernel/stub/rootfs is configured; using the default backend`. The four
  existing auto configurations are unchanged, and `--backend=fast`, `--backend=um`
  and the default path ignore both the list and the command.
- Add `--net-ipv6` to the UML backend, wired to the IPv6 support the UM harness
  already has: `umnet` starts its second, IPv6-only `passt` helper. Add
  `--net-ipv6-addr=ADDR[/PLEN]` and `--net-ipv6-gw=ADDR` (defaults stay
  `umnet`'s own `fd00::2/64` and `fe80::1`, so nothing is restated from here) and
  `--net-ipv6-dns=ADDR|none` (default: `umnet` reads the host's resolver). The
  IPv6 options are a mode of `--net`: without it the run fails with
  `neoproot-um: --net-ipv6 options require --net` instead of booting a guest
  that was promised a stack it does not get. IPv4 argv is byte-for-byte
  unchanged.
- Split the dispatcher and the auto policy out of `main()` into
  `src/cli/backend.c` and `src/cli/auto_backend.c`, so both can be tested
  without a kernel, a rootfs or ptrace.
- Add `tests/test-auto-backend.c` (linked against the policy: command
  extraction, wrappers, list precedence, option consumption, and the exact
  stderr sentences) and `tests/test-auto-commands.sh` (end to end through a
  mock kernel that records whether UML was reached). Extend
  `tests/test-um-supervisor-net-argv.sh` with the IPv6 vectors and
  `tests/test-um-supervisor-cli.sh` with the `--net-ipv6`-without-`--net`
  refusal; wire the new tests into `tests/GNUmakefile` and CI.

**ext4 COW files can outlive a run, and ext4 guests can have binds**

- Add `--cow-file=PATH` to the UML backend. An ext4 image still gets a
  temporary COW file by default and that file is still deleted when the run
  ends; naming one keeps it, reuses it on the next run -- so the guest sees its
  earlier writes -- and never writes the base image. The file is created when
  missing, an empty file is treated as a placeholder, and a file that was made
  for a different image is refused with a message instead of a failed root
  mount. `--readonly` and `--cow-file` are mutually exclusive.
- Support `-b host:guest[:ro]` on ext4 roots, where it used to be rejected.
  An ext4 guest has its own root, so sources are host paths; the guest init
  mounts them through hostfs (read-only for `:ro`). The supervisor describes
  the binds in `/run/neoproot/binds` and the init declares the feature in
  `/run/neoproot/init-features`; a run that asked for binds and found no
  declaration fails instead of running the command without them, and a
  guest-side mount failure is reported through `/run/neoproot/protocol-error`.
  `tests/um-init-ext4.sh` is the reference init.
- Add CLI contract tests for both (`tests/test-um-supervisor-cow-file-cli.sh`,
  `tests/test-um-supervisor-ext4-binds-cli.sh`) and real-UML cases in
  `tests/stability-um-backend.sh`: COW persistence across two runs, no
  persistence and no residue without `--cow-file`, and ext4 binds that are
  read, written, kept read-only, with the base image unchanged.

## [v5.11.0] - 2026-10-17

**Backend selection becomes real, and one command line works on every backend**

- Implement `--backend=auto`. It used to parse and then behave exactly like the
  default. It now selects the UML backend only when the caller configured its
  prerequisites -- a kernel and a stub (options or non-empty
  `NEOPROOT_UM_KERNEL`/`NEOPROOT_UM_STUB`) plus a rootfs -- and the default
  PRoot path otherwise, reporting the choice on stderr. It does not probe
  `PATH` for a kernel: an experimental backend is never switched on behind the
  caller's back.
- Make the `--` separator mean the same thing on every backend. It was
  forwarded unconditionally, so `neoproot -r rootfs -- cmd` died with
  `unknown option '--'` on every backend except UM, and one command line could
  not be reused across backends. The CLI now consumes it and the UML dispatcher
  restores it, delimiter-optional included.
- Give the UML backend a real network (`--net` via `umnet` + `passt`:
  DHCP/DNS/ICMP/TCP) and a terminal whose size and `SIGWINCH` are forwarded to
  the guest. The guest is no longer told a hard-coded `1.1.1.1`: the host's
  resolver is read unless `--net-dns=` says otherwise, and `--net-dns=none`
  announces none.
- Stop leaking the `~/.uml/<umid>` runtime directory on a killed or panicking
  run: the supervisor (and the device gate, which does not go through it)
  removes the directory once the kernel it names is gone.
- Report the session directory in the error message when it cannot be created,
  instead of a bare "Permission denied".
- Add `tests/test-backend-cli.sh` (wired into CI) fixing the separator routing
  and the `auto` decision without a kernel or a rootfs.

## [v5.10.14] - 2026-10-03

- Fix Codex 0.160 sandbox startup on Termux by keeping long Unix socket
  aliases alive across fork and exec without exposing them as guest mounts.
- Emulate the mount attributes and namespace behavior required by modern
  bubblewrap, preserving readonly, nodev and nosuid semantics across binds,
  clones and pivot-root.
- Add regressions for internal bindings, long socket lifetimes, mount
  attributes and binding-cache path boundaries.

## [v5.10.13] - 2026-09-30

- Render NEOPROOT as a five-line ASCII banner in version/help output.
- Update builder credit to Raymer8639 and the project URL to the maintained
  GitHub repository; preserve the original copyright notice.

## [v5.10.12] - 2026-09-30

- Fix Codex 0.159.2 SIGBUS during stat-shim-enabled startup: retain remote
  pointers for untouched argv/env strings instead of copying cached reads
  onto a small shared CLONE_VM/CLONE_VFORK spawn stack.
- Do not inject a guest preload into static ELF files, which cannot load it;
  their raw stat syscalls remain handled by USER_NOTIF.
- Add a shared spawn-stack canary regression; old tracer fails, fixed tracer
  passes. Codex startup and terminal mouse-mode cleanup verified on Termux.

## [v5.10.11] - 2026-09-27

- Replace the legacy UPROOT version banner with NEOPROOT.

## [v5.10.10] - 2026-09-26

**Fix direct stat syscalls under `--stat-shim` (Go, `gh`), and make Meson a
first-class build**

- Fix a silent wrong-result bug for programs that issue `newfstatat`/`statx`
  themselves instead of going through libc. Go's runtime does exactly that, and
  `--stat-shim` had removed those syscalls from the seccomp filter, so an
  untagged raw call reached the host kernel and had a guest path resolved in the
  host namespace. The visible symptom was `gh` failing with
  `unable to find git executable in PATH`. The shim now tags its own translated
  calls in an upper register word; the BPF filter allows only tagged calls onto
  the fast path and routes untagged direct stat syscalls through the tracer's
  USER_NOTIF channel. Ordinary libc-wrapped stats keep the in-process fast path.
- Add `tests/test-stat-shim-raw-stat.{c,sh}`: a probe that calls
  `syscall(SYS_newfstatat)` directly with an empty stub shim, covering an
  absolute guest path and an AT_FDCWD-relative name. It fails on the previous
  tracer with `ENOENT` and passes on this one.
- Build the freestanding AArch64 loader directly inside the Meson graph instead
  of recursing into the GNUmakefile, and line the compiler/linker flags up with
  it. Fixes two portability problems found by CI: Ubuntu's Meson 1.3.2 does not
  substitute the `@OUTDIR@` placeholder in `custom_target` commands, and its
  GNU ld rejects the lld-only `--rosegment`. Meson now computes explicit
  build-dir paths, runs `objcopy` from the build directory with a relative
  `loader.exe` so the embedded `_binary_loader_exe_*` symbols match GNUmake,
  and selects `--rosegment` only when `ld.lld` is available.
- Add a `fchmodat2` flag-semantics regression
  (`tests/test-fchmodat2.{c,sh}`). It runs on a kernel that implements syscall
  452 (verified on a Linux 6.8 ARM64 runner) and skips elsewhere. The tracer
  reads `fchmodat2` flags from the fourth register; the upstream patch reads the
  *mode* (`SYSARG_3`), so a mode carrying the `0x100` bit was mistaken for
  `AT_SYMLINK_NOFOLLOW`. Confirmed discriminating: the test fails when that
  bug is reintroduced.
- GNUmakefile is still present and kept in sync; it is not removed in this
  release.

## [v5.10.9] - 2026-09-25

**Fix `--stat-shim` breaking `eaccess()` and recursive GNU make**

- glibc implements `eaccess()` as an internal `stat()` followed by `access()`. The internal stat bypasses LD_PRELOAD, while the shim-mode filter lets non-sentinel stat syscalls reach the host kernel directly. The two halves require opposite path forms, so glibc `eaccess()` returns `ENOENT` for guest paths. GNU make 4.4 uses `eaccess(program, X_OK)` before `posix_spawn()`, causing direct recursive `$(MAKE)` recipes to fail with exit 127 before a child is created.
- Interpose `eaccess()` and issue one `faccessat2(AT_FDCWD, path, mode, AT_EACCESS)` with the untouched guest path. The tracer still translates the access family, preserving virtual-cwd and binding semantics.
- Add `tests/recursive-make.mk` as a minimal manual regression fixture. Validated the direct-spawn target and Linux/UML `make -n defconfig` with the production tracer and fixed shim. Interleaved 50,000-iteration absolute `fstatat` measurements averaged 6.812 us/op with both old and fixed shims.

## [v5.10.8] - 2026-09-19

**Handle `fchmodat2`, and stop hard-coding the `/proc` comparison**

- Register `fchmodat2` (ARM64 452, Linux 6.6+) everywhere `fchmodat` already was:
  `sysnums.list`, the aarch64 syscall table, the seccomp filter and the
  path-translation switch. Without it a kernel that implements the syscall would
  run guest calls with an untranslated path -- silently `ENOENT` for guest paths,
  or acting on a host path that happens to exist. Ported from upstream
  `ea1551f2`, except that the flags are read from `SYSARG_4`: upstream reads
  `SYSARG_3`, which is the *mode* (a mode such as `0600` already carries the
  `AT_SYMLINK_NOFOLLOW` bit), so upstream would almost always take the symlink
  branch by accident. Not verifiable on the maintainer's device: Android's own
  seccomp policy answers syscall 452 with `SECCOMP_RET_TRACE` (an event reaches
  the tracer even with this filter entry removed) and the kernel does not
  implement it either, so calls still end in `ENOSYS`; the filter entry itself is
  confirmed emitted (`sc=452 name=fchmodat2`).
- `readlink_proc2()` passed a hard-coded `PATH1_IS_PREFIX` to `readlink_proc()`.
  For a direct child of `/proc` the base *is* `/proc` rather than a strict
  subpath of it -- `/proc/self`, `/proc/thread-self`, and `/proc/device-tree` on
  ARM, whose target is absolute -- and the wrong comparison sends that case down
  the wrong branch. Compute `compare_paths("/proc", base)` instead (upstream
  `59410ba6`).

**Keep the release job honest about its own assets**

- The tag job now checks out the repository, ships `scripts/install.sh` as a
  release asset, and prepends the install block to the generated notes. Updating
  a release needs `PATCH /releases/{id}`; the previous revision patched
  `/releases/tags/{tag}`, which is a 404, and failed the `v5.10.7` run after a
  successful publish. The step retries the by-tag lookup, patches by id, skips
  itself when the block is already there, and downgrades any remaining failure to
  a warning instead of failing a published release.
- `scripts/install.sh` no longer clobbers the caller's workdir variable, which
  had made the `EXIT` trap clean the wrong path and leak the download directory
  on every Linux install.
## [v5.10.7] - 2026-09-19

**Install in one command**

- Add `scripts/install.sh`, shipped as a release asset so
  `curl -fsSL .../releases/latest/download/install.sh | sh` works: it builds from
  the tagged source on Termux (bionic) and downloads the verified release binary
  elsewhere, backing up any binary it replaces. The release job now attaches it
  and puts the install block above the auto-generated notes.
- The maintenance dependency is the Termux package `libtalloc`, not `talloc`:
  the documented `pkg install ... talloc` failed with `E: Unable to locate
  package talloc` on a clean Termux. Fixed in `build.sh`, both READMEs and the
  installer, which now installs only what is actually missing.
- READMEs lead with the installer and carry the measured metadata numbers
  (`du -As /usr` 33.3 s -> 14.4 s, single `stat` 288.7 -> 8.1 µs) instead of the
  older sysbench-only table. Add the canonical GPLv2 text as `LICENSE` so the
  repository no longer reports `NOASSERTION`; `COPYING` keeps the upstream
  PRoot/CARE notice.

**Keep the `--stat-shim` environment on every guest exec**

- `--stat-shim` leaves the stat syscalls untraced, so a guest program resolves
  guest paths only while it holds both the preloaded shim and the
  `NEOPROOT_STATSHIM_*` configuration in its environment. Anything that
  sanitizes the environment takes path translation away with it: `sudo` is
  setuid, glibc drops `LD_*` for `AT_SECURE` programs and sudoers resets the
  rest, so `sudo pacman -Q` died with `error: failed to initialize alpm
  library: (root: /, dbpath: /var/lib/pacman/) could not find or read
  directory` while the same command without `sudo` worked. The tracer now
  re-injects the preload and the configuration into the environment of every
  guest `execve`, after the caller built it, so no launcher can undo it; host
  (bionic) binaries are skipped because the shim is guest ABI. Verified with
  the environment stripped the way `sudo` strips it: `pacman -Q` returns 0 and
  the injected variables appear exactly once at every exec depth.
- Fix the lifetime of the strings the shim path and the rootfs are read from:
  they were allocated on `tracee->ctx`, a per-stop scratch context that
  `get_tracee()` frees and recreates at the first stop after the command line
  is parsed. The `/tmp/proot-loader-XXXXXX` path allocated right afterwards
  reused that memory, so the tracer ended up injecting the loader path as
  `LD_PRELOAD`. Both strings now live on the tracee's life context, and
  children get a copy instead of a shared pointer.
**Correct the performance baseline quoted for `--stat-shim`**

- The v5.10.6 entry below compared the shim against `--seccomp-notify` without
  the shim, not against the plain tracer path. Re-measured against a
  no-notify/no-shim baseline on the same device: `du -As /usr` 33.28s ->
  14.37s (**2.32x**, identical output `4007438`), while `--seccomp-notify`
  alone reaches only 31.15s (1.07x). On a small tree (1220 entries) the shim is
  ~1.05x and notify-only is 1.8x *slower* than the plain path, because
  `notif_can_continue_fstatat()` refuses `SECCOMP_USER_NOTIF_FLAG_CONTINUE`
  whenever link2symlink or fake_id0 is active, so every stat is fully
  emulated.
- Per-call cost (2000 calls, us/op, plain / notify / shim): absolute `stat`
  288.7 / 96.6 / 8.1, dirfd-relative 308.5 / 114.4 / 4.4, `AT_FDCWD`-relative
  203.8 / 90.9 / 92.9, direct `syscall(SYS_statx)` 324.5 / 106.5 / 10.4. The
  in-process shim is the optimisation; `--seccomp-notify` is the channel its
  fallbacks need.
- No effect on compilation: an 80-file `cc -O0` build takes 18.23 / 18.45 /
  18.30s, `-O2` 18.99 / 19.12 / 19.29s, and `cc -M` 13.7 / 14.5 / 14.3s across
  the three modes. Builds are bound by process startup, parsing/codegen CPU and
  header I/O, not by the stat syscalls the shim accelerates.

## [v5.10.6] - 2026-09-19

**Keep the guest `LD_PRELOAD` off the tracer**

- Apply the `--stat-shim` preload only in the forked child, right before
  `execvp`, and clear it before the sysvipc shm-helper re-execs the tracer.
  Putting the guest-ABI path into the tracer's own environment made Android's
  bionic linker resolve it on the next host `execl("/proc/self/exe")`, so `i3`
  died with `CANNOT LINK EXECUTABLE "neoproot": library
  ".../libstatfast.so" not found: needed by main executable`.

**Translate the paths the in-process fast path cannot resolve**

- Send a relative name at `AT_FDCWD` (the tracee's cwd is virtual) and any
  stat whose raw host call fails (a component may be a symlink to a guest
  absolute path, e.g. `fnm_multishells/<id> -> /home/...`) back through the
  tracer's USER_NOTIF channel. Before this, `ls -al` printed the host mode of
  the bind source and fnm/Node paths failed with ENOENT.
- Interpose libc's variadic `syscall()` so code that issues `statx` itself
  (libuv does, for `uv_fs_stat`) is translated as well; the shim's own raw
  calls go through `dlsym(RTLD_NEXT, "syscall")` so they cannot recurse.
- `--stat-shim` now requires `--seccomp-notify` unconditionally. Without that
  channel the stat syscalls stay untraced and both cases above would silently
  return host-resolved results, so the shim is refused with a warning.

Device A/B (aarch64 Termux host, glibc guest): ON/OFF `find` over
`/usr/share/doc` byte-identical (5723 paths), `dsh --version` = `0.1.5-rc.1`,
`i3 -C` clean. Microbenchmark (3000 calls, us/op): absolute `stat` 343.6 ->
11.8, dirfd-relative 122.9 -> 8.0, `du`/`find` still 1.08-1.62x faster than
without the shim. The only change is that `AT_FDCWD`-relative stats now take a
round trip (103 vs 110.6, no worse than the traced baseline) instead of
returning wrong results in 7.7.

**Optional `--stat-shim` in-process path-stat fast path**

- Add `--stat-shim=<guest-lib>`: removes `newfstatat`/`fstatat64`/`statx`
  from the seccomp filter and `LD_PRELOAD`s a guest-ABI library that performs
  bind translation and fake_id0 in-process. Add a link2symlink-safe raw `fstat`
  fast path (disabled while L2S is active). On the reference device
  `du -As /usr` drops ~1.8x and a dirfd-relative `fstatat` ~70x.
- link2symlink results stay exact: the BPF routes a stat to USER_NOTIF only
  when the shim ORs the sentinel `NEOPROOT_STAT_SHIM_FLAG` (`0x40000000`) into
  its flags, so only symlink / `.l2s.*` cases pay the tracer round trip.
  `--link2symlink` without `--seccomp-notify` refuses `--stat-shim` instead of
  returning wrong link types or counts.
- Ship `stat-shim/libstatfast.so` (built on the aarch64 glibc CI runner) as a
  Release asset with a `SHA256SUMS` entry, and add `stat-shim/build.sh`,
  `stat-shim/shim_test.c` and `stat-shim/README.md`. Cache the last non-root
  bind prefix per thread to reduce repeated longest-prefix scans.
- Cover the historical glibc stat ABI in the shim: `stat64`/`lstat64`/
  `fstat64`/`fstatat64` and the versioned `__xstat*`/`__fxstatat*` entry points.
  A guest built with `-D_FILE_OFFSET_BITS=64` resolves `stat()` to `stat64`, so
  interposing only the public names let such a call bypass the shim and issue an
  untranslated raw syscall (visible as i3 "unable to find the configuration
  file" under `--stat-shim`). Device A/B: `du -As /usr` 31.04s -> 16.88s with an
  identical output hash, `/usr` `find` unchanged at 81419 paths, L2S and
  fake_id0 results identical ON/OFF.

## [v5.10.2] - 2026-09-12

**Keep Git object-store files as real regular files under `--link2symlink`**

- Skip `link2symlink` when `link`/`linkat` dest is a Git object-store
  path (`objects/<2hex>/<38 or 62 hex>`, `objects/pack/*`,
  `objects/info/*`). The kernel returns `EPERM` on Android; Git
  `finalize_object_file` then `rename`s the tempfile into place. Host
  `git clone --local` no longer dies on L2S chains (CVE-2022-39253).
  pnpm's `files/<2hex>/` store is unchanged. Existing chained objects
  are not rewritten.
- Tests/CI: `test-link2symlink-git-objects`; mmap follow-at-open
  probe no longer uses a Git loose-object layout.
- Chore: share `lower_openat2_to_openat`, free USER_NOTIF buffers on
  partial alloc failure, drop unused `src/.check_seccomp_filter.c`.

## [v5.10.1] - 2026-09-12

**Emulate openat2 resolve flags after lowering to openat**

- Keep lowering `openat2` to `openat` so translated host-absolute
  paths are not rejected by kernel `RESOLVE_BENEATH`. Store the full
  `how.resolve` mask (including the seccomp restart path) and emulate:
  `RESOLVE_NO_SYMLINKS` (`ELOOP` on symlink components, except a final
  `O_PATH|O_NOFOLLOW`), `RESOLVE_BENEATH` (`EXDEV` for absolute or
  escaped paths), `RESOLVE_NO_XDEV` (`EXDEV` across `st_dev`), and
  `RESOLVE_NO_MAGICLINKS` (`ELOOP` on `/proc` magic links).
  `RESOLVE_IN_ROOT` stays the existing bwrap path. `RESOLVE_CACHED` is
  ignored; unknown bits return `EINVAL`.
- Silence the ARM64 pokedata workaround warning when `SETREGSET`
  returns `ESRCH` because the short-lived tracee already exited.
- Docs: GitHub Release assets are ARM64 Linux/glibc CI builds, not
  Termux Android binaries. `make clean` deletes and regenerates
  `src/build.h` so `--help` does not keep a stale `git describe`.
- Tests/CI: `test-openat2` now expects kernel-shaped `ELOOP`/`EXDEV`
  for `NO_SYMLINKS` and `BENEATH` instead of treating those flags as
  no-ops.

## [v5.10.0] - 2026-09-06

**Optional seccomp USER_NOTIF path for `newfstatat`**

- Add `--seccomp-notify` to emulate `newfstatat`/`fstatat64` with
  `SECCOMP_RET_USER_NOTIF` (Linux 5.0+ `NEW_LISTENER`). Without the
  flag, kernel 4+ keeps ptrace `SECCOMP_RET_TRACE`. A failed probe
  exits instead of silently falling back.
- The tracer completes path translation, fake_id0 uid/gid, and L2S
  nlink on a dedicated RECV thread, then `SEND`s the result. Never
  `CONTINUE`. A cached host `O_PATH` dirfd skips `translate_path` on
  the `AT_SYMLINK_NOFOLLOW` basename hot path; `dup2` is checked with
  `kcmp`/inode because it is not in the default BPF list.
- Tests/CI: add CLI probe and pipe regressions for translation, bind
  overlays, L2S nlink, and dirfd cache hit/stale.

## [v5.9.8] - 2026-09-06

**Faster directory metadata scans via dirfd basename reuse**

- Cache the translated directory of a guest `dirfd` and, for a single
  relative component with `AT_SYMLINK_NOFOLLOW`, skip walking parent
  path components. `close`/`dup`/`exec`, binding changes, renamed
  directories, more-specific binds, and SCM_RIGHTS fds stay on the
  slow path.
- Tests/CI: add a dirfd reuse, rename, L2S nlink, nested bind, and
  SCM_RIGHTS regression.

## [v5.9.7] - 2026-09-05

**link2symlink follow-at-open so Git mmap stays BPF-direct**

- Keep guest `/.l2s/<internal>` names guest-shaped during canonicalize.
  Rewriting them to a host-absolute path under `PROOT_L2S_DIR` made the
  next hop walk `/data/data/...` as a guest path and return `ENOENT`,
  so Git could not `open`+`mmap` relative `.git/objects` and Node/Tauri
  reported pnpm-linked modules missing.
- Ordinary `open` follows the L2S backing regular file; `mmap` stays
  unintercepted. Copy-materialize is limited to `execve`, `O_PATH`,
  `readlink`, and absolute ordinary open (Node CJS require). `lstat` /
  `O_NOFOLLOW` keep link semantics, and unmaterialized members still
  masquerade `st_nlink=2`.
- Tests/CI: add a relative `open`+`mmap` regression that checks backing
  contents, nlink masquerade, and that the visible names stay symlinks.

## [v5.9.6] - 2026-09-05

**Gradle/glibc `faccessat2` fallback on kernels without the syscall**

- Lower `faccessat2` to `faccessat` in both syscall enter and seccomp
  restart paths, keeping only `AT_SYMLINK_NOFOLLOW`. Android/PRoot-Distro
  kernels commonly return `ENOSYS`; glibc 2.33+ uses `faccessat2(...,
  AT_EACCESS)` for POSIX `[ -x ]`. Restarting the original syscall left
  the previous result (ENOENT/-2 on ARM64) in `SYSARG_1`, so the next
  check used `dirfd=-2` and failed with `ENETDOWN`.
- Tests/CI: add a missing-then-present `faccessat2(AT_EACCESS)`
  regression covering the Gradle launcher dual `[ -x ]` sequence.

## [v5.9.2] - 2026-08-27

**Codex bubblewrap root-bind compatibility patch**

- bwrap/Codex sandbox: preserve `openat2(..., RESOLVE_IN_ROOT, "/")`
  semantics while lowering to `openat`, so bwrap resolves the original root
  through its `/oldroot` descriptor rather than the temporary tmpfs root.
- bwrap/Codex sandbox: retain the already-assembled virtual binding tree when
  bwrap performs its final `pivot_root(".", ".")`, keeping the Codex executable
  and home tree available to the sandboxed process.
- Tests/CI: register procfd mount targets and the `RESOLVE_IN_ROOT` root-bind
  sequence in the release and portable ARM64 workflows.

## [v5.9.0] - 2026-08-23

**Compatibility, safety, and regression coverage release**

- link2symlink: add the opt-in `--link2symlink-dirent` mode, which reports
  verified `.l2s` pseudo-hard-links as regular directory entries while keeping
  the high-performance default unchanged.
- Performance: restore Termux `HAVE_PROCESS_VM` build detection so eligible
  builds use `process_vm_readv` and `process_vm_writev` instead of ptrace
  word-at-a-time memory access.
- bwrap/Codex sandbox: preserve covered bindings through pivot/oldroot and
  provide the virtual mountinfo view for inherited `/proc` directory fds.
- Safety: reject startup under a pre-existing ptrace tracer and direct users
  to run neoproot from the Termux host rather than nesting PRoot.
- CI: make basic and advanced smoke-script failures fatal; run process-vm,
  covered-oldroot, and traced-startup regressions in both ARM64 build modes.
- Release artifacts: publish the optimized ARM64 `neoproot` binary and the
  `neoproot-portable` build using `-march=armv8-a -mtune=generic`.

## [v5.8.0] - 2026-08-19

**Android/Termux 容器与 sandbox 兼容性发布**

- bwrap / Codex sandbox：补齐 `clone`、`mount`、`pivot_root`、`/oldroot` 与显式 `/proc` binding 的用户态兼容路径，Android/Termux 下的 sandbox 可正常启动、读写和清理工作区文件。
- procfs 与文件描述符：修复经 `/proc/self/fd/N` 的执行和 `readlink` 映射；补齐 `close`、`close_range`、`dup`、`exec`、fork 及进程退出后的缓存生命周期，避免陈旧 fd 路径和 PID 复用。
- 模拟挂载：为运行时 `tmpfs` 补齐与 procfd 一致的 `/proc/self/mountinfo` 视图，修复 bwrap 对挂载点的检查；覆盖 `openat2` 和路径转义。
- 网络与命名空间：选择性回移上游 AF_NETLINK 路由仿真、网络命名空间、挂载命名空间、`devtmpfs`/`devpts` 兼容改动，改善 Android 宿主上的容器程序兼容性。
- 安全与回归：加固路径与 fake-id0 元数据处理；新增/扩展 Termux 下的安全、procfd、`close_range` 和 tmpfs/mountinfo 回归测试。
- 验证：ARM64 CI 的 release / portable 两种构建均通过；Termux 真机验证覆盖 bwrap/Codex sandbox、procfd、`close_range`、fork map、tmpfs/mountinfo 和工作区读写删除。

## [v5.7.3] - 2026-08-15

**neoproot 时代首个正式版（项目/二进制改名后）**

- 上游 termux/proot 跟进（选择性回移）：
  - link2symlink `/proc/<pid>/fd/<fd>` 名字替换（7ff389a1，fork 适配：FILTER_SYSEXIT open 家族 / GUEST_PATH 链名采集 / self-fd 解析 / 同目录模式补记）
  - openat2 支持（114a7c6，现代 tar/coreutils 解包）
  - canon 顺序符号链接计入 MAXSYMLINKS（d86f355）
  - AArch64 SP 16 字节对齐（28baec5）——**容器启动体感加速**
  - seccomp 合成 sysexit 后恢复 SYSARG_1（cd02c79，ARM 寄存器别名）
  - no_new_privs 按 guest 意图报告（571a6c0，enter 侧标记版，sudo-rs 兼容）
- AT_EXECFN 三通道闭环：getauxval（loader 栈上 auxv 修补）+ /proc/self/auxv（open enter 改写）+ PR_GET_AUXV（出口后处理，内核 6.4+ 远期）
- 修复首次 seccomp 事件模式探测竞态（flags=0 首事件误入断言，fork 既有隐患）
- 项目改名 neoproot（GitHub 仓库 Raymer8639/neoproot；二进制 neoproot，uproot 软链兼容）
- README 双语化（英文默认 + README.zh-CN.md）


## [5.6.0-scicat] - 2026-05-01

**（当前版本，上游最后一次提交）**

- 魔改 uproot：C++23 极致性能版
- 裁剪兼容：放弃通用架构，换取 ARMv8.2 满血性能（含 NEON/dotprod/lse 优化）
- 引入 `neoproot` 主程序（历史名 uproot）：自动执行 Termux 环境初始化（wake-lock、`ulimit -n`、清理 `LD_*`）
- 系统调用路径高性能优化（`-fomit-frame-pointer`、`-funroll-loops`、去栈保护）
- 进程退出 `signal 11` 警告消除、进程存活判断
- 中文 VNC 退出卡死修复
- 内置自动高优先级调度 `setpriority(-20)`
- 实测：极重负载性能领先官方 7.2%

## [5.6.0-scicat] - 2026 年初（正式版）

- 修复 ptrace 权限问题，`setresuid`/`setresgid` 可用
- Debian apt 正常运行
- 安卓 12+ 适配

## [5.5.0-scicat] - 正式版

- 双平台兼容版（Termux + Linux）
- 移除 src 目录下的独立 Git 仓库，使其成为普通目录

## [5.1.3-scicat] - aarch64 修复版

- 解决 asm / Shell / 链接错误
- 含 JIT / AI 扩展
- Termux 专属：安卓 12+ 适配、root 模拟、屏蔽 talloc、后台保活

## 初始版本

- 基于官方 PRoot 的 Termux/Linux 优化版首发

---

## 本仓库（GitHub 接管维护）新增

### 2026-08-07（接管首日）

- 移除已停服的 Travis CI 配置，新增 GitHub Actions CI（ARM64 runner 构建 + 测试 + 自动发布）
- 新增 `build.sh`：Termux 一键构建/安装脚本
- Makefile：`MARCH` 变量可覆盖（默认 ARMv8.2 满血优化）；未安装 `upx` 时自动跳过压缩
- 重写 README，新增本变更日志
