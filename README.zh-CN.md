[English](README.md) | **简体中文**

# neoproot

面向 ARM64 的 PRoot 分支，专为 Android/Termux 容器优化。neoproot 适合在手机、平板上的 Debian/Ubuntu 用户空间中运行 Node.js、pnpm、TypeScript、nvim、bwrap 等高频系统调用工作流。

GitHub Release 资产是 **ARM64 Linux（glibc）** CI 产物。Termux 必须用 **本机 bionic** 编译，不要把这些文件装进 `$PREFIX/bin/neoproot`。

> **项目状态（2026-12-19）：** neoproot 的优化已做到极限——剩余开销来自 ptrace 本身。目前没什么实质性可做的了，因此本仓库可能很少更新（只会有零星的 bug 修复和小兼容性补丁）。

[![CI](https://github.com/Raymer8639/neoproot/actions/workflows/ci.yml/badge.svg)](https://github.com/Raymer8639/neoproot/actions/workflows/ci.yml)
![平台](https://img.shields.io/badge/platform-ARM64%20%2F%20Android-blue)
![语言](https://img.shields.io/badge/language-C23%20%2F%20C%2B%2B23-orange)
![许可证](https://img.shields.io/badge/license-GPLv2-green)

## 目录

- [安装（一条命令）](#安装一条命令)
- [在 Termux 中手动编译](#在-termux-中手动编译)
- [为什么使用 neoproot](#为什么使用-neoproot)
- [支持的环境](#支持的环境)
- [UML 后端](#uml-后端可选的第二执行后端)
- [后端选择与 `--` 分隔符](#后端选择与---分隔符)
- [性能依据](#性能依据)
- [构建说明](#构建说明)
- [贡献与支持](#贡献与支持)

当前版本为 **v6.0.5.0**（`x.y.z.a`）。Fast 后端加快大型 guest 绑定表的查找，将管道探测移至 `pipe2()` 出口，并让线程和描述符副本共享 Netlink socket 的仿真状态。验证结果见 [CHANGELOG](CHANGELOG.md)。

## 安装（一条命令）

```sh
curl -fsSL https://github.com/Raymer8639/neoproot/releases/latest/download/install.sh | sh
```

在 Termux 上需要 `pkg install clang make llvm binutils pkg-config libtalloc`，编译 bionic 二进制还要几分钟；ARM64 Linux 上无需编译。

脚本会自动识别平台：在 **Termux** 上安装编译依赖，用对应 tag 的源码编译出 bionic 二进制，备份旧二进制后装进 `$PREFIX/bin`；在 **ARM64 Linux** 上下载 release 二进制、用 `SHA256SUMS` 校验后放进 `PATH`。只有显式传 `--shim-rootfs` 时才会修改指定的 guest rootfs。不放心管道执行可以先看 [scripts/install.sh](scripts/install.sh)，`sh scripts/install.sh --help` 可看全部参数：常用的是 `--version`、`--prefix`、`--portable`、`--lang`、`--update` 和 UM/shim 开关。

`neoproot-um` 会安装（或刷新）成指向 `neoproot` 的相对链接，因为 supervisor 就是同一个二进制的另一个名字；旧版本留下的独立 `neoproot-um` 会先备份成 `neoproot-um.prev-<时间戳>`，已有的 `uproot` 别名也会一并指向新二进制。

## 在 Termux 中手动编译

务必在 Termux 宿主上编译。Linux CI / Release 文件不能当 Termux 的 Android 二进制用。

```sh
pkg install clang make llvm binutils pkg-config libtalloc
git clone https://github.com/Raymer8639/neoproot.git
cd neoproot
sh install.sh

# 或使用 Meson 构建（GNUmakefile 仍是基准实现）：
# 请先用包管理器安装 meson+ninja。
CC=clang CXX=clang++ meson setup builddir
meson compile -C builddir
meson install -C builddir
```

安装脚本会把 `neoproot` 放到 `$PREFIX/bin`。

**ARM64 Linux**（不是 Termux）可以从 [Releases](https://github.com/Raymer8639/neoproot/releases) 下载 `neoproot` 或降低指令集要求的 `neoproot-portable`，校验 SHA256 后放入 `PATH`。

### 安装选项（源码安装）

`sh install.sh --help` 会列出全部；会改变结果的几个。下面是**源码安装器**（仓库里的 `install.sh`）的选项；上面的一键脚本是另一个脚本（`scripts/install.sh`，即 Release 里的 `install.sh`），接受 `--version`、`--prefix`、`--portable`、`--lang`、`--update`、`--force`、UM/shim 开关和 `-y`，并且会自己下载 UML 运行时。

| 选项 | 作用 |
| --- | --- |
| `--with-um` | 默认。`neoproot` 能用 `--backend=um` 启动文件系统镜像，并安装 `neoproot-um`。 |
| `--without-um` | 只留 fast 后端，不编译 supervisor 和 session daemon，也不装 `neoproot-um`。之后 `--backend=um` 会明确报「此构建没有 um 后端」。 |
| `--with-shim` | 默认。把 `libstatfast.so` 装到 `$PREFIX/libexec/neoproot/`。 |
| `--without-shim` | 不装 stat shim。 |
| `--shim-rootfs=DIR` | 额外把 shim 复制进那个容器 rootfs 的 `/opt/neoproot/libstatfast.so`，并按 guest loader 选择 musl 或 glibc 版。可重复。 |
| `--shim-abi=ABI` | 为 `--shim-rootfs` 强制指定 guest ABI：`musl` 或 `glibc`。只有 rootfs 同时有两种 loader 或都没有时才需要。 |
| `--um-kernel=FILE` | 把内核装到 `libexec/neoproot/um/linux-bionic`。 |
| `--um-stub=FILE` | 与该内核配套的 `stub_exe`。 |
| `--um-net=FILE` | `umnet`，`--net` 的运行器。 |
| `--um-passt=FILE` | `passt-bionic`，`--net` 需要的 DHCP 服务。 |
| `-y` / `--non-interactive` | 全部用默认值，不提问。`curl \| sh` 时 stdin 不是终端，会自动走这条。 |

```sh
sh install.sh                                   # 宿主安装，UML + shim
sh install.sh --without-um                      # 最小的 neoproot
sh install.sh --shim-rootfs=/data/.../alarm     # 顺带把 shim 放进容器
sh install.sh --shim-rootfs=/data/.../alpine    # loader 是 musl 就自动选 musl 版
sh install.sh --shim-rootfs=DIR --shim-abi=musl # 布局不寻常时强制 ABI
sh build.sh --without-um                        # 只编译，不安装
```

源码安装时 `sh install.sh` 会询问内核、`stub_exe`、`umnet`、`passt` 的本地路径（也可用 `--um-kernel=`/`--um-stub=`/`--um-net=`/`--um-passt=` 直接给）；只有一键脚本会自动下载运行时。

### 更新已安装的版本

```sh
sh scripts/install.sh --update              # 升到最新，沿用原有前缀和选项
sh scripts/install.sh --update --force      # 版本相同也强制重装
sh scripts/install.sh --update --prefix DIR # 前缀不在默认位置时
```

`--update` 属于一键脚本（Release 里的 `install.sh`）；源码安装器没有 `--update`。它替换二进制和运行时，沿用记录里的前缀、portable 和 UM 选择。普通安装会把这些选择记到
`<prefix>/libexec/neoproot/install-state`：

```
version=v6.0.4.1
prefix=/data/data/com.termux/files/usr
portable=0
with_um=1
um_kernel_tag=um-arm64-v0.4.1
um_passt_tag=v0.4.0
installed_at=2026-11-14T04:30:00Z
```

这样做的好处：

- **不再问问题。** 前缀、要不要保留 um 后端、是不是 portable 构建，全部来自记录。
- **版本与运行时完整且最新才跳过。** 版本比的是记录里的值，不是文件时间戳；运行时 pin 和四个可执行文件也都必须齐全。
- **运行时能独立前进。** 内核有自己的 tag；Termux 和 Linux 都能在 Neoproot 版本相同时只刷新运行时，不重编译/替换二进制；缺失或不可执行的 helper 也会补装。
- **不会复活过期的 `neoproot-um`。** 当初没装 um 后端，就不会被更新凭空装回来。

直接用 v6.0.5.0 Release 的一键安装器更新：

```sh
curl -fsSL https://github.com/Raymer8639/neoproot/releases/download/v6.0.5.0/install.sh | sh -s -- --update --version v6.0.5.0
```

运行时下载失败会保留旧目标文件，runtime pin 不记为已确认，下一次更新会重试。状态文件不保存 guest shim 路径；更新每个 guest 时须传 `--shim-rootfs DIR`。tracer 与 guest shim 必须来自同一 Release，更新后重启容器。tracer tag 已相同时，用 `--force --shim-rootfs DIR` 刷新 shim。

没有状态文件不算错误：脚本会说明情况然后继续装 —— 那只是便利，不是真相来源。

### 运行时从哪里来

`neoproot` 是个 supervisor：它 `exec` 一个内核，`--net` 还要跑 `umnet` 和 `passt`。
这些**不由本项目构建或发布**，它们不是这个项目的东西：

| 产物 | 由谁发布 | Release |
| --- | --- | --- |
| `linux-bionic`、`linux-bionic-smp` | [linux-um-arm64](https://github.com/Raymer8639/linux-um-arm64) | `um-arm64-v0.4.1` |
| `stub_exe` | 同一 Release | |
| `umnet` | 同一 Release | |
| `passt-bionic` | 同一 Release（与内核配套） | |
| `passt-android-arm64`（配套 passt 下载失败时的后备） | [passt-android](https://github.com/Raymer8639/passt-android) | `v0.4.0` |

各项目发各自的构建。这是有意为之：每提交一次 neoproot 就编一次内核会让 CI 变慢，
也会把一个项目的版本号塞进另一个项目的发布说明里。

一键脚本（`scripts/install.sh`）把它们取到 `<prefix>/libexec/neoproot/um/`，`neoproot` 从自己的路径就能找到，
**不需要导出任何环境变量**：

```
<prefix>/libexec/neoproot/um/
    linux-bionic     来自 linux-um-arm64
    stub_exe         来自 linux-um-arm64
    umnet            来自 linux-um-arm64
    passt-bionic     来自 linux-um-arm64（与内核配套）
```

源码安装时 `sh install.sh` 改为询问这四个文件的本地路径（也可用 `--um-kernel=`/`--um-stub=`/`--um-net=`/`--um-passt=` 直接给）。

本版本固定 UM `um-arm64-v0.4.1` 和 standalone passt `v0.4.0`。内核必须和它运行的 `um-init`、`umnet`、`passt`
版本一致，所以「取最新」不是合适的默认值；知道自己在做什么可以用
`NEOPROOT_UM_KERNEL_TAG` 或 `NEOPROOT_UM_PASST_TAG` 覆盖。

一键脚本会从上面的 Release 下载运行时，所以**开箱不需要编译内核**。只有在需要已发布的 UP/SMP 构建之外的配置或设备 profile 时才从源码构建 —— 起点是 linux-um-arm64 的 README。

运行时项目独立发布并验证自己的资产；指定 pin 不代表本次 Neoproot 发布重新测试了每种 UP/SMP 或设备配置。

### stat shim 自动生效

shim 是**guest ABI** 的库：装在宿主上对 guest 没有任何作用。把它放进容器（`--shim-rootfs`，或自己复制到 `/opt/neoproot/libstatfast.so`），只要 `--seccomp-notify` 开着，neoproot 就会自己找到它 —— 不需要再传 `--stat-shim`。`NEOPROOT_NO_STAT_SHIM=1` 可以关掉这个自动行为。

guest 的 libc 也必须对上。带 `--shim-rootfs` 时安装器会看 rootfs 的 loader —— `lib/ld-musl-aarch64.so.1` 是 musl，`lib/ld-linux-aarch64.so.1` 或 `lib64/ld-linux-aarch64.so.1` 是 glibc —— 并复制对应的构建：Alpine/musl 用 `libstatfast-musl.so`，glibc 用 `libstatfast.so`。两者在 guest 里都叫 `/opt/neoproot/libstatfast.so`，tracer 的自动发现路径不变。`stat-shim/build.sh` 编 glibc 版；`stat-shim/build-musl.sh` 编 musl 版（需要联网取 Alpine 的 musl 头文件）。rootfs 同时有两种 loader 或都没有时安装器会报错而不是猜，可用 `--shim-abi=musl|glibc` 指定。

一键安装器（`scripts/install.sh`，Release 资产 `install.sh`）按 guest loader 下载对应的 `libstatfast.so` 或 `libstatfast-musl.so`（发布 workflow 构建两种资产）。未知或不匹配的 ABI（包括 bionic 缓存）会被拒绝。更早发布的版本没有 musl 资产：安装器会明确说明，此时 musl rootfs 需要源码构建或手动放置。

```sh
# 以前：要记两个参数和一个 guest 路径
neoproot --seccomp-notify --stat-shim=/opt/neoproot/libstatfast.so -r rootfs -- cmd

# 现在：装一次
sh install.sh --shim-rootfs=rootfs

# 之后直接
neoproot --seccomp-notify -r rootfs -- cmd
```

## 为什么使用 neoproot

- 自动处理 Termux 宿主初始化：wake-lock、文件描述符上限和 `LD_*` 清理由 `neoproot` 启动器完成。
- link2symlink 硬链接模拟兼容 pnpm 和 TypeScript/tsgo 通过 `/proc/<pid>/fd/<fd>` 探测真实路径的工作流。
- 移除分支原有的路径翻译线程池开销，高频路径操作下 nvim 与包管理器更顺畅。
- 可选 `--seccomp-notify`（Linux 5.0+）用 seccomp USER_NOTIF 模拟 `newfstatat`，目录元数据扫描少一次 ptrace 停靠。不加该参数时 kernel 4+ 行为不变。
- stat shim（`stat-shim/README.md`）在 guest 进程内解析 `stat`/`lstat`/`statx`（含 bind 翻译与 fake_id0），并用受开关控制的 USER_NOTIF 回退保持 link2symlink 结果精确。rootfs 里有 shim（`/opt/neoproot/libstatfast.so`）且 `--seccomp-notify` 开启时会自动启用；`--stat-shim=<guest-lib>` 指定别的副本，`NEOPROOT_NO_STAT_SHIM=1` 关闭。
- 内置高优先级调度（`setpriority(-20)`），无需 root 即可改善 CPU 调度倾向。
- 修复中文 VNC 退出卡死、注销/切后台问题和误导性的 `signal 11` 退出警告。
- 采用精简的 C23/C++23 实现并针对 ARMv8.2 调优，以 ARM64 性能换取通用架构覆盖范围。

## 支持的环境

- 64 位 ARM Linux（`aarch64` / ARMv8.2 及以上），主要目标是 Android/Termux。
- Termux 或等效的 Android Linux 环境，也支持 ARM64 Linux 主机。
- 优化构建**不支持 x86_64**。发布二进制请使用 ARM64 设备。

## 容器示例

```sh
neoproot -0 -r /data/data/com.termux/files/home/rootfs \
    -b /dev -b /proc -b /sys -b /sdcard \
    /usr/bin/env -i HOME=/root TERM=${TERM} PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    /bin/bash --login
```

命令行接口遵循官方 PRoot 习惯。无需手动取消设置 `LD_PRELOAD`、`LD_LIBRARY_PATH` 或 `LD_BIND_NOW`；启动器会在进入 guest 前自动处理这些变量。

## UML 后端（可选的第二执行后端）

neoproot 有两个执行后端。默认是 PRoot tracer：不写 `--backend` 或显式
`--backend=fast` 时使用，通过 `ptrace`（以及可选的 seccomp USER_NOTIF）翻译
路径和用户/组 ID，不需要 root。UML 后端是可选的第二执行后端：
`--backend=um` 通过 `neoproot-um` supervisor 启动独立的 UML guest 内核，命令
运行在真实 Linux 内核上，而不是经过系统调用翻译。它必须从未被跟踪的 Termux
宿主进程启动，不能在已有 PRoot 容器或 sandbox 内嵌套运行。

### 根文件系统：UML 后端默认用 ext4

UML 后端应当配 **ext4 镜像 + COW 文件**使用（启动脚本与本文示例都以此为默认）。
在这台开发机上实测，ext4 根的顺序 IO 比 hostfs 更快 —— 64 MiB 写入 295 vs
242 MB/s、读取 1.1 GB/s vs 672 MB/s —— 因为 hostfs 每次操作要往返用户态，而 ext4
的块层在 guest 内核里成批提交。元数据密集操作相反（300 次 rename：hostfs 0.19 s、
ext4 0.26 s），但绝对差只有几十毫秒。

决定性的理由不是速度而是正确性：hostfs 根把宿主属主原样透传，guest 里看到的还是
Termux 应用 uid，而 `chown` 不会成功（宿主进程没有 `CAP_CHOWN`），于是 `apk add`
每个文件都报 `Failed to set ownership ... Operation not permitted`。ext4 根在 guest
内有真实属主，包管理因此可用：`apk add sudo` 完成并输出 `OK: 10 MiB in 17 packages`。

UML 后端仍可用 `--hostfs`（启动脚本的参数）回到 hostfs 根；PRoot 系后端本来就只能
用目录（路径翻译需要目录树，不能直接吃文件系统镜像）。
`-r`/`--rootfs` 既可以是宿主目录，也可以是 ext4 镜像。目录以 UML `hostfs`
导出给 guest，**这种根不是隔离沙箱**：文件属主用的是宿主真实 uid，原样透传给
guest —— Termux 应用 uid 拥有的文件在 guest 里就显示成那个 uid，而 `chown` 不会
成功（宿主进程没有 `CAP_CHOWN`，而改属主正是这个能力的作用）。只写文件的安装
流程（创建/写入/删除/chmod）正常；需要重新 chown 的不行，`apk add` 就属于后者
（每个文件报 `Failed to set ownership ... Operation not permitted`，但文件已经写
进去了）。需要 guest 侧属主语义时用 ext4 镜像。ext4 镜像作为 guest 根挂载，每次运行使用独立的临时 COW 文件，
运行结束即删除，基础镜像永远不会被写入。`--cow-file=PATH` 改为把 COW 文件
保存在 `PATH`（必须是绝对路径）：文件不存在时创建，下次运行继续复用——因此
下一次能看到上一次写入的内容——运行结束后保留。COW 文件与创建它时的镜像
绑定（文件头记录镜像大小和 mtime），镜像不匹配时会拒绝启动；`--cow-file` 与
`--readonly` 互斥，`--readonly` 直接打开 ext4 镜像，不创建 COW。UML 内核和
`stub_exe` 可以通过 `neoproot-um` 的命令行参数提供，也可以用下面的环境变量：

```sh
export NEOPROOT_UM_KERNEL=/path/to/linux-bionic
export NEOPROOT_UM_STUB=/path/to/stub_exe
neoproot --backend=um --rootfs=/path/to/rootfs -- /bin/sh
neoproot --backend=um --rootfs=/path/to/rootfs.ext4 --readonly -- /bin/true
```

内核和 stub 必须用 [linux-um-arm64](https://github.com/Raymer8639/linux-um-arm64) 仓库的
[`build-bionic.sh`](https://github.com/Raymer8639/linux-um-arm64/blob/um-arm64/tools/um-arm64/harness/build-bionic.sh)
构建，并与配套的 `um-init`、`umnet`、`passt` 一起使用；不匹配的组合不受支持。
`passt` 是 [passt-android](https://github.com/Raymer8639/passt-android) 构建的
companion。该仓库的 `config/smp.config` 和 `config/docker.config` 是构建
`--cpus` 所需 SMP/容器内核 profile 的受支持方式。

### 系统调用模式与启动日志

UML 内核默认用 `ptrace` 跑 guest 用户态。`--seccomp=auto` 在宿主允许时改用内核的
seccomp 模式，`--seccomp=on` 强制要求该模式；两者都必须显式打开。同一镜像、同一
内核、同一探针的历史两轮真机 A/B：系统调用密集的探针在 ptrace 下用 43–61 秒，在
seccomp 下用 4.2–5.1 秒；`getpid` 从 158–221 µs 降到 12.5–13.0 µs，
`open`+`close` 从 501–503 µs 降到 14–50 µs，`read` 从 209–222 µs 降到
5.9–13.7 µs。一次性命令的启动时间变化小得多（827 → 751 ms），因为那部分主要耗在
内核启动。`--quiet` 会把 `quiet loglevel=1` 传给内核、压掉启动日志，但
不改变系统调用模式。

seccomp 模式**不是安全边界**。内核文档明确说该过滤器不够严格：guest 用户态可以
读写全部物理内存，也可以诱使 stub 关掉定时器信号。只对可信 guest 使用；默认仍是
`ptrace`。

### 分开测量启动与执行

系统调用执行快，不代表启动快。一次性 UM 命令包含 supervisor 初始化、内核启动、
guest 初始化、命令执行和关机；已启动 guest 内的 syscall 循环测量的是另一段时间。
本文的 827/751 ms、10.1–13.7 s 和 session 耗时都是不同设备/配置实验的历史数据，
不能当作当前延迟保证，也不能直接横向比较。

在未被跟踪的宿主上用 Python 3.8+（POSIX）运行
[tools/benchmark-first-output.py](tools/benchmark-first-output.py)。fast/UM 命令
均可配置为 JSON argv 数组，工具不做宿主 shell 展开。替换示例路径，并按本机 UM
安装配置所需的 kernel/stub：

```sh
python3 tools/benchmark-first-output.py --runs=5 --timeout=60 \
  --fast-command '["neoproot","--backend=fast","-r","/path/to/rootfs","/bin/sh","-c","printf \"%s\\n\" \"$1\"","bench","{marker}"]' \
  --um-command '["neoproot","--backend=um","--rootfs=/path/to/rootfs.img","--cow-file=/path/to/rootfs.img.cow","--","/bin/sh","-c","printf \"%s\\n\" \"$1\"","bench","{marker}"]' \
  > first-output.jsonl
```

在 guest 命令中放入 `{marker}`，让它单独输出到 stdout，必须以 LF 结尾
（也接受 CRLF）。每个样本都替换成新的 UUID marker；内核启动日志、stderr、
包含 marker 的日志片段、EOF 前未结束的行均不计为首条 guest 输出。不要由宿主
wrapper 打印 marker，也不要打开 shell tracing；这是 guest 输出协议，工具无法
鉴别完全相同的整行究竟由谁输出。两路输出会并发排空，不会混入工具的 JSONL stdout。

每行 JSONL 记录 backend、sample、展开后的 argv、marker、输出字节数、移除的
环境变量名，以及用 `time.monotonic_ns` 测得的宿主观测时间：

- `first_output_ms`：从启动到收到完整 guest marker 行。
- `total_ms`：从启动到观测到启动器退出，包含 UM 关机；启动失败时为 null。
  退出观测可能滞后一个轮询间隔（最多 50 ms 加宿主调度延迟）。
- `elapsed_ms`：整个样本耗时，包含管道排空和清理。

这些数据会受管道缓冲、宿主调度影响，`total_ms - first_output_ms` 不是纯 guest
执行时间。超时样本即使已有 marker 时间也仍然失败。默认每后端 5 次，每轮交替
fast/UM 顺序，不做隐藏预热；`--timeout` 为每样本的时限，默认 30 秒。比较时请把
设备、二进制/内核版本、rootfs/COW、syscall 模式、CPU 数和缓存条件与 JSONL 一起保存。

每个命令在独立进程组中启动；超时向该组发送 SIGKILL 并 wait 回收启动器，启动器
先退出而后代仍持有管道的情况也适用。样本结束时也会终止组内残留进程，因此被测
命令不能启动常驻服务或通过 setsid 逃离进程组。工具会从传入子进程的环境中删除
`LD_PRELOAD`、`LD_AUDIT` 和 `NEOPROOT_STATSHIM_*`，并记录变量名；外层 tracer
仍可能重新注入自己的环境，所以真实跑分必须在 PRoot 外执行。

所有样本都收到完整 marker、退出码为 0 且无超时/错误时，工具才返回 0；任一样本
失败返回 1，CLI 参数错误返回 2。JSONL 保留各启动器的原始 Python returncode
（信号退出为负数）、正的 signal 编号、timed_out 标志及启动/I/O error，不能把
失败样本当成功耗时求平均。本机专属自测：
`python3 tests/test-benchmark-first-output.py -v`。

### CPU 数与 ext4 挂载选项

启用 SMP 的内核可以跑多个 guest CPU：`--cpus=N`（1–64）把 `ncpus=N` 传给
kernel cmdline，默认 1，避免升级内核后悄悄改变已有运行的 CPU 数。每个 guest CPU
对应一个宿主线程，所用内核必须启用 `CONFIG_SMP`；单核内核会忽略该请求。
`--cpus` 大于 1 时必须同时给 `--seccomp=auto` 或 `--seccomp=on`：ptrace
用户态只能驱动一个 CPU 线程，supervisor 会直接拒绝，而不是在内核里悄悄压回 1 个
CPU、让按多核准备的负载跑在单核上。

`--rootflags=OPTS` 把额外的 ext4 挂载选项传给 kernel cmdline，例如
`commit=60,data=writeback`。只接受 ext4 镜像；`--readonly` 时始终先放 `noload`
（重放 journal 会写基础镜像）再把调用者的选项接在后面。

### 常驻会话（session）

一次性的 `--backend=um` 每个命令都要付一次内核启动：开发手机上的历史测量为 10.1–13.7 s，交互式 shell 每次启动都会感受到这笔开销。`neoproot-um session` 只启动一次 guest，之后一直复用：

```sh
# 启动一次，guest 留在后台
neoproot-um session start --rootfs=/path/to/rootfs.img \
                          --cow-file=/path/to/rootfs.img.cow

# 每次一条命令：stdout、stderr 和退出码都会回传
neoproot-um session run --cwd=/work -- make -j4
neoproot-um session run -- /bin/sh -c 'exit 7'   # 返回 7

neoproot-um session status
neoproot-um session stop
```

`start` 支持与一次性运行相同的根文件系统选项（`--rootfs`、`--cow-file`、`--hostfs`、`--seccomp`、`--cpus`、`--rootflags`）。`--` 之后的命令会被忽略，命令由 `run` 逐条送入；`run` 支持 `--cwd=DIR` 与 `--timeout=SECONDS`。

同一台手机、单 vCPU、ext4 根的历史实测：启动会话 **15.3 s**，之后每条命令 **0.54–0.68 s**；与「每个命令启动一次」相比大约 3 条命令就回本，15 条命令的批处理从约 178 s 降到 28 s。

退出码沿用 shell 惯例：超时 `124`，无法进入工作目录 `126`，命令不存在 `127`，被信号打断为 `128+n`。某条命令超时后会话仍然可用。

同名会话只允许一个：重复 `start` 会以 `125` + `BUSY` 失败，而不是排队。守护进程忽略 `SIGHUP`/`SIGPIPE`，所以能活过启动它的那个 shell；`stop` 会关闭 guest 并删除状态目录。`session` 是 `neoproot-um` 的前端，而不是一次性命令行的一种模式：同一个二进制自己决定这次是当守护进程还是当客户端。

### 绑定（`-b`）

hostfs 直接把选定的宿主目录暴露给 guest，**不是**安全隔离边界。源目录已在
该根内时，可以用 `-b host:guest[:ro]` 映射；根外来源、`/proc`、`/sys`、`/dev`
等受控目标以及不安全目标会被拒绝。

ext4 模式接受同样的 `-b host:guest[:ro]`，源是宿主路径：ext4 guest 有自己的
根，不存在“rootfs 内部”这一限制。guest init 负责把每个来源（本身是一个
hostfs 挂载，`:ro` 时只读）挂载到 guest 内；目录目标必须已存在或可在 guest
内创建。ext4 模式要求镜像中的 `/um-init` 来自匹配的 UM harness。supervisor
在挂载 guest 的 proc 后传入 `session-v1` 协议参数，init 脚本把临时 hostfs
会话挂到 `/run/neoproot`，并通过该挂载回传命令状态。

绑定需要 init 真正会挂载它们，这一点作为显式协议特性声明，而不是默认假设：

- supervisor 把请求的绑定写到 `/run/neoproot/binds`，每行一条，字段用制表符
  分隔：`source<TAB>target<TAB>dir|file<TAB>ro|rw<TAB>name`。`source` 是
  hostfs 挂载选项（相对于内核 `hostfs=` 根的路径），`name` 是文件绑定的文件
  名，目录绑定用 `-`。
- 实现该特性的 init 在运行命令前写 `/run/neoproot/init-features`，内容包含
  `neoproot-init-protocol=2` 和 `feature=binds`。
- 请求了绑定却缺少该声明时，supervisor 不会报告成功
  （`neoproot-um: the guest /um-init does not support binds`），生成的包装
  脚本也不会运行命令。guest 侧挂载失败会通过
  `/run/neoproot/protocol-error` 上报，并打印为
  `neoproot-um: guest init reported: ...`。

因此 ext4 根上的 `-b` 要求 init 实现 **init protocol 2** 和 `binds` 特性。
不支持该协议的老 `um-init` 会被明确拒绝，而不是静默跳过绑定。
`tests/um-init-ext4.sh` 是参考实现，`tests/stability-um-backend.sh` 在构建
镜像时会安装它。UM harness 自带的 `um-init` 也需要补上同样的两项，才能用于
ext4 根上的 `-b`。

### 网络

`--net` 通过 `umnet` + `passt` 给 guest 提供真实 IPv4 网络：DHCP、DNS、ICMP、
TCP 均可通，guest 退出码仍经 session 协议回传。`umnet`/`passt` 从 `$PATH`
查找，也可以用 `NEOPROOT_UM_NET`/`NEOPROOT_UM_PASST` 指定；`--net-addr=`、
`--net-gateway=` 分别覆盖客机地址与网关（默认 `10.0.2.15/24`、网关
`10.0.2.2`）。只有显式给出 `--net-dns=<地址>` 时才向 guest 宣告 nameserver；
默认由 `umnet` 读取宿主自己的解析器，`--net-dns=none` 则不宣告任何
nameserver。

`--net` 建的是**链路**，不是 guest 侧的配置：UML 里接口归 guest 所有，而
`passt` 起的 DHCP 服务端只会应答来问的客户端。所以单用 `--net` 时 `vec0` 是
down 的、没有地址也没有路由。加上 `--net-auto` 就由这一侧替你配好：先向
DHCP 服务端跑 `udhcpc`，没有客户端或没拿到租约时用
`--net-addr=`/`--net-gateway=` 做静态回退。它不会让运行失败——网络没起来的
容器仍然是能用的容器。`--net-auto` 蕴含 `--net`，两种根都适用：配置脚本由
supervisor 生成，无论 hostfs 还是 ext4 都由 guest 的 init 执行。

```sh
neoproot --backend=um -r /path/to/rootfs --net-auto -- /bin/sh
```

guest 的 loopback 每次运行都会自动起好，`127.0.0.1` 无需额外设置即可用；
其余网络才依赖 `--net`。


`--net-ipv6` 让 `umnet` 启动它的第二个、纯 IPv6 的 `passt` helper，从而给
guest 提供 IPv6：

```sh
neoproot --backend=um -r /path/to/rootfs --net --net-ipv6 -- /bin/sh
```

`--net-ipv6-addr=ADDR[/PLEN]`、`--net-ipv6-gw=ADDR` 覆盖 guest 的 IPv6 地址
与网关（默认 `fd00::2/64`、`fe80::1`）；不给就用 `umnet` 自己的默认值，
neoproot 不传它只能猜的值。`--net-ipv6-dns=ADDR` 宣告 IPv6 nameserver，
`--net-ipv6-dns=none` 不宣告，默认由 `umnet` 读取宿主的解析器。IPv6 是
`--net` 的一种模式而不是独立网络：没有 `--net` 时直接报错
（`neoproot-um: --net-ipv6 options require --net`），而不是启动一个被许诺了
却拿不到协议栈的 guest。

IPv6 用独立的第二个 helper 而不是双栈 helper，是为了让没有预先打过 IPv6 补丁
的 `passt`（在 Android 上它会因为打开 `NETLINK_ROUTE` 被拒绝而丢掉 IPv6）
不影响 IPv4。该 helper 需要配套构建的 UM harness；旧版会在说明后继续以纯 IPv4
运行。

### 控制台、生命周期与退出状态

guest 控制台连接调用者的终端，终端尺寸变化（SIGWINCH）会转发给 guest，因此从
该模式启动的全屏程序能拿到正确的窗口大小。

运行期间终端会被切到 raw 模式，结束后恢复。否则 guest 自己的行编辑器会向终端
查询光标位置（`ESC [ 6 n`），回复被回显成 `^[[r;cR` 出现在屏幕上；输入会回显
两遍；控制字符也会先被宿主终端解释掉。管道与重定向文件不受影响。

hostfs 根下 guest 命令跑在一个新会话里（`setsid -c`），控制台因此成为它的控制
终端：`/dev/tty` 可以打开，登录 shell 不再打印 `can't access tty; job control
turned off`，Ctrl-C / Ctrl-Z 也能送到 guest 的前台进程。ext4 根由它自己的
`/um-init` 负责同样的会话设置。

`--timeout=SECONDS` 限制单次运行时长（默认 120 秒）。supervisor 会捕获
SIGINT/SIGTERM/SIGHUP/SIGQUIT，用同一信号通知 UML 进程组，清理该进程组，并
返回有明确含义的状态：

- guest 自身的退出码原样返回；
- 超时返回 `124`；
- 被转发的信号返回 `128 + 信号编号`（SIGTERM 为 `143`）；
- guest session/init 失败返回 `125`，无法进入请求的工作目录返回 `126`。

运行被杀死或 guest panic 后不再遗留 `~/.uml/<umid>` 运行时目录：supervisor
会在它记录的内核进程消失后清理。

### 当前边界

- hostfs 直接暴露宿主路径，不是安全隔离边界。
- UML 模式必须从未被跟踪的宿主进程启动，不能嵌套在 PRoot 或其他 sandbox 中。
- 默认 guest 内核是单核（uniprocessor）；多 CPU 需要单独的 `CONFIG_SMP`
  内核并传 `--cpus=N`，`--cpus` 大于 1 时还必须启用 seccomp。
- guest 只运行 aarch64 用户态：内核构建时关闭 `CONFIG_COMPAT`，32 位 ARM
  程序不能运行。
- 内核、stub、`umnet` 必须来自配套的
  [linux-um-arm64](https://github.com/Raymer8639/linux-um-arm64) 构建；
  guest 的 `/um-init` 必须实现 session-v1/init-protocol-2 契约
  （参考 [`tests/um-init-ext4.sh`](tests/um-init-ext4.sh)）。
  `passt-bionic` 是 [passt-android](https://github.com/Raymer8639/passt-android)
  构建的 companion。
- ext4 根目前只在 64 MB、128 MB 和 256 MB 镜像上验证过，其他容量未测试。

SMP 之前的一-shot 真机稳定性矩阵 18/18 PASS，覆盖 hostfs 带/不带 `--net`、
guest 退出码 7 和 125、ext4 带/不带 `--net`、ext4 `--readonly`、持久与临时
COW、读写/只读绑定、旧 init 被拒绝、绑定目标缺失、`--timeout`、SIGTERM。详见
[tests/stability-um-backend.sh](tests/stability-um-backend.sh)。

2026-10-24 的 SMP/Docker 增量另测：2/4 CPU 正常起来，cgroup2 暴露
`cpu io memory pids`，`unshare -p -f` 与 USER_NS 探针成功，
`--rootflags=commit=60,data=writeback` 出现在 `/proc/mounts`，
`--seccomp=auto`/`--quiet` 的 argv 测试通过。新增测试见
[tests/test-um-supervisor-seccomp-argv.sh](tests/test-um-supervisor-seccomp-argv.sh)
与 [tests/test-um-supervisor-optimizations-argv.sh](tests/test-um-supervisor-optimizations-argv.sh)。

## 后端选择与 `--` 分隔符

不写 `--backend` 时使用默认 PRoot 后端；`--backend=fast` 显式选择同一路径。
`--backend=auto` 把选择写到 stderr，并分两步决定。

第一步看前提：只有 kernel 与 stub 都已配置（`--kernel`/`--stub`，或非空的
`NEOPROOT_UM_KERNEL`/`NEOPROOT_UM_STUB`）**且** 用 `-r`/`--rootfs`
给了 rootfs 时才可能选 UML 后端，否则走默认 PRoot 路径。它不会去 `PATH` 或
文件系统里探测内核——可选后端只应在调用者明确配置后启用。这是不变量而不是
启发式：需要真内核的命令也不能让 `auto` 启动一个没配置的内核。

rootfs 本身也会参与决定，而且这一条不是性能偏好：PRoot 把 guest 路径翻译成
宿主路径，所以它需要目录；ext4 镜像是块设备、没有宿主路径，只有 UML 后端能
启动它。当 `-r` 指向镜像（或给了 `--cow-file`）时，`auto` 无论什么命令都选
UML，`--auto-um-commands` 也不能覆盖：

```
neoproot: --backend=auto selected the um backend (the rootfs is a filesystem image, which only the um backend can use)
```

其余后端会给出同样的解释，而不是把镜像当目录去绑定、或在路径翻译时失败（也
不会把 `--cow-file` 报成未知选项）：

```
neoproot: the rootfs is a filesystem image; only the um backend can use it.
neoproot: use --backend=um (or --backend=auto to select it), or pass a directory rootfs.
```

第二步在这个前提内看命令。默认仍是 PRoot——它是快路径，而大部分工作就是路径
翻译；只有需要真内核的命令才选 UML，例如容器运行时控制面、挂载、命名空间、
块设备、防火墙、包过滤：

```
docker dockerd podman podman-remote nerdctl containerd ctr runc crun
systemd-nspawn machinectl mount umount losetup swapon swapoff
unshare nsenter ip iptables nft bpftool
```

默认集合是一张名字表，不是对命令行的猜测。要替换它，用
`--auto-um-commands=LIST`（逗号分隔的 basename）或等价的
`NEOPROOT_UM_AUTO_COMMANDS` 环境变量；两者同时给出时选项优先。空值表示
默认集合，`none` 表示"从不因命令选择后端"：

```sh
neoproot --backend=auto --auto-um-commands=none -r /rootfs -- docker
NEOPROOT_UM_AUTO_COMMANDS=mycmd,other neoproot --backend=auto -r /rootfs -- mycmd
```

命令取 guest 命令起点的 basename，所以 `/usr/bin/docker` 与 `docker` 是同一个
名字。简单包装器会被跳过——`env`、`sudo`、`command`、`exec`、`nohup`、
`time`、`stdbuf`——包括它们的 `VAR=value` 参数和带独立取值的选项，因此
`env FOO=1 docker` 按 `docker` 判断。

边界是刻意划定的，也值得记住：`sh -c 'docker run'` 的命令是 `sh`，仍走默认
后端，因为 auto 只看参数向量，不解析 guest 的 shell 代码。包装器把取值塞进
合写的短选项（`sudo -Eu root docker`）时，该参数整体被跳过，因此这个包装器
不会被看穿。其余行为不变：`--backend=fast`、`--backend=um` 和默认路径都
既不看列表也不看命令。

三种结果都会报告，`auto` 不会悄悄降级：

```
neoproot: --backend=auto selected the um backend (command 'docker' needs a real kernel)
neoproot: --backend=auto selected the um backend (the rootfs is a filesystem image, which only the um backend can use)
neoproot: --backend=auto selected the default backend
neoproot: --backend=auto would use the um backend for 'docker', but no kernel/stub/rootfs is configured; using the default backend
neoproot: --backend=auto would use the um backend because the rootfs is a filesystem image, but no kernel/stub is configured; using the default backend
```

`--` 分隔符在所有后端含义一致：

```sh
neoproot -r /path/to/rootfs -- /bin/sh
```

CLI 自己消费该分隔符、不再向下转发，因此不认识它的后端不会看到它，同一条命令行
可以换 `--backend` 复用——这正是 `auto` 需要的行为。UML 分发器只对 UML
supervisor 把分隔符补回（其语法需要）。不写 `--` 也可以，CLI 已经知道 guest
命令从哪里开始。

## 为什么不做 per-syscall 混合

很容易想到一种“正常系统调用走 neoproot、其余交给 UML”的模式。它在架构上
不成立，因为两个后端处在不同层次：

- PRoot 是 tracer。guest 进程本身就是宿主进程；`ptrace`（以及部分调用上的
  seccomp USER_NOTIF）在系统调用边界拦住它，neoproot 改写路径、ID 和返回值，
  然后才由宿主内核执行。
- UML 模式里 guest 是真实内核。guest 的系统调用由 UML 内核处理，根本不会以
  同一条 syscall 出现在宿主上，因此没有可被 neoproot 拦截、也没有可被按调用
  分流的宿主系统调用。

所以 per-syscall 拆分要么要求一侧看见它本来看不见的调用，要么要求一个今天
不存在的内核接口。受支持的粒度是**调用/进程树粒度**：在命令启动时选定一个
后端，这正是 `--backend=auto` 做的事。要做到更细，必须改动内核层，不属于
neoproot 的范围。

这不是“暂未实现”：该架构不允许这种拆分，不应把它当作待办功能再次提出。

## 性能依据

以下均为 Termux aarch64 真机 + Arch Linux ARM 容器的实测，各模式输出完全一致。容器真正花时间的是 stat 类调用，而 neoproot 恰好把它们去掉了：

**`du -As /usr`（整树元数据遍历，各模式输出均为 `4007438`）**

| 模式 | 耗时 | 相对纯 ptrace |
|------|------|---------------|
| 纯 ptrace 路径 | 33.3 s | — |
| 仅 `--seccomp-notify` | 31.2 s | 1.07× |
| **`--stat-shim` + `--seccomp-notify`** | **14.4 s** | **2.32×** |

后续版本进一步削减了剩余停靠（`fcntl` 现在只对两个 fd 复制类命令停靠），同一测试从 15.7 s 降到 13.1 s，部署到设备后实测 11–12 s。

**单次 `stat` 调用（µs/次，纯 ptrace / notify / shim）**

| 调用 | 纯 ptrace | notify | shim |
|------|-----------|--------|------|
| 绝对路径 | 288.7 | 96.6 | **8.1** |
| dirfd 相对 | 308.5 | 114.4 | **4.4** |
| `AT_FDCWD` 相对 | 203.8 | 90.9 | 92.9 |
| 原生 `syscall(SYS_statx)` | 324.5 | 106.5 | **10.4** |

`AT_FDCWD` 相对名是**故意**留在 tracer 里的：guest 的当前目录是虚拟的，shim 会把这类调用经 `--seccomp-notify` 通道转交，而不是靠猜。代价与不加速的路径基本持平（103 µs 对 111 µs），换来语义正确。

编译不受影响（80 文件 `cc -O0`：三模式 18.2 / 18.5 / 18.3 s）；收益来自进程启动、解析与头文件 I/O。

更早的 sysbench 结果，供参考：

| 负载 | 相对官方 PRoot |
|------|----------------|
| 低负载（素数 <= 10000） | 持平（误差范围内） |
| 中高负载（50000） | **领先 2.9%** |
| 极重负载（100000） | **领先 7.2%** |

报告结果时请附设备/SoC、Android 与 Termux 版本、完整命令、基线版本和多次测量结果。请使用[性能反馈表单](https://github.com/Raymer8639/neoproot/issues/new?template=performance_report.yml)，便于比较不同设备的数据。

## 构建说明

- 默认目标：`-march=armv8.2-a+fp16+dotprod+lse+rcpc+simd+crc+crypto`（可用 `MARCH=` 覆盖）。
- 便携版发布包使用 `-march=armv8-a -mtune=generic`；它只放宽 CPU 指令要求，不保证所有 libc 或内核兼容。
- 链接选项包含 ThinLTO、段垃圾回收、相同代码折叠、RELRO/NOW 和去符号。
- 构建依赖 `libtalloc`（Termux 包名：`talloc`），`upx` 为可选依赖。

## 版本号规则

版本号是 **x.y.z.a**：

| 位 | 含义 |
| --- | --- |
| **x** | 革命性更新，会改变使用方式 |
| **y** | 大更新 |
| **z** | 新功能 |
| **a** | 小补丁 |

例：`v6.1.2.3` 是 6 代、第 1 次大更新、第 2 个新功能之后的第 3 个补丁。

早期版本用 `v5.x` 并曾带 `-scicat` 后缀；那些编号与上游 PROOT 系列相同，讨论时容易混淆，
所以从 `v6.0.0.0` 起改用四段式。

## 相关仓库

- [linux-um-arm64](https://github.com/Raymer8639/linux-um-arm64) —— UM 后端使用的 UML/arm64 内核、`stub_exe`、`um-init`、`umnet` 和 `passt-bionic` companion；`config/smp.config` 与 `config/docker.config` 是构建 SMP/容器内核 profile 的受支持方式。
- [passt-android](https://github.com/Raymer8639/passt-android) —— `umnet` 使用的 Android/bionic `passt` 源码。
- [termux/proot](https://github.com/termux/proot) —— fast 后端跟进的上游 PRoot 修复。

## 项目沿革

neoproot 由 `proot-scicat` / `uproot` 更名而来，并持续跟进 [termux/proot](https://github.com/termux/proot) 的有用修复。原始实现是 [proot-me/proot](https://github.com/proot-me/proot)，直接分支祖先是 [scicat-team/proot-scicat](https://gitee.com/scicat-team/proot-scicat)。版本历史和归属见 [CHANGELOG.md](CHANGELOG.md)。

## 贡献与支持

- [报告 Bug](https://github.com/Raymer8639/neoproot/issues/new?template=bug_report.yml)
- [提出功能请求](https://github.com/Raymer8639/neoproot/issues/new?template=feature_request.yml)
- [在 Discussions 提问](https://github.com/Raymer8639/neoproot/discussions)
- 阅读 [help.md](help.md)、[SUPPORT.md](SUPPORT.md)、[CONTRIBUTING.md](CONTRIBUTING.md) 和 [SECURITY.md](SECURITY.md)

## 许可证

GPLv2。标准全文见 [LICENSE](LICENSE)；[COPYING](COPYING) 保留上游 PRoot/CARE 的原始版权声明。
