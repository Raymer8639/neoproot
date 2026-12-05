# Neoproot 上游同步审查 — 2026-12-05

状态：**适用窄修已移植；Termux 真机宿主验证与 PR CI 尚待完成。** 工作分支 `sync/upstream-20261205`，隔离工作树 `.worktrees/neoproot-upstream-20261205`，基线 `d5d93f6d12825d4b4696c25bf9a9c33b215be7d0`（v6.0.4.1）。原 `proot/neoproot` 检出有本地改动且落后远端 3 提交，未改未重置。已提交 `4f19a0f`；未触碰 Termux 安装版。

## 来源 refs

- Termux `termux/proot` master：上次基线 `52d65a4dc140ca554d241a1438ddd4f6b00c9813` → 当前查询 `c0b2d098469a64a88c0a7e240b1a1dc252988cdb`，46 个提交。
- 官方 `proot-me/proot` master 仍为已同步基线 `25dc6a3134891f98a79f57ce1c2c1b23ff15cad1`，无新提交。

## 本批采纳内容

- `296227f` 生命周期修复：绑定列表析构按 pending/guest/host 分别摘链，不再依赖通过已 detach 的 fs 列表反查 Tracee；覆盖 chroot/unshare 后析构。
- `b3b2005` 路径尾点修复：只移除规范化的最终 `/` 或 `/.`，保留名字中的尾点；空字符串安全。
- `61c3462` 的窄 errno 修复：模拟 `chdir(NULL)` 返回 `EFAULT`，`chdir("")` 返回 `ENOENT`；不引入上游 `covered_cwd` 模型，与 Neoproot `cwd_alias_prefix` 并存。
- `a6f2dc7` ELF program headers 分批 `pread`：保持回调顺序、短表 `ENOTSUP` 和 callback 返回；显式防止 `off_t` 越界。单测覆盖 callback 改 fd offset、16-header batch 边界、截断表及早停。
- `c19d19b` F2FS 探针用 pipe 传递子进程 `open()` errno，不依赖 Valgrind 等工具可能修改的退出状态。
- `4f19ecf` 主 tracee 被信号终止时报告 `128+signal`；不把 job 子进程信号终止或 Neoproot 主动 kill-all 误算为主命令失败。
- `c071fbd` statx 错误语义窄修：仅保留项目现有的 ENOSYS/EPERM 兼容回退，EINVAL/ENOENT/ENOTDIR/EACCES 直接返回且不写输出 buffer。未移植上游成功路径避免重复翻译的优化。

## 明确暂缓的上游改动

- 挂载/命名空间生命周期：`4efb79f`、`3c6912e`、`90dcaa7`、`95286f9`、`d5d827e`、`2d26e34` 各自触及 Neoproot 的 bindings cache、mount kind/readonly、covered binding、cwd/procfd alias；需按序重写，并先补 `test-7e1d4c2a`、`test-6b2f0d58`、`test-73e09cd8`、`test-a28246f8`、`test-4c9e2b17`、`test-b1d5a7e3` 场景。
- Descriptor mount/openat2 (`4d8b3f3`) 与现有 fd provenance/cache、bwrap oldroot/RESOLVE_IN_ROOT 定制高度重叠。优先对照 `test-423b0f9d` 和现有 `test-bwrap-{resolve-in-root,procfd-mount-target,cwd-dirfd,oldroot-bind}.sh`，只回填确证失败的 case。
- Netlink shared socket-table 系列 `605df1f`、`1379227`、`da759b4`、`48c903d` 对跨线程/CLONE_FILES、dup/CLOEXEC、write/writev、fd reuse 有价值，但与现有 per-tracee netlink 模拟状态冲突；作为独立生命周期项目设计，禁止本批盲移植。`f33ccb4` 的 32-bit x86 socketcall 不属当前本机架构优化范围。
- Unix socket path/rename 系列 `d200dae`、`a52967c`、`0055b1f`、`35d8ebb` 与现有短路径 alias 和状态机交叠；特别是 Android `rename` 检查与替换有 TOCTOU 风险，不直接采用。
- `d50bbe7`、fake_id0/stat 及 close-stop 性能系列需单独审视其 32-bit/权限/停靠边界，不纳入。
- `7cbed09`/`e4e22be` 仅测试移植清理，无独立产品语义。

## 本地测试与交付边界

- ARM64 clang 构建 `make -C src -j4 CC=clang CXX=clang++ all` 通过（保留既有 unused/GNU-extension warnings）。
- `test-upstream-20261205.sh` 中纯逻辑路径尾点、ELF 批读/截断/边界测试 PASS；开发容器自带外层 tracer，故其集成段按保护检查 SKIP 125。
- `test-upstream-tracee.sh` 的 lifecycle/events/SIGSYS snapshots/empty guest cwd/kernel error 测试 PASS。
- `test-upstream-core.sh`、`test-upstream-proot-me.sh`、`test-upstream-l2s-logic.sh`（多次配置）、`test-upstream-fake-id.sh`、`test-upstream-meta-tree.sh`、`test-upstream-readlink.sh`、`test-upstream-sendmmsg.sh` PASS；PR_GET_AUXV 按宿主能力跳过一项。
- **Termux native untraced scratch clone**：branch `sync/upstream-20261205` 原生 clang/UPX build PASS；新增 dot/chdir/chroot binding 集成 PASS；现有 bwrap `RESOLVE_IN_ROOT`、procfd mount target、cwd dirfd、oldroot-bind 和 binding-cache 回归全部 PASS；主 tracee SIGSEGV 退出码为 139。scratch 目录在 `$PREFIX/tmp` 中以唯一名创建，测试后已清理；未替换安装版，也未运行测试时的 installed Neoproot。
- GitHub push 首轮因本地 GitHub OAuth credential 无 `workflow` scope 被拒；分支提交历史已重写为不改 `.github/workflows/ci.yml`，新提交 `4f19a0f` 已成功推送。后续需开 PR 等现有 CI，不改 workflow scope。
- 不创建版本标签/Release，不替换安装中的 Termux 程序；完整 CI 和 PR 状态仍待确认。
