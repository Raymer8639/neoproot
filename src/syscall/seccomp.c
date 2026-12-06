/* BPF filter construction. USER_NOTIF probe/emulation lives in
 * syscall/seccomp_notify.c; this file only decides RET_TRACE vs
 * RET_USER_NOTIF and installs NEW_LISTENER when the flag is set. */
#include "build.h"
#include "arch.h"

#if defined(HAVE_SECCOMP_FILTER)

#include <sys/prctl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/audit.h>
#include <sys/queue.h>
#include <sys/types.h>
#include <talloc.h>
#include <errno.h>
#include <string.h>
#include <stddef.h>
#include <stdint.h>
#include <assert.h>
#include <stdbool.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/syscall.h>

#include "syscall/seccomp.h"
#include "tracee/tracee.h"
#include "tracee/abi.h"
#include "syscall/syscall.h"
#include "syscall/sysnum.h"
#include "extension/extension.h"
#include "compat.h"
#include "attribute.h"

#define LIKELY(x)   __builtin_expect(!!(x), 1)
#define UNLIKELY(x) __builtin_expect(!!(x), 0)
#define ALWAYS_INLINE __attribute__((always_inline)) inline

static_assert(sizeof(struct sock_filter) == 8, "sock_filter size mismatch");
static_assert(offsetof(struct seccomp_data, nr) < UINT32_MAX, "nr offset too large");

#define DEBUG_FILTER(...)

/* ioctl args1 过滤版指令数（1 JEQ nr + 1 LD args1 + 6 对 JEQ+RET = 14） */
#define IOCTL_ARGS1_STMTS 16

/* fcntl 的 args1（命令）白名单：只有 fd 复制类命令需要 tracer —— exit.c 在
 * 它们上面重定位 proc-fd 路径缓存，kompat 的 F_DUPFD_CLOEXEC 模拟也需要
 * enter/exit 两次停靠；F_GETFL/F_SETFD 在 du/find 遍历里每个目录各来一次，
 * 没有任何处理器会看它们。args1 版指令数 = 1 JEQ nr + 1 LD args1 + 2*n。 */
static const uint32_t fcntl_traced_cmds[] = {
    F_DUPFD,
#ifdef F_DUPFD_CLOEXEC
    F_DUPFD_CLOEXEC,
#endif
};
#define FCNTL_ARGS1_STMTS \
    (2 + 2 * (sizeof fcntl_traced_cmds / sizeof fcntl_traced_cmds[0]))

static ALWAYS_INLINE int new_program_filter(struct sock_fprog *restrict program) {
    program->filter = talloc_array(NULL, struct sock_filter, 0);
    if (UNLIKELY(!program->filter))
        return -ENOMEM;
    program->len = 0;
    return 0;
}

static ALWAYS_INLINE int add_statements(struct sock_fprog *restrict program,
                                        size_t nb_statements,
                                        const struct sock_filter statements[restrict]) {
    size_t old_len = talloc_array_length(program->filter);
    struct sock_filter *new_filter = talloc_realloc(NULL, program->filter,
                                                    struct sock_filter,
                                                    old_len + nb_statements);
    if (UNLIKELY(!new_filter))
        return -ENOMEM;
    program->filter = new_filter;
    for (size_t i = 0; i < nb_statements; ++i)
        program->filter[old_len + i] = statements[i];
    return 0;
}

static ALWAYS_INLINE int add_syscall_ret(struct sock_fprog *restrict program,
                                         word_t syscall, uint32_t seccomp_ret) {
    if (UNLIKELY(syscall > UINT32_MAX))
        return -ERANGE;
    const struct sock_filter stmts[] = {
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)syscall, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, seccomp_ret),
    };
    return add_statements(program, sizeof(stmts)/sizeof(*stmts), stmts);
}

static ALWAYS_INLINE int add_trace_syscall(struct sock_fprog *restrict program,
                                           word_t syscall, int flag) {
    return add_syscall_ret(program, syscall, SECCOMP_RET_TRACE + flag);
}

static ALWAYS_INLINE bool is_user_notif_sysnum(Sysnum value) {
    return value == PR_newfstatat || value == PR_fstatat64 || value == PR_statx;
}

/* --stat-shim: leave these path-stat syscalls un-traced so the preloaded shim
 * can issue them raw in-process (no ptrace/USER_NOTIF round trip). */
static ALWAYS_INLINE bool is_stat_shim_sysnum(Sysnum value, bool link2symlink) {
    if (value == PR_newfstatat || value == PR_fstatat64 || value == PR_statx)
        return true;
    return !link2symlink && (value == PR_fstat || value == PR_fstat64);
}

/* ioctl 等按参数条件过滤的变体：只有 args[1] 匹配特定值才停靠，
 * 其余直通（nvim 等高频 ioctl 全部停靠会拖慢终端操作）。
 * 指令布局：JEQ nr 不匹配跳 SKIP；匹配则 LD args[1] 后逐个 JEQ+RET。
 * SKIP = 1(LD) + 2*n(JEQ+RET) */
static ALWAYS_INLINE int add_trace_syscall_args1(struct sock_fprog *restrict program,
                                                 word_t syscall, int flag,
                                                 const uint32_t *args1, size_t n_args1) {
    if (UNLIKELY(syscall > UINT32_MAX))
        return -ERANGE;
    size_t skip = 1 + 2 * n_args1;
    struct sock_filter *stmts = talloc_array(NULL, struct sock_filter, 2 + skip);
    if (UNLIKELY(!stmts))
        return -ENOMEM;
    size_t idx = 0;
    stmts[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                                               (uint32_t)syscall, 0, (uint8_t)skip);
    stmts[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                                               offsetof(struct seccomp_data, args[1]));
    for (size_t i = 0; i < n_args1; i++) {
        stmts[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                                                   args1[i], 0, 1);
        stmts[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE + flag);
    }
    int ret = add_statements(program, idx, stmts);
    talloc_free(stmts);
    return ret;
}

/* Only calls tagged by the shim can bypass translation.  Go and other
 * direct-syscall callers have untagged guest paths and need USER_NOTIF.
 * Six instructions: tagged calls continue to the fast path; untagged calls notify. */
static ALWAYS_INLINE int add_notif_syscall_flag(struct sock_fprog *restrict program,
                                                word_t syscall, size_t arg_index,
                                                uint32_t tag) {
    if (UNLIKELY(syscall > UINT32_MAX || arg_index > 5))
        return -ERANGE;
    const size_t nr_off = offsetof(struct seccomp_data, nr);
    if (UNLIKELY(nr_off > UINT32_MAX))
        return -ERANGE;
    const struct sock_filter stmts[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)nr_off),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)syscall, 0, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 (uint32_t)offsetof(struct seccomp_data, args[arg_index]) + sizeof(uint32_t)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, tag, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
    };
    return add_statements(program, sizeof(stmts)/sizeof(*stmts), stmts);
}

/* --stat-shim: the shim must tell an ordinary symlink from a link2symlink
 * storage link before it can skip the tracer, and readlinkat() has no flags
 * argument to carry the raw tag.  The kernel only reads dirfd as an int, so
 * the upper half of args[0] is free.  Tagged calls are ALLOWed; untagged ones
 * keep exactly the TRACE they get today, so guest readlink is unaffected. */
#define TAGGED_ALLOW_STMTS 6

static ALWAYS_INLINE int add_trace_syscall_tagged_allow(
        struct sock_fprog *restrict program, word_t syscall, size_t arg_index,
        int flag, uint32_t tag) {
    if (UNLIKELY(syscall > UINT32_MAX || arg_index > 5))
        return -ERANGE;
    const size_t nr_off = offsetof(struct seccomp_data, nr);
    if (UNLIKELY(nr_off > UINT32_MAX))
        return -ERANGE;
    const struct sock_filter stmts[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)nr_off),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)syscall, 0, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 (uint32_t)offsetof(struct seccomp_data, args[arg_index]) + sizeof(uint32_t)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, tag, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRACE + flag),
    };
    return add_statements(program, sizeof(stmts)/sizeof(*stmts), stmts);
}

static ALWAYS_INLINE int end_arch_section(struct sock_fprog *restrict program,
                                          size_t nb_traced, size_t extra_stmts) {
    const struct sock_filter stmt = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    int ret = add_statements(program, 1, &stmt);
    if (UNLIKELY(ret < 0))
        return ret;
    size_t used = talloc_array_length(program->filter) - program->len;
    size_t expected = 1 + nb_traced * 2 + extra_stmts;
    if (UNLIKELY(used != expected))
        return -ERANGE;
    return 0;
}

static ALWAYS_INLINE int start_arch_section(struct sock_fprog *restrict program,
                                            uint32_t arch, size_t nb_traced, size_t extra_stmts) {
    size_t arch_off = offsetof(struct seccomp_data, arch);
    size_t nr_off   = offsetof(struct seccomp_data, nr);
    size_t sec_len  = 1 + nb_traced * 2 + extra_stmts;
    if (UNLIKELY(arch_off > UINT32_MAX || nr_off > UINT32_MAX || sec_len > UINT32_MAX - 1))
        return -ERANGE;
    const struct sock_filter stmts[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)arch_off),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, arch, 1, 0),
        BPF_STMT(BPF_JMP | BPF_JA | BPF_K, (uint32_t)(sec_len + 1)),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)nr_off),
    };
    int ret = add_statements(program, sizeof(stmts)/sizeof(*stmts), stmts);
    if (UNLIKELY(ret < 0))
        return ret;
    program->len = talloc_array_length(program->filter);
    return 0;
}

static ALWAYS_INLINE int finalize_program_filter(struct sock_fprog *restrict program) {
    const struct sock_filter stmt = BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL);
    int ret = add_statements(program, 1, &stmt);
    if (UNLIKELY(ret < 0))
        return ret;
    program->len = talloc_array_length(program->filter);
    return 0;
}

static ALWAYS_INLINE void free_program_filter(struct sock_fprog *restrict program) {
    TALLOC_FREE(program->filter);
    program->len = 0;
}

static int set_seccomp_filters(const FilteredSysnum *restrict sysnums,
                               bool user_notif, bool stat_shim, bool link2symlink,
                               int *listener_fd) {
    SeccompArch archs[] = SECCOMP_ARCHS;
    size_t n_arch = sizeof(archs) / sizeof(SeccompArch);
    struct sock_fprog prog = { 0 };
    int ret = 0;

    ret = new_program_filter(&prog);
    if (UNLIKELY(ret < 0))
        goto out;

    for (size_t i = 0; i < n_arch; ++i) {
        size_t n_trace = 0;
        size_t ioctl_extra = 0;
        size_t stat_extra = 0;
        for (size_t j = 0; j < archs[i].nb_abis; ++j) {
            for (size_t k = 0; sysnums[k].value != PR_void; ++k) {
                word_t sc = detranslate_sysnum(archs[i].abis[j], sysnums[k].value);
                if (sc == SYSCALL_AVOIDER)
                    continue;
                if (stat_shim && user_notif
                    && sysnums[k].value == PR_readlinkat) {
                    /* readlinkat keeps its normal TRACE; only the shim's
                     * tagged calls (its L2S target probe) skip it. */
                    ++n_trace;
                    stat_extra += TAGGED_ALLOW_STMTS - 2;
                    continue;
                }
                if (stat_shim && is_stat_shim_sysnum(sysnums[k].value, link2symlink)) {
                    /* --seccomp-notify keeps a flag-gated USER_NOTIF fallback for
                     * L2S/fake_id0-correlated results; without it there is no
                     * resolution channel and the syscall stays un-traced. */
                    if (user_notif && (sysnums[k].value == PR_newfstatat
                                       || sysnums[k].value == PR_fstatat64
                                       || sysnums[k].value == PR_statx)) {
                        ++n_trace;
                        stat_extra += 6 - 2; /* add_notif_syscall_flag 指令数 */
                    }
                    continue;
                }
                ++n_trace;
                if (sysnums[k].value == PR_ioctl)
                    ioctl_extra += IOCTL_ARGS1_STMTS - 2; /* args1 版比普通版多出的指令 */
                else if (sysnums[k].value == PR_fcntl || sysnums[k].value == PR_fcntl64)
                    ioctl_extra += FCNTL_ARGS1_STMTS - 2; /* fcntl 同样按命令参数过滤 */
            }
        }
        ret = start_arch_section(&prog, archs[i].value, n_trace,
                                 ioctl_extra + stat_extra);
        if (UNLIKELY(ret < 0))
            goto out;
        for (size_t j = 0; j < archs[i].nb_abis; ++j) {
            for (size_t k = 0; sysnums[k].value != PR_void; ++k) {
                word_t sc = detranslate_sysnum(archs[i].abis[j], sysnums[k].value);
                if (sc == SYSCALL_AVOIDER)
                    continue;
                if (stat_shim && user_notif
                    && sysnums[k].value == PR_readlinkat) {
                    ret = add_trace_syscall_tagged_allow(
                        &prog, sc, 0, sysnums[k].flags,
                        NEOPROOT_STAT_SHIM_RAW_TAG);
                    if (UNLIKELY(ret < 0))
                        goto out;
                    continue;
                }
                if (stat_shim && is_stat_shim_sysnum(sysnums[k].value, link2symlink)) {
                    if (user_notif && (sysnums[k].value == PR_newfstatat
                                       || sysnums[k].value == PR_fstatat64
                                       || sysnums[k].value == PR_statx)) {
                        size_t arg_index = (sysnums[k].value == PR_statx) ? 2 : 3;
                        ret = add_notif_syscall_flag(&prog, sc, arg_index,
                                                     NEOPROOT_STAT_SHIM_RAW_TAG);
                        if (UNLIKELY(ret < 0))
                            goto out;
                    }
                    continue;
                }
                if (sysnums[k].value == PR_ioctl) {
                    /* 只对需要改写的 ioctl cmd 停靠（终端 termios2 兼容 + DRM），
                     * 其余 ioctl 直通——nvim 等高频终端 ioctl 不再每次 ptrace 停靠 */
                    static const uint32_t ioctl_cmds[] = {
                        0x5404,      /* TCSETS + 2 */
                        0x802c542a,  /* TCGETS2  _IOR('T',0x2A,termios2) size=0x2c */
                        0x402c542b,  /* TCSETS2  _IOW('T',0x2B,termios2) */
                        0x402c542c,  /* TCSETSW2 _IOW('T',0x2C,termios2) */
                        0x402c542d,  /* TCSETSF2 _IOW('T',0x2D,termios2) */
                        0x40049409,  /* _IOW(0x94, 9, int) DRM */
                        0x00008933,  /* SIOCGIFINDEX _IOR('s', 0x33, int) */
                    };
                    ret = add_trace_syscall_args1(&prog, sc, sysnums[k].flags,
                                                  ioctl_cmds, 7);
                } else if (sysnums[k].value == PR_fcntl
                           || sysnums[k].value == PR_fcntl64) {
                    /* See fcntl_traced_cmds: only fd duplication needs this. */
                    ret = add_trace_syscall_args1(&prog, sc, sysnums[k].flags,
                                                  fcntl_traced_cmds,
                                                  sizeof fcntl_traced_cmds
                                                      / sizeof fcntl_traced_cmds[0]);
                } else if (user_notif && is_user_notif_sysnum(sysnums[k].value)) {
                    ret = add_syscall_ret(&prog, sc, SECCOMP_RET_USER_NOTIF);
                } else {
                    ret = add_trace_syscall(&prog, sc, sysnums[k].flags);
                }
                if (UNLIKELY(ret < 0))
                    goto out;
            }
        }
        ret = end_arch_section(&prog, n_trace, ioctl_extra + stat_extra);
        if (UNLIKELY(ret < 0))
            goto out;
    }

    ret = finalize_program_filter(&prog);
    if (UNLIKELY(ret < 0))
        goto out;

    ret = prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    if (UNLIKELY(ret < 0))
        goto out;
    if (user_notif) {
#ifndef __NR_seccomp
        ret = -ENOSYS;
        goto out;
#else
        int fd = (int)syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
                              SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
        if (fd < 0) {
            ret = -errno;
            goto out;
        }
        if (listener_fd)
            *listener_fd = fd;
        ret = 0;
        goto out;
#endif
    }
    ret = prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
    if (UNLIKELY(ret < 0))
        goto out;

    ret = 0;
out:
    free_program_filter(&prog);
    return ret;
}

static FilteredSysnum proot_sysnums[] = {
    { PR_accept,        FILTER_SYSEXIT },
    { PR_accept4,       FILTER_SYSEXIT },
    { PR_access,        0 },
    { PR_acct,          0 },
    { PR_bind,          0 },
    { PR_brk,           FILTER_SYSEXIT },
    { PR_chdir,         FILTER_SYSEXIT },
    { PR_close,         0 },
    { PR_close_range,   0 },
    { PR_chmod,         0 },
    { PR_chown,         0 },
    { PR_chown32,       0 },
    { PR_chroot,        0 },
    { PR_clone,         0 },
    { PR_clone3,        0 },
    { PR_connect,       0 },
    { PR_creat,         0 },
    { PR_execve,        FILTER_SYSEXIT },
    { PR_execveat,      FILTER_SYSEXIT },
    { PR_faccessat,     0 },
    { PR_faccessat2,    FILTER_SYSEXIT },
    { PR_fchdir,        FILTER_SYSEXIT },
    { PR_fchmodat,      0 },
    { PR_fchmodat2,     0 },
    { PR_fchownat,      0 },
    { PR_fstatat64,     0 },
    { PR_futimesat,     0 },
    { PR_getcwd,        FILTER_SYSEXIT },
    { PR_getpeername,   FILTER_SYSEXIT },
    { PR_getsockname,   FILTER_SYSEXIT },
    { PR_getxattr,      0 },
    { PR_inotify_add_watch, 0 },
#ifdef __ANDROID__
    { PR_ioctl,         FILTER_SYSEXIT },
#endif
    { PR_lchown,        0 },
    { PR_lchown32,      0 },
    { PR_lgetxattr,     0 },
    { PR_link,          0 },
    { PR_linkat,        0 },
    { PR_listxattr,     0 },
    { PR_llistxattr,    0 },
    { PR_lremovexattr,  0 },
    { PR_lsetxattr,     0 },
    { PR_lstat,         0 },
    { PR_lstat64,       0 },
#ifdef __ANDROID__
    { PR_memfd_create,  0 },
#endif
    { PR_mkdir,         0 },
    { PR_mkdirat,       0 },
    { PR_mknod,         0 },
    { PR_mknodat,       0 },
    { PR_open_tree,     FILTER_SYSEXIT },
    { PR_move_mount,    0 },
    { PR_fsopen,        0 },
    { PR_fsconfig,      0 },
    { PR_fsmount,       0 },
    { PR_fspick,        0 },
    { PR_open_tree_attr, 0 },
    { PR_mount,         FILTER_SYSEXIT },
    { PR_mount_setattr, 0 },
    { PR_name_to_handle_at, 0 },
    { PR_newfstatat,    0 },
    { PR_oldlstat,      0 },
    { PR_oldstat,       0 },
    { PR_open,          0 },
    { PR_openat,        0 },
    { PR_openat2,       0 },
    { PR_pipe2,         FILTER_SYSEXIT },
    { PR_pivot_root,    FILTER_SYSEXIT },
    { PR_prctl,         FILTER_SYSEXIT },
    { PR_prlimit64,     FILTER_SYSEXIT },
    { PR_ptrace,        FILTER_SYSEXIT },
    { PR_readlink,      FILTER_SYSEXIT },
    { PR_readlinkat,    FILTER_SYSEXIT },
    { PR_removexattr,   0 },
    { PR_rename,        FILTER_SYSEXIT },
    { PR_renameat,      FILTER_SYSEXIT },
    { PR_renameat2,     FILTER_SYSEXIT },
    { PR_rmdir,         0 },
    { PR_sendto,        0 },
    { PR_sendmsg,       0 },
    /* sendmmsg is lowered into sendmsg calls only when a message carries a
     * destination to translate; that is decided at entry, and the entry
     * translation asks for the syscall-exit stop itself (keep_pushed_args).
     * A batch the kernel can send as is -- every batch on a connected
     * socket -- keeps its single native call and must not pay for an exit
     * stop nobody needs: one stop is 20-25% of such a batch here. */
    { PR_sendmmsg,      0 },
    { PR_setrlimit,     FILTER_SYSEXIT },
    { PR_setxattr,      0 },
    { PR_socketcall,    FILTER_SYSEXIT },
    { PR_stat,          0 },
    { PR_stat64,        0 },
    { PR_statfs,        FILTER_SYSEXIT },
    { PR_statfs64,      FILTER_SYSEXIT },
    { PR_statx,         FILTER_SYSEXIT },
    { PR_swapoff,       0 },
    { PR_swapon,        0 },
    { PR_symlink,       0 },
    { PR_symlinkat,     0 },
    { PR_truncate,      0 },
    { PR_truncate64,    0 },
    { PR_umount,        FILTER_SYSEXIT },
    { PR_umount2,       FILTER_SYSEXIT },
    { PR_unshare,       FILTER_SYSEXIT },
    { PR_setns,         FILTER_SYSEXIT },
    { PR_uname,         FILTER_SYSEXIT },
    { PR_unlink,        0 },
    { PR_unlinkat,      0 },
    { PR_uselib,        0 },
    { PR_utime,         FILTER_SYSEXIT },
    { PR_utimensat,     0 },
    { PR_utimes,        0 },
    { PR_wait4,         FILTER_SYSEXIT },
    { PR_waitpid,       FILTER_SYSEXIT },
    FILTERED_SYSNUM_END,
};

/* 仅当宿主拒绝 AF_NETLINK 时才需要拦截这些 syscall 做仿真；
 * 宿主允许时让真实 netlink 直通，避免干扰 glibc/iproute2。 */
static FilteredSysnum netlink_sysnums[] = {
    { PR_close,         0 },
    { PR_recvfrom,      0 },
    { PR_recvmsg,       0 },
    { PR_sendmmsg,      0 },
    { PR_sendmsg,       0 },
    { PR_sendto,        0 },
    { PR_socket,        FILTER_SYSEXIT },
    FILTERED_SYSNUM_END,
};

static int merge_filtered_sysnums(TALLOC_CTX *ctx,
                                  FilteredSysnum **restrict list,
                                  const FilteredSysnum *restrict new_list) {
    assert(list != NULL);
    if (UNLIKELY(!*list)) {
        *list = talloc_array(ctx, FilteredSysnum, 1);
        if (UNLIKELY(!*list))
            return -ENOMEM;
        (*list)[0].value = PR_void;
    }
    for (size_t i = 0; new_list[i].value != PR_void; ++i) {
        size_t j;
        for (j = 0; (*list)[j].value != PR_void; ++j) {
            if ((*list)[j].value == new_list[i].value)
                break;
        }
        if ((*list)[j].value == PR_void) {
            FilteredSysnum *tmp = talloc_realloc(ctx, *list, FilteredSysnum, j + 2);
            if (UNLIKELY(!tmp))
                return -ENOMEM;
            *list = tmp;
            (*list)[j] = new_list[i];
            (*list)[j + 1].value = PR_void;
        } else {
            (*list)[j].flags |= new_list[i].flags;
        }
    }
    return 0;
}

int filtered_sysnum_flags(const Tracee *tracee, Sysnum sysnum)
{
    int flags = 0;
    for (size_t i = 0; proot_sysnums[i].value != PR_void; ++i)
        if (proot_sysnums[i].value == sysnum)
            flags |= proot_sysnums[i].flags;
    /* These extra entries are selected when Android blocks AF_NETLINK. */
    if (host_blocks_af_netlink(tracee))
        for (size_t i = 0; netlink_sysnums[i].value != PR_void; ++i)
            if (netlink_sysnums[i].value == sysnum)
                flags |= netlink_sysnums[i].flags;
    if (tracee->extensions) {
        Extension *ext;
        LIST_FOREACH(ext, tracee->extensions, link)
            if (ext->filtered_sysnums)
                for (size_t i = 0; ext->filtered_sysnums[i].value != PR_void; ++i)
                    if (ext->filtered_sysnums[i].value == sysnum)
                        flags |= ext->filtered_sysnums[i].flags;
    }
    return flags;
}

int enable_syscall_filtering(const Tracee *restrict tracee) {
    FilteredSysnum *filtered = NULL;
    int ret;
    int listener = -1;
    assert(tracee != NULL && tracee->ctx != NULL);
    ret = merge_filtered_sysnums(tracee->ctx, &filtered, proot_sysnums);
    if (UNLIKELY(ret < 0))
        return ret;
    if (host_blocks_af_netlink(tracee)) {
        ret = merge_filtered_sysnums(tracee->ctx, &filtered, netlink_sysnums);
        if (UNLIKELY(ret < 0))
            return ret;
    }
    if (tracee->extensions) {
        Extension *ext;
        LIST_FOREACH(ext, tracee->extensions, link) {
            if (!ext->filtered_sysnums)
                continue;
            ret = merge_filtered_sysnums(tracee->ctx, &filtered, ext->filtered_sysnums);
            if (UNLIKELY(ret < 0))
                return ret;
        }
    }
    ret = set_seccomp_filters(filtered, tracee->seccomp_notify,
                              tracee->stat_shim_lib != NULL,
                              get_extension((Tracee *)tracee, link2symlink_callback) != NULL,
                              &listener);
    if (ret < 0)
        return ret;
    if (tracee->seccomp_notify)
        return listener;
    return 0;
}

#else /* !HAVE_SECCOMP_FILTER */

#include "syscall/seccomp.h"
#include "tracee/tracee.h"
#include "attribute.h"

int filtered_sysnum_flags([[maybe_unused]] const Tracee *tracee,
        [[maybe_unused]] Sysnum sysnum) { return 0; }

int enable_syscall_filtering([[maybe_unused]] const Tracee *tracee) {
    return 0;
}

#endif /* HAVE_SECCOMP_FILTER */
