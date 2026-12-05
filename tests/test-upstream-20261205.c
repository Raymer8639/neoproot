/* Link the real path normalizer and program-header iterator. */
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <unistd.h>

#include "execve/elf.h"
#include "path/path.h"

struct cursor {
    int fd;
    unsigned seen;
    unsigned stop;
};

static int expect_header(const ElfHeader *elf, const ProgramHeader *ph, void *data)
{
    (void)elf;
    struct cursor *c = data;
    assert(ph->class64.p_offset == c->seen);
    ++c->seen;
    /* The callback may move the descriptor offset just like an ELF consumer. */
    assert(lseek(c->fd, 0, SEEK_SET) == 0);
    return c->seen == c->stop ? 17 : 0;
}

static int chdir_errors(void)
{
    errno = 0;
    assert(syscall(SYS_chdir, (const char *)NULL) == -1 && errno == EFAULT);
    errno = 0;
    assert(syscall(SYS_chdir, "") == -1 && errno == ENOENT);
    return 0;
}

static int bind_dot(void)
{
    struct stat st;
    assert(stat("/bind./marker", &st) == 0);
    assert(stat("/bind/marker", &st) == -1 && errno == ENOENT);
    assert(stat("/bin/marker", &st) == -1 && errno == ENOENT);
    return 0;
}

static int chroot_bind(void)
{
#ifdef SYS_chroot
    assert(syscall(SYS_chroot, "/newroot") == 0);
    assert(access("/marker", F_OK) == 0);
    return 0;
#else
    return 125;
#endif
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "chdir-errors") == 0)
        return chdir_errors();
    if (argc == 2 && strcmp(argv[1], "bind-dot") == 0)
        return bind_dot();
    if (argc == 2 && strcmp(argv[1], "chroot-bind") == 0)
        return chroot_bind();
    assert(argc == 3 && strcmp(argv[1], "unit") == 0);
    static const char *const paths[][2] = {
        { "", "" }, { "/", "/" }, { "/.", "/" }, { "/a.", "/a." },
        { "/a..", "/a.." }, { "/a./.", "/a." }, { "/dir/", "/dir" },
    };
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
        char path[PATH_MAX];
        strcpy(path, paths[i][0]);
        chop_finality(path);
        assert(strcmp(path, paths[i][1]) == 0);
    }

    int fd = open(argv[2], O_RDWR | O_CREAT | O_EXCL, 0600);
    assert(fd >= 0);
    ElfHeader elf = { .class64 = { .e_phoff = 64, .e_phentsize = sizeof(ProgramHeader), .e_phnum = 18 } };
    ProgramHeader headers[18] = {0};
    for (unsigned i = 0; i < 18; ++i)
        headers[i].class64.p_offset = i;
    assert(pwrite(fd, headers, sizeof(headers), 64) == sizeof(headers));

    struct cursor c = { .fd = fd };
    assert(iterate_program_headers(NULL, fd, &elf, expect_header, &c) == 0);
    assert(c.seen == 18);

    assert(ftruncate(fd, 64 + sizeof(headers[0]) * 17 + 3) == 0);
    c.seen = 0;
    assert(iterate_program_headers(NULL, fd, &elf, expect_header, &c) == -ENOTSUP);
    assert(c.seen == 17);
    c.seen = 0;
    c.stop = 16;
    assert(iterate_program_headers(NULL, fd, &elf, expect_header, &c) == 17);
    assert(c.seen == 16);

    elf.class64.e_phoff = UINT64_MAX;
    assert(iterate_program_headers(NULL, fd, &elf, expect_header, &c) == -EINVAL);
    assert(close(fd) == 0);
    puts("upstream path and ELF: PASS");
    return 0;
}
