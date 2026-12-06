#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static void nap_ms(long ms)
{
    struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L };
    while (nanosleep(&ts, &ts) < 0 && errno == EINTR) {}
}

static int wait_bounded(pid_t pid, int *status, long timeout_ms)
{
    for (long elapsed = 0; elapsed < timeout_ms; elapsed += 10) {
        pid_t rc = waitpid(pid, status, WNOHANG);
        if (rc == pid) return 0;
        if (rc < 0 && errno != EINTR) return -1;
        nap_ms(10);
    }
    kill(pid, SIGKILL);
    while (waitpid(pid, status, 0) < 0 && errno == EINTR) {}
    errno = ETIMEDOUT;
    return -1;
}

static void delayed_writer_survives_reader_close(void)
{
    int fds[2], status;
    assert(pipe2(fds, O_CLOEXEC) == 0);
    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        close(fds[0]);
        nap_ms(30);
        char byte = 'x';
        ssize_t n = write(fds[1], &byte, 1);
        _exit(n == 1 ? 0 : 41);
    }
    close(fds[1]);
    close(fds[0]);
    assert(wait_bounded(child, &status, 3000) == 0);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    puts("pipe-shadow delayed writer after early reader close: PASS");
}

static void full_pipe_shadow_does_not_deadlock(void)
{
    int fds[2], status;
    assert(pipe2(fds, O_CLOEXEC) == 0);
    int capacity = fcntl(fds[1], F_GETPIPE_SZ);
    assert(capacity > 0);
    size_t total = (size_t)capacity * 4;
    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        close(fds[0]);
        signal(SIGPIPE, SIG_IGN);
        char *buffer = calloc(1, total);
        if (!buffer) _exit(42);
        for (size_t i = 0; i < total; ) {
            ssize_t n = write(fds[1], buffer, total - i);
            if (n > 0) { i += (size_t)n; continue; }
            if (n < 0 && errno == EINTR) continue;
            int error = errno;
            free(buffer);
            _exit(error == EPIPE ? 0 : 43);
        }
        free(buffer);
        _exit(44); /* A reader disappeared only after all bytes were written. */
    }
    close(fds[1]);
    close(fds[0]);
    assert(wait_bounded(child, &status, 4000) == 0);
    assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    puts("pipe-shadow full pipe releases blocked writer: PASS");
}

int main(void)
{
    delayed_writer_survives_reader_close();
    full_pipe_shadow_does_not_deadlock();
    return 0;
}
