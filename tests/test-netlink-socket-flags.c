#include <assert.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void)
{
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
                    NETLINK_ROUTE);
    assert(fd >= 0);
    int status = fcntl(fd, F_GETFL);
    int descriptor = fcntl(fd, F_GETFD);
    assert(status >= 0 && (status & O_NONBLOCK) != 0);
    assert(descriptor >= 0 && (descriptor & FD_CLOEXEC) != 0);
    close(fd);
    return 0;
}
