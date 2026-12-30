// The descriptor of `--shutdown-ipc`: the read end of a pipe whose write end the parent holds.
#define _XOPEN_SOURCE 700
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <unistd.h>

// 0 when `fd` can be the descriptor that the parent passed, otherwise an errno value. exec closes
// each descriptor with FD_CLOEXEC, so an inherited one does not have it. This process opens its
// descriptors with it, also the signal descriptor of the guard, which takes a free number: maybe the
// one that the parent named but did not pass.
int32_t marrow_lifecycle_parent_open(int32_t fd) {
    int descriptor = fcntl(fd, F_GETFD);
    if (descriptor < 0)
        return errno;
    int file = fcntl(fd, F_GETFL);
    if (file < 0)
        return errno;
    // A write end has no data and no end of file to wait for.
    if (descriptor & FD_CLOEXEC || (file & O_ACCMODE) == O_WRONLY)
        return EBADF;
    return 0;
}

// What arrived on `fd`, without waiting: 0 nothing yet, 1 the end of the file, 2 data, or a negative
// errno value. Reads at most one byte and discards it.
int32_t marrow_lifecycle_parent_read(int32_t fd) {
    struct pollfd ready = {.fd = fd, .events = POLLIN};
    int found = poll(&ready, 1, 0);
    if (found < 0)
        return errno == EINTR ? 0 : -errno;
    if (found == 0)
        return 0;
    if (ready.revents & POLLNVAL)
        return -EBADF;
    char byte;
    ssize_t got = read(fd, &byte, 1);
    if (got < 0)
        return errno == EINTR || errno == EAGAIN ? 0 : -errno;
    return got == 0 ? 1 : 2;
}
