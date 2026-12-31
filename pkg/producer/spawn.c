// The calls of a block producer to the host: it starts the signer with one socket and no other
// descriptor of this process, waits for it, and asks whether the clock is synchronised.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/timex.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

#define MAX_ARGS 32

// `args` holds NUL-terminated strings, the program path first. The child gets /dev/null as
// descriptors 0 and 1, this process's standard error, `fd` as descriptor 3 (no descriptor 3 when
// `fd` is below 0) and no other descriptor, an empty signal mask, the default signal actions and
// a process group of its own. Returns 0 and the process id, or an errno value.
int32_t marrow_producer_spawn(const uint8_t *args, size_t len, int32_t fd, int32_t *pid) {
    char *argv[MAX_ARGS + 1];
    size_t argc = 0;
    if (len == 0 || args[len - 1] != 0)
        return EINVAL;
    for (size_t at = 0; at < len; at += strlen((const char *)args + at) + 1) {
        if (argc == MAX_ARGS)
            return E2BIG;
        argv[argc++] = (char *)args + at;
    }
    argv[argc] = NULL;

    // A copy above the descriptors of the child: dup2 onto itself would keep FD_CLOEXEC.
    int copy = -1;
    if (fd >= 0 && (copy = fcntl(fd, F_DUPFD_CLOEXEC, 10)) < 0)
        return errno;

    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attributes;
    sigset_t none, all;
    sigemptyset(&none);
    sigfillset(&all);
    int code = posix_spawn_file_actions_init(&actions);
    if (code != 0)
        goto close_copy;
    code = posix_spawnattr_init(&attributes);
    if (code != 0)
        goto destroy_actions;
    code = posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0);
    if (code == 0)
        code = posix_spawn_file_actions_addopen(&actions, 1, "/dev/null", O_WRONLY, 0);
    if (code == 0 && copy >= 0)
        code = posix_spawn_file_actions_adddup2(&actions, copy, 3);
    if (code == 0)
        code = posix_spawn_file_actions_addclosefrom_np(&actions, copy >= 0 ? 4 : 3);
    if (code == 0)
        code = posix_spawnattr_setsigmask(&attributes, &none);
    if (code == 0)
        code = posix_spawnattr_setsigdefault(&attributes, &all);
    if (code == 0)
        code = posix_spawnattr_setpgroup(&attributes, 0);
    if (code == 0)
        code = posix_spawnattr_setflags(&attributes,
                                        POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETPGROUP);
    pid_t child = 0;
    if (code == 0)
        code = posix_spawn(&child, argv[0], &actions, &attributes, argv, environ);
    if (code == 0)
        *pid = child;
    posix_spawnattr_destroy(&attributes);
destroy_actions:
    posix_spawn_file_actions_destroy(&actions);
close_copy:
    if (copy >= 0)
        close(copy);
    return code;
}

// 0 while the child `pid` runs (only with `block` 0). Otherwise 1, with its exit code, or 128 plus
// its signal, in `status`; or a negative errno value.
int32_t marrow_producer_reap(int32_t pid, int32_t block, int32_t *status) {
    // 0 and below name groups of processes, never one child.
    if (pid <= 0)
        return -EINVAL;
    int raw = 0;
    pid_t found;
    do
        found = waitpid(pid, &raw, block ? 0 : WNOHANG);
    while (found < 0 && errno == EINTR);
    if (found == 0)
        return 0;
    if (found < 0)
        return -errno;
    *status = WIFEXITED(raw) ? WEXITSTATUS(raw) : 128 + WTERMSIG(raw);
    return 1;
}

int32_t marrow_producer_kill(int32_t pid) {
    if (pid <= 0)
        return EINVAL;
    return kill(pid, SIGKILL) == 0 ? 0 : errno;
}

// 1 while the kernel says that its clock is synchronised, 0 while it says that it is not, -1 where
// it does not say (a seccomp filter can refuse the call).
int32_t marrow_producer_clock_state(void) {
    struct timex tx;
    memset(&tx, 0, sizeof tx);
    int state = adjtimex(&tx);
    if (state < 0)
        return -1;
    return state == TIME_ERROR || (tx.status & STA_UNSYNC) != 0 ? 0 : 1;
}
