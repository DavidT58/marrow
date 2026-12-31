// The signals of a drain. After the first stop, a further stop signal ends the process at once with
// 128 + signal: also while it is stuck in native code, and as PID 1, where the kernel ignores the
// default action of a signal. The handler only writes and _exit.
#define _XOPEN_SOURCE 700
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#define COUNT 2

static const int taken[COUNT] = {SIGINT, SIGTERM};
static struct sigaction before[COUNT];
static int armed;
// Stop signals so far. Only the thread that arms takes them, and it takes one at a time.
static volatile sig_atomic_t stops;

static void end(int sig) {
    static const char again[] = "lifecycle: a second stop signal\n";
    // The first signal of a stop that the program itself requested.
    if (stops++ == 0)
        return;
    (void)!write(STDERR_FILENO, again, sizeof again - 1);
    _exit(128 + sig);
}

// `signals` counts the stop signals that arrived before. `std.sys.Signals` blocks SIGINT and SIGTERM,
// so unblocking them here sends the next ones to this thread's handlers.
void marrow_lifecycle_stop(int32_t signals) {
    struct sigaction act;
    memset(&act, 0, sizeof act);
    act.sa_handler = end;
    // SA_ONSTACK: the Go runtime needs it when Go code runs on the thread that takes the signal.
    act.sa_flags = SA_ONSTACK | SA_RESTART;
    sigfillset(&act.sa_mask);
    stops = signals;
    sigset_t set;
    sigemptyset(&set);
    for (size_t i = 0; i < COUNT; i++) {
        sigaction(taken[i], &act, &before[i]);
        sigaddset(&set, taken[i]);
    }
    armed = 1;
    pthread_sigmask(SIG_UNBLOCK, &set, NULL);
}

void marrow_lifecycle_disarm(void) {
    if (!armed)
        return;
    for (size_t i = 0; i < COUNT; i++)
        sigaction(taken[i], &before[i], NULL);
    armed = 0;
}
