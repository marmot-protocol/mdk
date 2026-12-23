/* Preloaded into ThreadSanitizer test binaries by sanitizers-nightly.yml.
 *
 * TSan orders the threads that share an epoll descriptor by following the
 * descriptor, and it follows dup() but not fcntl(F_DUPFD). Rust duplicates
 * descriptors with fcntl, and tokio registers sockets through such a duplicate,
 * so TSan reports a race in tokio's I/O driver that cannot happen. Looking up
 * the names for that report also takes seconds, long enough for a relay
 * connection to time out.
 *
 * Routing the duplication through dup() gives TSan the ordering. Nothing is
 * suppressed, so a real race in the same code is still reported.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdarg.h>
#include <sys/syscall.h>
#include <unistd.h>

int fcntl(int fd, int cmd, ...) {
    va_list args;
    va_start(args, cmd);
    /* glibc's own fcntl also reads one word for every command. */
    void *arg = va_arg(args, void *);
    va_end(args);

    int lowest = (int)(long)arg;
    if ((cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC) && lowest >= 0) {
        int copy = dup(fd);
        if (copy < 0) return copy;
        if (copy >= lowest) {
            /* Not atomic: a child started before this line inherits the copy. */
            if (cmd == F_DUPFD_CLOEXEC) syscall(SYS_fcntl, copy, F_SETFD, FD_CLOEXEC);
            return copy;
        }
        close(copy);
    }
    return (int)syscall(SYS_fcntl, fd, cmd, arg);
}
