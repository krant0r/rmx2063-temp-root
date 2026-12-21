/* su_client_freestanding.c - libc-free su client for app contexts.
 *
 * WHY THIS EXISTS: zygote installs a seccomp-bpf filter in every app
 * process (PR_SET_NO_NEW_PRIVS), and the filter survives fork+execve.
 * A glibc-static binary's startup (clone3 / rseq / getrandom ...) can
 * hit a KILL rule in Android's app seccomp policy, so the process is
 * torn down before main() - silently, no tombstone, no SIGSYS - when
 * execed by an app, while the same binary works fine from adb shell
 * (Seccomp: 0). Magisk/KernelSU ship bionic-static binaries for this
 * reason; without an NDK we go one better: NO libc at all.
 *
 * This binary issues only socket/connect/poll/read/write/close/
 * openat/shutdown/exit_group/getpid/getuid - all inside the app
 * seccomp policy - and talks the same protocol as su_daemon.c:
 *   connect /data/local/tmp/temp_su.sock
 *   'C' + u32 len + cmd  -> one-shot command mode (`su -c 'cmd'`)
 *   'I'                  -> interactive: pump stdin<->socket, exit as
 *                           soon as the daemon closes the session
 *
 * Deployed as /product/bin/su: 0755 root:root, NO setuid bits (an
 * execve cred transition trips OPLUS_ROOT_CHECK - see README 3.1).
 *
 * Build (c23dev image):
 *   aarch64-linux-gnu-gcc -static -nostdlib -fno-stack-protector \
 *     -fno-builtin -O2 -Wl,-e,_start \
 *     -o su_client_freestanding su_client_freestanding.c
 */

#define NULL ((void *)0)

/* aarch64 syscall numbers */
#define SYS_openat 56
#define SYS_close 57
#define SYS_read 63
#define SYS_write 64
/* aarch64 (asm-generic) has no plain poll(): 73 is ppoll(2) -
 * (fds, nfds, struct timespec *tmo, sigmask, sigsetsize).
 * NULL tmo = wait forever. */
#define SYS_ppoll 73
#define SYS_getpid 172
#define SYS_getuid 174
#define SYS_socket 198
#define SYS_connect 203
#define SYS_shutdown 210
#define SYS_exit_group 94

#define AF_UNIX 1
#define SOCK_STREAM 1
#define SOCK_CLOEXEC 02000000
#define POLLIN 0x001
#define POLLERR 0x008
#define POLLHUP 0x010
#define POLLNVAL 0x020
#define SHUT_WR 1
#define O_WRONLY 1
#define O_CREAT 0100
#define O_APPEND 02000
#define AT_FDCWD (-100L)

#define SOCK_PATH "/data/local/tmp/temp_su.sock"
#define DBG_PATH "/data/local/tmp/su_dbg.log"

struct sockaddr_un_raw {
  unsigned short sun_family;
  char sun_path[108];
};

struct pollfd_raw {
  int fd;
  short events;
  short revents;
};

static long sys(long n, long a, long b, long c, long d, long e, long f) {
  register long x8 __asm__("x8") = n;
  register long x0 __asm__("x0") = a;
  register long x1 __asm__("x1") = b;
  register long x2 __asm__("x2") = c;
  register long x3 __asm__("x3") = d;
  register long x4 __asm__("x4") = e;
  register long x5 __asm__("x5") = f;
  __asm__ volatile("svc 0"
                   : "+r"(x0)
                   : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                   : "memory", "cc");
  return x0;
}

static long slen(const char *s) {
  long n = 0;
  while (s && s[n]) {
    n++;
  }
  return n;
}

static void scopy(char *dst, const char *src, long n) {
  for (long i = 0; i < n; i++) {
    dst[i] = src[i];
  }
}

/* append a decimal number */
static long sdec(char *dst, long v) {
  char tmp[24];
  long n = 0;
  if (v < 0) {
    *dst++ = '-';
    v = -v;
  }
  if (v == 0) {
    tmp[n++] = '0';
  }
  while (v > 0 && n < 24) {
    tmp[n++] = (char)('0' + (v % 10));
    v /= 10;
  }
  for (long i = n - 1; i >= 0; i--) {
    *dst++ = tmp[i];
  }
  return n;
}

static void raw_write_fd(int fd, const char *buf, long len) {
  long off = 0;
  while (off < len) {
    long n = sys(SYS_write, fd, (long)(buf + off), len - off, 0, 0, 0);
    if (n <= 0) {
      return; /* EINTR etc: give up quietly, never abort on debug IO */
    }
    off += n;
  }
}

/* one debug line: "<tag> pid=P uid=U <key>=<val>\n" appended to DBG_PATH */
static void dbg(const char *tag, const char *key, long val) {
  char line[192];
  long p = 0;
  const char *sep = " ";
  scopy(line + p, tag, slen(tag));
  p += slen(tag);
  for (int k = 0; k < 2; k++) {
    scopy(line + p, k == 0 ? " pid=" : " uid=", 5);
    p += 5;
    p += sdec(line + p, k == 0 ? sys(SYS_getpid, 0, 0, 0, 0, 0, 0)
                               : sys(SYS_getuid, 0, 0, 0, 0, 0, 0));
  }
  if (key) {
    scopy(line + p, sep, 1);
    p += 1;
    scopy(line + p, key, slen(key));
    p += slen(key);
    scopy(line + p, "=", 1);
    p += 1;
    p += sdec(line + p, val);
  }
  line[p++] = '\n';
  int fd = (int)sys(SYS_openat, AT_FDCWD, (long)DBG_PATH, O_WRONLY | O_APPEND, 0, 0, 0);
  if (fd < 0) {
    return;
  }
  raw_write_fd(fd, line, p);
  sys(SYS_close, fd, 0, 0, 0, 0, 0);
}

/* stderr line for the checker's canSUfalse card: "su: <tag> errno=N\n" */
static void err_msg(const char *tag, long err) {
  char line[96];
  long p = 0;
  scopy(line + p, "su: ", 4);
  p += 4;
  scopy(line + p, tag, slen(tag));
  p += slen(tag);
  scopy(line + p, " errno=", 7);
  p += 7;
  p += sdec(line + p, err);
  line[p++] = '\n';
  raw_write_fd(2, line, p);
}

static void die(int code) {
  sys(SYS_exit_group, code, 0, 0, 0, 0, 0);
  __builtin_unreachable();
}

static int connect_daemon(void) {
  int fd = (int)sys(SYS_socket, AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, 0, 0, 0);
  if (fd < 0) {
    long e = -fd;
    dbg("socket-failed", "errno", e);
    err_msg("socket", e);
    die(127);
  }
  struct sockaddr_un_raw sun;
  for (long i = 0; i < 108; i++) {
    sun.sun_path[i] = 0;
  }
  sun.sun_family = AF_UNIX;
  scopy(sun.sun_path, SOCK_PATH, slen(SOCK_PATH));
  long r = sys(SYS_connect, fd, (long)&sun, sizeof(sun), 0, 0, 0);
  if (r != 0) {
    long e = -r;
    dbg("connect-failed", "errno", e);
    err_msg("connect daemon", e);
    sys(SYS_close, fd, 0, 0, 0, 0, 0);
    die(127);
  }
  return fd;
}

static void pump_to(int dst, const char *buf, long n) {
  long off = 0;
  while (off < n) {
    long w = sys(SYS_write, dst, (long)(buf + off), n - off, 0, 0, 0);
    if (w <= 0) {
      return;
    }
    off += w;
  }
}

/* command mode: 'C' + u32 len + cmd, then socket -> stdout until EOF */
static void run_command_mode(int fd, const char *cmd) {
  long len = slen(cmd);
  if (len > 65536) {
    len = 65536;
  }
  char hdr[5];
  hdr[0] = 'C';
  hdr[1] = (char)(len & 0xff);
  hdr[2] = (char)((len >> 8) & 0xff);
  hdr[3] = (char)((len >> 16) & 0xff);
  hdr[4] = (char)((len >> 24) & 0xff);
  pump_to(fd, hdr, 5);
  pump_to(fd, cmd, len);
  sys(SYS_shutdown, fd, SHUT_WR, 0, 0, 0, 0);
  char buf[4096];
  for (;;) {
    long n = sys(SYS_read, fd, (long)buf, sizeof(buf), 0, 0, 0);
    if (n <= 0) {
      break;
    }
    pump_to(1, buf, n);
  }
  sys(SYS_close, fd, 0, 0, 0, 0, 0);
  dbg("cmd-done", NULL, 0);
  die(0);
}

/* interactive mode: 'I', then pump stdin -> socket and socket -> stdout;
 * exit as soon as the daemon closes the session (root shell ended) */
static void run_interactive(int fd) {
  char m = 'I';
  pump_to(fd, &m, 1);
  int in_open = 1;
  for (;;) {
    struct pollfd_raw pfd[2];
    int nfd = 0;
    if (in_open) {
      pfd[nfd].fd = 0;
      pfd[nfd].events = POLLIN;
      pfd[nfd].revents = 0;
      nfd++;
    }
    pfd[nfd].fd = fd;
    pfd[nfd].events = POLLIN;
    pfd[nfd].revents = 0;
    nfd++;

    long pr = sys(SYS_ppoll, (long)pfd, nfd, 0, 0, 0, 0);
    if (pr < 0) {
      dbg("ppoll-error", "ret", pr);
      die(1);
    }

    int idx = 0;
    if (in_open) {
      short re = pfd[idx++].revents;
      if (re & POLLIN) {
        char buf[4096];
        long n = sys(SYS_read, 0, (long)buf, sizeof(buf), 0, 0, 0);
        if (n > 0) {
          pump_to(fd, buf, n);
        } else {
          in_open = 0;
          sys(SYS_shutdown, fd, SHUT_WR, 0, 0, 0, 0);
        }
      } else if (re & (POLLHUP | POLLERR | POLLNVAL)) {
        in_open = 0;
        sys(SYS_shutdown, fd, SHUT_WR, 0, 0, 0, 0);
      }
    }
    {
      short re = pfd[idx].revents;
      if (re & POLLIN) {
        char buf[4096];
        long n = sys(SYS_read, fd, (long)buf, sizeof(buf), 0, 0, 0);
        if (n > 0) {
          pump_to(1, buf, n);
        } else {
          dbg("sock-eof-exit", NULL, 0);
          sys(SYS_close, fd, 0, 0, 0, 0, 0);
          die(0);
        }
      } else if (re & (POLLHUP | POLLERR | POLLNVAL)) {
        dbg("sock-hup-exit", NULL, 0);
        sys(SYS_close, fd, 0, 0, 0, 0, 0);
        die(0);
      }
    }
  }
}

__attribute__((noreturn)) void mymain(long *sp) {
  long argc = sp[0];
  char **argv = (char **)&sp[1];
  dbg("client-start", "argc", argc);
  int fd = connect_daemon();
  dbg("connected", "fd", fd);
  if (argc >= 3 && argv[1][0] == '-' && argv[1][1] == 'c' && argv[1][2] == 0) {
    run_command_mode(fd, argv[2]);
  }
  run_interactive(fd);
}

/* GCC has no naked functions on aarch64: raw entry stub in asm.
 * On process entry sp points at [argc, argv0, argv1, ..., NULL, ...]. */
__asm__(
    ".global _start\n"
    "_start:\n"
    "  mov x0, sp\n"
    "  bl mymain\n"
    "  mov x8, 94\n" /* exit_group */
    "  mov x0, 1\n"
    "  svc 0\n"
    "  hlt #0\n");
