/*
 * pam_owseat_netns: OpenWises seat network namespace (node 1.0.43,
 * capability net.lan_view, docs/seat-netns-plan.md).
 *
 * Session module for sshd. For a seat account (name u_*, member of group
 * owseat) it moves the session process into the seat's own network
 * namespace /run/netns/ows-<uid> with setns(2), so the shell, every program
 * it starts and the sshd channels (ssh -L forwards) see only the seat's
 * loopback and its veth: no host interface, LAN address or route.
 * pam_exec cannot do this (it runs a child; the parent stays where it is).
 *
 * Any other account: PAM_IGNORE. A seat whose namespace is missing or
 * cannot be entered: PAM_SESSION_ERR (fail closed; the guard's pam hook,
 * which runs first, creates the namespace).
 *
 * No libpam headers needed: the few declarations are below (Linux-PAM ABI).
 * Build: cc -O2 -fPIC -shared -o pam_owseat_netns.so pam_owseat_netns.c
 * Test build (-DOWSEAT_TEST, scripts/test_node_seat_guard.py includes this
 * file): OWSEAT_NETNS_DIR / OWSEAT_GROUP from the environment, setns off
 * with OWSEAT_NO_SETNS, no pam_sm_open_session (no libpam).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <syslog.h>
#include <unistd.h>

typedef struct pam_handle pam_handle_t;
#define PAM_SUCCESS 0
#define PAM_SESSION_ERR 14
#define PAM_IGNORE 25
#define PAM_EXTERN __attribute__((visibility("default")))
#ifndef OWSEAT_TEST
extern int pam_get_user(pam_handle_t *pamh, const char **user, const char *prompt);
#endif

#ifdef OWSEAT_TEST
static const char *netns_dir(void) { const char *d = getenv("OWSEAT_NETNS_DIR"); return d ? d : "/run/netns"; }
static const char *seat_group(void) { const char *g = getenv("OWSEAT_GROUP"); return g ? g : "owseat"; }
#define ENTER(fd) (getenv("OWSEAT_NO_SETNS") ? 0 : setns((fd), CLONE_NEWNET))
#else
static const char *netns_dir(void) { return "/run/netns"; }
static const char *seat_group(void) { return "owseat"; }
#define ENTER(fd) setns((fd), CLONE_NEWNET)
#endif

/* u_ followed by [a-z0-9_]+, at most 32 characters */
static int seat_name(const char *u) {
  size_t i, n = strlen(u);
  if (n < 3 || n > 32 || u[0] != 'u' || u[1] != '_') return 0;
  for (i = 2; i < n; i++) {
    char c = u[i];
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) return 0;
  }
  return 1;
}

static int in_group(const char *user, gid_t base, const char *group) {
  struct group *g = getgrnam(group);
  gid_t list[256];
  int n = 256, i;
  if (!g) return 0;
  if (getgrouplist(user, base, list, &n) < 0) return 0;
  for (i = 0; i < n; i++) if (list[i] == g->gr_gid) return 1;
  return 0;
}

/* the namespace a session enters: 0 = not a seat (ignore), 1 = enter path,
 * -1 = a seat without a usable path */
static int seat_netns_path(const char *user, uid_t uid, int member, char *path, size_t n) {
  if (!user || !seat_name(user) || uid == 0 || !member) return 0;
  if (snprintf(path, n, "%s/ows-%u", netns_dir(), (unsigned)uid) >= (int)n) return -1;
  return 1;
}

/* open + setns; PAM_SUCCESS or PAM_SESSION_ERR (logged) */
static int enter_netns(const char *user, const char *path) {
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    syslog(LOG_AUTHPRIV | LOG_ERR, "pam_owseat_netns: %s: no seat network namespace (%s)", user, strerror(errno));
    return PAM_SESSION_ERR;
  }
  if (ENTER(fd) != 0) {
    syslog(LOG_AUTHPRIV | LOG_ERR, "pam_owseat_netns: %s: setns failed (%s)", user, strerror(errno));
    close(fd);
    return PAM_SESSION_ERR;
  }
  close(fd);
  return PAM_SUCCESS;
}

#ifndef OWSEAT_TEST
PAM_EXTERN int pam_sm_open_session(pam_handle_t *pamh, int flags, int argc, const char **argv) {
  const char *user = NULL;
  struct passwd *pw;
  char path[256];
  int r;
  (void)flags; (void)argc; (void)argv;
  if (pam_get_user(pamh, &user, NULL) != PAM_SUCCESS || !user || !seat_name(user)) return PAM_IGNORE;
  pw = getpwnam(user);
  if (!pw) return PAM_IGNORE;
  r = seat_netns_path(user, pw->pw_uid, in_group(user, pw->pw_gid, seat_group()), path, sizeof path);
  if (r == 0) return PAM_IGNORE;
  if (r < 0) return PAM_SESSION_ERR;
  return enter_netns(user, path);
}
#endif

PAM_EXTERN int pam_sm_close_session(pam_handle_t *pamh, int flags, int argc, const char **argv) {
  (void)pamh; (void)flags; (void)argc; (void)argv;
  return PAM_SUCCESS;
}
