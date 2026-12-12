/* test harness for deploy/node/seat/pam_owseat_netns.c (built by scripts/test_node_seat_guard.py) */
#define OWSEAT_TEST 1
#include "pam_owseat_netns.c"
int main(int argc, char **argv) {
  char p[256];
  int r;
  if (argc == 2 && strcmp(argv[1], "grp") == 0) { /* this process's own account in OWSEAT_GROUP? */
    struct passwd *pw = getpwuid(getuid());
    printf("%d\n", pw ? in_group(pw->pw_name, pw->pw_gid, seat_group()) : -9);
    return 0;
  }
  if (argc == 2) { printf("%d\n", seat_name(argv[1])); return 0; }
  if (argc != 4) return 2;
  r = seat_netns_path(argv[1], (uid_t)atoi(argv[2]), atoi(argv[3]), p, sizeof p);
  if (r == 1) printf("enter %s %d\n", p, enter_netns(argv[1], p)); else printf("%d\n", r);
  return 0;
}
