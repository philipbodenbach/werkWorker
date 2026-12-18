#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/acl.h>
#include <sys/clonefile.h>
static int mkdirp(char *p) {
  for (char *s = p + 1; *s; s++) if (*s == '/') { *s = 0; mkdir(p, 0755); *s = '/'; }
  return mkdir(p, 0755) && errno != EEXIST;
}
static int slurp(const char *p) {
  char b[4096]; int f = open(p, O_RDONLY); if (f < 0) return 1;
  while (read(f, b, sizeof b) > 0) {} close(f); return 0;
}
static int put(const char *p, const char *t, int flags) {
  int f = open(p, O_WRONLY | O_CREAT | flags, 0644); if (f < 0) return 1;
  int r = write(f, t, strlen(t)) < 0; close(f); return r;
}
static int run(int n, char **a) {
  const char *op = a[0];
  if (!strcmp(op, "cd") && n == 2) return chdir(a[1]);
  if (!strcmp(op, "cat") && n == 2) return slurp(a[1]);
  if (!strcmp(op, "write") && n == 3) return put(a[1], a[2], O_TRUNC);
  if (!strcmp(op, "append") && n == 3) return put(a[1], a[2], O_APPEND);
  if (!strcmp(op, "mkdir") && n == 2) return mkdir(a[1], 0755);
  if (!strcmp(op, "mkdirp") && n == 2) return mkdirp(a[1]);
  if (!strcmp(op, "mv") && n == 3) return rename(a[1], a[2]);
  if (!strcmp(op, "ln") && n == 3) return link(a[1], a[2]);
  if (!strcmp(op, "lns") && n == 3) return symlink(a[1], a[2]);
  if (!strcmp(op, "rm") && n == 2) return unlink(a[1]);
  if (!strcmp(op, "rmdir") && n == 2) return rmdir(a[1]);
  if (!strcmp(op, "chmod") && n == 3) return chmod(a[2], (mode_t)strtol(a[1], 0, 8));
  if (!strcmp(op, "chflags") && n == 3) return chflags(a[2], strcmp(a[1], "uchg") ? 0 : UF_IMMUTABLE);
  if (!strcmp(op, "aclset") && n == 2) {
    acl_t acl = acl_from_text("!#acl 1\ngroup:ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C:everyone:12:deny:delete");
    if (!acl) return 1; int r = acl_set_file(a[1], ACL_TYPE_EXTENDED, acl); acl_free(acl); return r;
  }
  if (!strcmp(op, "aclclear") && n == 2) { acl_t e = acl_init(0); int r = acl_set_file(a[1], ACL_TYPE_EXTENDED, e); acl_free(e); return r; }
  if (!strcmp(op, "clone") && n == 3) return clonefile(a[1], a[2], 0);
  if (!strcmp(op, "swap") && n == 3) return renamex_np(a[1], a[2], RENAME_SWAP);
  if (!strcmp(op, "stat") && n == 2) { struct stat s; return lstat(a[1], &s); }
  if (!strcmp(op, "listdir") && n == 2) {
    DIR *d = opendir(a[1]); if (!d) return 1; while (readdir(d)) {} closedir(d); return 0;
  }
  if (!strcmp(op, "has") && n == 3) {
    DIR *d = opendir(a[1]); if (!d) return 1; struct dirent *e; int found = 1;
    while ((e = readdir(d))) if (!strcmp(e->d_name, a[2])) found = 0;
    closedir(d); return found;
  }
  fprintf(stderr, "unknown operation %s/%d\n", op, n); return 2;
}
int main(int c, char **v) {
  int start = 1;
  for (int i = 1; i <= c; i++) {
    if (i == c || !strcmp(v[i], ";")) {
      if (i > start) {
        errno = 0;
        if (run(i - start, v + start)) { fprintf(stderr, "%s: %s\n", v[start], strerror(errno)); return 1; }
      }
      start = i + 1;
    }
  }
  return 0;
}
