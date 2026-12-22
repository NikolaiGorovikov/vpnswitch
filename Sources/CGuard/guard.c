// Starts a program inside the vpnswitch group.
//
// The packet filter cannot tell programs apart, but it can match the group a
// socket's owner runs under. Child processes inherit the group and cannot
// leave it, so a browser's helpers are covered as well.
//
// Installed setgid to that group, which is the only privilege it has. Being
// in the group gives no access to anything; it only takes the network away.

#include "CGuard.h"

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

extern char **environ;

static int problem(const char *what, int error) {
    fprintf(stderr, "vpnswitch-guard: %s: %s\n", what, strerror(error));
    return 126;
}

int vpnswitch_guard(int argc, char *const argv[]) {
    int detach = argc > 2 && strcmp(argv[1], "open") == 0;
    if (!detach && !(argc > 2 && strcmp(argv[1], "run") == 0)) {
        fprintf(stderr, "usage: vpnswitch-guard run|open PROGRAM [ARGUMENTS]\n");
        return 64;
    }
    // Real, effective and saved group: nothing to switch back to, and macOS
    // refuses to run apps whose real and effective group differ.
    if (setregid(VPNSWITCH_GUARD_GID, VPNSWITCH_GUARD_GID) != 0) return problem("cannot join the group", errno);
    if (getgid() != VPNSWITCH_GUARD_GID || getegid() != VPNSWITCH_GUARD_GID) return problem("not in the group", EPERM);

    char *const *program = argv + 2;
    if (!detach) {
        execvp(program[0], program);
        return problem(program[0], errno);
    }

    posix_spawnattr_t attributes;
    posix_spawn_file_actions_t files;
    posix_spawnattr_init(&attributes);
    posix_spawn_file_actions_init(&files);
    posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETSID);
    for (int fd = 0; fd < 3; fd++) posix_spawn_file_actions_addopen(&files, fd, "/dev/null", fd ? O_WRONLY : O_RDONLY, 0);
    // Without this the camera, microphone and similar permissions asked for
    // by the app would be those of the terminal it was started from.
    int (*disclaim)(posix_spawnattr_t *, int) = dlsym(RTLD_DEFAULT, "responsibility_spawnattrs_setdisclaim");
    if (disclaim) disclaim(&attributes, 1);

    if (chdir("/") != 0) return problem("/", errno);
    pid_t child;
    int error = posix_spawn(&child, program[0], &files, &attributes, program, environ);
    if (error) return problem(program[0], error);
    printf("%d\n", child);
    return 0;
}
