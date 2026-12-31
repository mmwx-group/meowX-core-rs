// Run only in the isolated Linux fixture. Exercise the same shared-library ABI
// as Flutter, without starting a GUI or the gateway executable.
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

extern char *meow_action(const char *);
extern void meow_free(char *);

static void call(const char *method, const char *data, const char *expected_error) {
    char request[1024];
    snprintf(request, sizeof request, "{\"id\":\"test\",\"method\":\"%s\",\"data\":%s}", method, data);
    char *reply = meow_action(request);
    assert(reply);
    printf("%s => %.320s\n", method, reply);
    assert(strstr(reply, expected_error ? "\"code\":-1" : "\"code\":0"));
    if (expected_error) assert(strstr(reply, expected_error));
    meow_free(reply);
}

static int reserve(int type, int port) {
    int fd = socket(AF_INET, type, 0);
    assert(fd >= 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(port)};
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
        int err = errno;
        close(fd);
        assert(err == EADDRINUSE);
        return -1;
    }
    return fd;
}
static void ports(int port, int busy) {
    for (int tcp = 0; tcp < 2; tcp++) {
        int fd = reserve(tcp ? SOCK_STREAM : SOCK_DGRAM, port);
        assert((fd < 0) == busy);
        if (fd >= 0) close(fd);
    }
}
static void run(const char *cmd) {
    assert(system(cmd) == 0);
}
int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    if (access("/gateway-fixture", F_OK)) return 2;
    int unprivileged = argc == 2 && !strcmp(argv[1], "unprivileged");
    if (unprivileged) {
        assert(setgid(65534) == 0 && setuid(65534) == 0);
    }
    call("initClash", "{\"home-dir\":\"/tmp/desktop\"}", NULL);
    call("setupConfig", "{\"selected-map\":{}}", NULL);
    ports(9888, 0);
    if (unprivileged) {
        call("startListener", "{}", "CAP_NET_ADMIN");
        ports(9888, 0);
        ports(7890, 0);
        call("shutdown", "{}", NULL);
        return 0;
    }
    call("startListener", "{}", NULL);
    ports(9888, 1);
    ports(1054, 1);
    run("/probe dns 1054 && /probe traffic && /bin/ip netns exec lan /probe traffic");
    for (int tcp = 0; tcp < 2; tcp++) {
        int fd = reserve(tcp ? SOCK_STREAM : SOCK_DGRAM, 9989);
        assert(fd >= 0);
        call("updateConfig", "{\"tproxy-port\":9989}", "9989");
        close(fd);
        ports(9989, 0);
    }
    call("updateConfig", "{\"tproxy-port\":7890}", "TProxy");
    call("updateConfig", "{\"routing-mark\":0}", "routing-mark");
    call("updateConfig", "{\"tun\":{\"enable\":true}}", "TUN");
    run("/probe traffic");
    call("updateConfig", "\"{\\\"tproxy-port\\\":9989}\"", NULL);
    ports(9989, 1);
    ports(9888, 0);
    call("updateConfig", "{\"tproxy-port\":0}", NULL);
    ports(9989, 0);
    ports(1054, 0);
    call("updateConfig", "{\"tproxy-port\":9888}", NULL);
    run("/probe traffic && /probe dns 1054");
    for (int cycle = 0; cycle < 20; ++cycle) {
        call("stopListener", "{}", NULL);
        call("startListener", "{}", NULL);
    }
    run("/bin/ip netns exec lan /probe traffic");
    call("shutdown", "{}", NULL);
    ports(9888, 0);
    ports(1054, 0);
    puts("Desktop TProxy FFI PASS");
    return 0;
}
