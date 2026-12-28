#include <signal.h>
#include <stdio.h>
#include <string.h>
#include "marmot.h"

static int run(void) {
    if (marmot_init()) return 70;
    static uint8_t input[65536];
    for (;;) {
        uint8_t h[4];
        size_t got = fread(h, 1, 4, stdin);
        if (ferror(stdin)) return 74;
        if (!got) return 0;
        if (got != 4) return 65;
        uint32_t n = h[0] | ((uint32_t)h[1] << 8) | ((uint32_t)h[2] << 16) | ((uint32_t)h[3] << 24);
        if (!n || n > sizeof input) return 65;
        if (fread(input, 1, n, stdin) != n) return ferror(stdin) ? 74 : 65;
        uint8_t *out = NULL;
        size_t len = 0;
        if (marmot_step(input, n, &out, &len)) return 70;
        int rc = 0;
        if (!out || !len || len > UINT32_MAX) rc = 70;
        else if (len == 1 && out[0] == 0xee) rc = 65;
        else {
            for (int i = 0; i < 4; ++i) h[i] = (uint8_t)(len >> (8*i));
            if (fwrite(h, 1, 4, stdout) != 4 || fwrite(out, 1, len, stdout) != len || fflush(stdout)) rc = 74;
        }
        marmot_free(out, len);
        if (rc) return rc;
    }
}
int main(int argc, char **argv) {
    // The host CLI handles broken stdout pipes as an I/O exit. No library signal changes.
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) return 70;
    if (argc == 2 && !strcmp(argv[1], "--version"))
        return puts("marmot-spec-oracle 1.0.0 wire-v1") < 0 || fflush(stdout) ? 74 : 0;
    if (argc != 2 || strcmp(argv[1], "--wire-v1")) {
        int help = argc == 2 && !strcmp(argv[1], "--help");
        if (fprintf(help ? stdout : stderr, "usage: marmot-spec-oracle --wire-v1 | --version | --help\n") < 0 || fflush(NULL)) return 74;
        return help ? 0 : 64;
    }
    int rc = run();
    if (rc) fprintf(stderr, "marmot-spec-oracle: %s\n", rc == 65 ? "invalid wire-v1 frame" : rc == 74 ? "stream I/O" : "runtime error");
    return rc;
}
