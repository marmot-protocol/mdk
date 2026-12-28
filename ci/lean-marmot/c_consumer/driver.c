#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern int run_cases(uint64_t count, uint64_t seed);
int main(int argc, char **argv) {
    if (argc != 1 && argc != 3) return 2;
    int rc = run_cases(argc==3?strtoull(argv[1],0,0):0,argc==3?strtoull(argv[2],0,0):0);
    FILE *f = fopen("/proc/self/status","r");
    char line[256];
    if (!f) return 3;
    while (fgets(line,sizeof line,f)) {
        if (!strncmp(line,"VmHWM:",6)) { fputs(line,stderr); fclose(f); return rc; }
    }
    return 4;
}
