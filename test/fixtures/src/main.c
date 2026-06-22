#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

void greet(const char *name) {
    char buf[32];
    strcpy(buf, name);
    sprintf(buf, "hello %s", name);
    printf(buf);
}

int read_input(void) {
    char line[64];
    gets(line);
    return 0;
}

void gen_key(unsigned char *key) {
    srand(time(NULL));
    for (int i = 0; i < 16; i++) key[i] = rand() & 0xff;
}

void run(const char *cmd) {
    char full[128];
    sprintf(full, "convert %s out.png", cmd);
    system(full);
}
