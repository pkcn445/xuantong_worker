/*
 * Minimal reference BOF used by the loader tests.
 *
 * Build in the http_bind_worker image (mingw-w64 is installed there):
 *   x86_64-w64-mingw32-gcc -c -O2 -fno-stack-protector \
 *     -fno-asynchronous-unwind-tables -fno-unwind-tables \
 *     -mno-stack-arg-probe sample_bof.c -o sample_bof.o
 *
 * sample_bof.o in this directory is a deterministic minimal COFF produced by
 * gen_sample.go so tests do not depend on a cross compiler being installed.
 */
typedef struct {
    char *original;
    char *buffer;
    int size;
    int length;
} datap;

__declspec(dllimport) void BeaconDataParse(datap *parser, char *buffer, int size);
__declspec(dllimport) char *BeaconDataExtract(datap *parser, int *size);
__declspec(dllimport) void BeaconPrintf(int type, char *fmt, ...);

void go(char *args, int len) {
    datap parser;
    int size = 0;
    char *who;
    BeaconDataParse(&parser, args, len);
    who = BeaconDataExtract(&parser, &size);
    BeaconPrintf(0, "hello %s\n", who);
}
