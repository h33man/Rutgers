/* M10 benchmark variant of xdp_prog_kern_05.c: the key map holds up to
 * 2^20 prefixes instead of 1000. Everything else is identical. */
#define LIHA_KEY_MAP_MAX 1048576
#include "xdp_prog_kern_05.c"
