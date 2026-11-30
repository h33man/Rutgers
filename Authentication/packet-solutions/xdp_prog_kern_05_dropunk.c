/* M3 benchmark variant of xdp_prog_kern_05.c: a packet carrying the LiHA option
 * from a source with no key is dropped (XDP_DROP) instead of passed. */
#define LIHA_DROP_UNKNOWN
#include "xdp_prog_kern_05.c"
