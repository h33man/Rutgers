/* Verify-and-count benchmark variant of xdp_prog_kern_05.c:
 * verified packets are counted in verified_cnt and dropped in XDP. */
#define LIHA_VERIFY_AND_COUNT
#include "xdp_prog_kern_05.c"
