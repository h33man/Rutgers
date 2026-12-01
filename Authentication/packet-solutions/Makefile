# SPDX-License-Identifier: (GPL-2.0 OR BSD-2-Clause)
#EXTRA_CFLAGS += -DBPF_DEBUG
CFLAGS += -DBPF_F_XDP_HAS_FRAGS
LDFLAGS += -L/usr/lib/x86_64-linux-gnu/
LDLIBS  += -lcurl -lcjson

XDP_TARGETS  := tc_prog_kern_02 xdp_prog_kern_05 xdp_prog_kern_05_count xdp_prog_kern_05_dropunk xdp_prog_kern_05_big  xdp_sign_kern
USER_TARGETS := xdp_prog_user xdp_bpf_user xdp_use_kfunc xdp_loader

COMMON_DIR := ../common

COPY_LOADER := xdp-loader
COPY_STATS  := xdp_stats
EXTRA_DEPS  := $(COMMON_DIR)/parsing_helpers.h sha256.h helpers.h xdp_prog_kern_05.c

COMMON_OBJS := $(COMMON_DIR)/common_user_bpf_xdp.o
include $(COMMON_DIR)/common.mk
