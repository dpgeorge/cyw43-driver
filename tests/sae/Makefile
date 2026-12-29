# Test the host SAE implementation against the IEEE Std 802.11-2020 Annex J.10 test vectors.
# Needs the mbedTLS source tree, by default from MicroPython's lib/mbedtls.

MBEDTLS_DIR ?= ../../../mbedtls

SRC += \
	main.c \
	src/cyw43_sae.c \

MBEDTLS_SRC = \
	bignum.c \
	bignum_core.c \
	constant_time.c \
	ecp.c \
	ecp_curves.c \
	md.c \
	platform_util.c \
	sha256.c \

MBEDTLS_CFLAGS = -m32 -std=c99 -O2 -I. -I$(MBEDTLS_DIR)/include -DMBEDTLS_CONFIG_FILE='"mbedtls_config_test.h"'

CFLAGS += -I$(MBEDTLS_DIR)/include -DMBEDTLS_CONFIG_FILE='"mbedtls_config_test.h"'

OBJ += $(addprefix $(BUILD)/mbedtls/,$(MBEDTLS_SRC:.c=.o))

include ../test_common.mk

$(BUILD)/mbedtls/%.o: $(MBEDTLS_DIR)/library/%.c
	$(CC) $(MBEDTLS_CFLAGS) -o $@ -c $<
