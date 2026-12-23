CC ?= gcc
CFLAGS ?= -std=c11 -Wall -Wextra -Werror -O2 -I.

TEST_SRCS = tests/test_proto.c bitchat_proto.c bitchat_kbd.c bitchat_utf8.c crypto/ed25519_compact.c crypto/noise_xx.c crypto/inflate_tiny.c
TEST_BIN = tests/test_proto

.PHONY: test clean

test: $(TEST_BIN)
	./$(TEST_BIN)

$(TEST_BIN): $(TEST_SRCS) bitchat_proto.h bitchat_kbd.h bitchat_utf8.h crypto/ed25519_compact.h
	$(CC) $(CFLAGS) -o $@ $(TEST_SRCS)

clean:
	rm -f $(TEST_BIN)
