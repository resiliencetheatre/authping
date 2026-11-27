CC ?= cc
PKG_CONFIG ?= pkg-config
CFLAGS ?= -O2 -g
CPPFLAGS += -Isrc $(shell $(PKG_CONFIG) --cflags libsodium libcrypto)
CFLAGS += -std=c11 -Wall -Wextra -Wpedantic
LDLIBS += $(shell $(PKG_CONFIG) --libs libsodium libcrypto) -lm
CORE = src/protocol.c src/keys.c src/p256.c src/p256_keys.c
.PHONY: all test sanitize wireshark clean
all: authping
authping: src/main.c $(CORE) src/mdpx.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ src/main.c $(CORE) $(LDLIBS)
tests/test_protocol: tests/test_protocol.c $(CORE) src/mdpx.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_protocol.c $(CORE) $(LDLIBS)
tests/test_p256: tests/test_p256.c $(CORE) src/mdpx.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_p256.c $(CORE) $(LDLIBS)
test: authping tests/test_protocol tests/test_p256
	./tests/test_protocol
	python3 tests/verify_v2.py
	python3 tests/integration.py
sanitize:
	$(MAKE) clean
	$(MAKE) CFLAGS='-O1 -g -std=c11 -Wall -Wextra -Wpedantic -fsanitize=address,undefined -fno-omit-frame-pointer -fno-pie' LDFLAGS='-fsanitize=address,undefined -no-pie' test
wireshark:
	$(MAKE) -C wireshark
clean:
	rm -f authping tests/test_protocol tests/test_p256 wireshark/mdpx.so
