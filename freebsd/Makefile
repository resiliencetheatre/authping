# Works with FreeBSD make and GNU make. No pkg-config or Wireshark required.
CC ?= cc
CFLAGS ?= -O2 -g
CPPFLAGS += -Isrc -I/usr/local/include
CFLAGS += -std=c11 -Wall -Wextra -Wpedantic
LDFLAGS += -L/usr/local/lib
LDLIBS ?= -lsodium -lcrypto -lm
CORE = src/protocol.c src/keys.c src/p256.c src/p256_keys.c
all: authping
authping: src/main.c src/icmp.h src/mdpx.h $(CORE)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ src/main.c $(CORE) $(LDLIBS)
tests/test_protocol: tests/test_protocol.c src/mdpx.h $(CORE)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_protocol.c $(CORE) $(LDLIBS)
tests/test_icmp: tests/test_icmp.c src/icmp.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_icmp.c
tests/test_p256: tests/test_p256.c $(CORE) src/mdpx.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_p256.c $(CORE) $(LDLIBS)
test: authping tests/test_protocol tests/test_p256 tests/test_icmp
	./tests/test_protocol
	./tests/test_p256
	./tests/test_icmp
	./authping --help
# Run explicitly as root on the VM; failure is not silently skipped.
test-live: authping
	sh tests/live.sh
clean:
	rm -f authping tests/test_protocol tests/test_p256 tests/test_icmp
.PHONY: all test test-live clean
