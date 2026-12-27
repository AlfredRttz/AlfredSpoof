CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -Werror -std=c11
LDFLAGS ?=

SRCS = src/tls_craft.c src/packet_craft.c src/config.c src/flow_cache.c src/nfq.c src/main.c
TEST_SRCS = src/tls_craft.c src/packet_craft.c src/config.c src/flow_cache.c src/nfq.c tests/test_suite.c

all: alfredspoof

alfredspoof: $(SRCS)
	$(CC) $(CFLAGS) $(SRCS) $(LDFLAGS) -o $@

test: $(TEST_SRCS)
	$(CC) $(CFLAGS) $(TEST_SRCS) $(LDFLAGS) -o test_suite
	./test_suite
	rm -f test_suite

install: alfredspoof
	install -Dm755 alfredspoof $(DESTDIR)/usr/bin/alfredspoof
	install -Dm644 packaging/systemd/alfredspoof.service $(DESTDIR)/usr/lib/systemd/system/alfredspoof.service
	install -Dm644 packaging/arch/alfredspoof.conf $(DESTDIR)/etc/alfredspoof/alfredspoof.conf

clean:
	rm -f alfredspoof test_suite

.PHONY: all test install clean
