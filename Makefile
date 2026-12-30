CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -Werror -std=c11 -pthread
LDFLAGS ?= -pthread

SRCS = src/tls_craft.c src/packet_craft.c src/net_bypass.c src/config.c src/flow_cache.c src/nfq.c src/relay.c src/main.c
TEST_SRCS = src/tls_craft.c src/packet_craft.c src/net_bypass.c src/config.c src/flow_cache.c src/nfq.c src/relay.c tests/test_suite.c

all: alfredspoof

alfredspoof: $(SRCS)
	$(CC) $(CFLAGS) $(SRCS) $(LDFLAGS) -o $@

test: $(TEST_SRCS)
	$(CC) $(CFLAGS) $(TEST_SRCS) $(LDFLAGS) -o test_suite
	./test_suite
	rm -f test_suite

install: alfredspoof
	install -Dm755 alfredspoof $(DESTDIR)/usr/bin/alfredspoof
	ln -sf alfredspoof $(DESTDIR)/usr/bin/sni-spoofing-linux
	install -Dm644 packaging/systemd/alfredspoof.service $(DESTDIR)/usr/lib/systemd/system/alfredspoof.service
	install -Dm644 packaging/systemd/alfredspoof-relay.service $(DESTDIR)/usr/lib/systemd/system/alfredspoof-relay.service
	install -Dm644 packaging/arch/alfredspoof.conf $(DESTDIR)/etc/alfredspoof/alfredspoof.conf
	install -Dm644 packaging/arch/relay.conf $(DESTDIR)/etc/alfredspoof/relay.conf

clean:
	rm -f alfredspoof test_suite

.PHONY: all test install clean
