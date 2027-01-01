all:
	$(MAKE) -C plugin
	$(MAKE) -C app

clean:
	$(MAKE) -C app clean
	$(MAKE) -C plugin clean

test:
	cc -std=gnu11 -Wall -Wextra -Werror tests/test_shared.c -o /tmp/dns-guard-test && /tmp/dns-guard-test

.PHONY: all clean test
