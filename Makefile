CC ?= gcc
CFLAGS ?= -O2

all: target/target_system surrogate/surrogate_system baseline/od_saf firmgoat/firmgoat_harness

target/target_system: target/target_system.c
	$(CC) $(CFLAGS) -o $@ $<

surrogate/surrogate_system: surrogate/surrogate_system.c
	$(CC) $(CFLAGS) -o $@ $< -lpthread

baseline/od_saf: baseline/od_saf.c
	$(CC) $(CFLAGS) -o $@ $<

firmgoat/firmgoat_harness: firmgoat/firmgoat_harness.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f target/target_system surrogate/surrogate_system baseline/od_saf firmgoat/firmgoat_harness

.PHONY: all clean
