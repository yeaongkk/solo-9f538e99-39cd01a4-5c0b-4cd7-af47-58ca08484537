CC      ?= gcc
ifeq ($(origin CC),default)
CC = gcc
endif

OUT     ?= build
CFLAGS  ?= -O2 -g -Wall -Wextra -fPIC -fvisibility=hidden
LDFLAGS ?= -shared -Wl,--version-script=lib/lvdt.map -Wl,-z,relro -Wl,-z,now

LIB    := $(OUT)/liblvdt.so
WORKER := $(OUT)/lvdt_worker

all: $(LIB) $(WORKER)

$(LIB): lib/lvdt.c lib/lvdt.h lib/lvdt.map
	mkdir -p $(OUT)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ lib/lvdt.c

$(WORKER): bench/lvdt_worker.c
	mkdir -p $(OUT)
	$(CC) -O1 -g -Wall -Wextra -o $@ bench/lvdt_worker.c -ldl

check: all
	python3 -I tests/acceptance.py

clean:
	rm -rf $(OUT)

.PHONY: all check clean
