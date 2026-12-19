CC ?= cc
PKG_CONFIG ?= pkg-config
CPPFLAGS += -I../legacy/src $(shell $(PKG_CONFIG) --cflags glib-2.0 libgtop-2.0)
CFLAGS ?= -O2 -g
CFLAGS += -Wall -Wextra
LDLIBS += $(shell $(PKG_CONFIG) --libs glib-2.0 libgtop-2.0)

SOURCES = backend.c ../legacy/src/filter.c ../legacy/src/net.c \
	../legacy/src/process.c ../legacy/src/utils.c
HEADERS = $(wildcard ../legacy/src/*.h)

.PHONY: check clean
check: build/backend-test
	./build/backend-test

build/backend-test: $(SOURCES) $(HEADERS) Makefile
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SOURCES) $(LDFLAGS) $(LDLIBS) -o $@

clean:
	rm -f build/backend-test
