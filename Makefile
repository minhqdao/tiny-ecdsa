CC     ?= cc
AR     ?= ar
CFLAGS ?= -std=c99 -Wall -Wextra -Wpedantic -O2
override CPPFLAGS += -Iinclude -Isrc -MMD -MP

SRC := src/bigint.c src/modular.c src/curve.c src/curves/p256.c src/ec.c \
       src/ecdsa.c src/sha256.c src/hmac.c src/rfc6979.c src/util.c src/tecdsa.c

# `make NO_OS_RNG=1` leaves out all platform-specific code (run `make clean` first).
ifdef NO_OS_RNG
override CPPFLAGS += -DTECDSA_NO_OS_RNG
EXAMPLES :=
else
SRC      += src/rng.c
EXAMPLES := examples/sign_verify
endif

OBJ   := $(SRC:.c=.o)
TESTS := tests/test_bigint tests/test_modular tests/test_curve tests/test_ec \
         tests/test_ecdsa tests/test_hash tests/test_api

.PHONY: all test clean timing
.SECONDARY:

all: libtecdsa.a $(EXAMPLES)

libtecdsa.a: $(OBJ)
	$(AR) rcs $@ $^

examples/sign_verify: examples/sign_verify.o libtecdsa.a
	$(CC) $(LDFLAGS) -o $@ $< libtecdsa.a

bench/timing: bench/timing.o libtecdsa.a
	$(CC) $(LDFLAGS) -o $@ $< libtecdsa.a

timing: bench/timing
	./bench/timing

tests/%: tests/%.o libtecdsa.a
	$(CC) $(LDFLAGS) -o $@ $< libtecdsa.a

test: $(TESTS)
	@for t in $(TESTS); do ./$$t || exit 1; done

%.o: %.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

clean:
	rm -f src/*.[od] src/curves/*.[od] tests/*.[od] examples/*.[od] \
	      bench/*.[od] $(TESTS) examples/sign_verify bench/timing libtecdsa.a

-include $(wildcard src/*.d src/curves/*.d tests/*.d examples/*.d bench/*.d)
