CC     ?= cc
AR     ?= ar
PYTHON ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)
CFLAGS ?= -std=c99 -Wall -Wextra -Wpedantic -O2
override CPPFLAGS += -Iinclude -Isrc -MMD -MP

# MinGW needs bcrypt for BCryptGenRandom(); libraries go after the archive.
UNAME_S := $(shell uname -s)
ifneq (,$(filter Windows_NT,$(OS))$(findstring MINGW,$(UNAME_S))$(findstring MSYS,$(UNAME_S))$(findstring CYGWIN,$(UNAME_S)))
ifndef NO_OS_RNG
LDLIBS += -lbcrypt
endif
endif

# Apple's clang ships no libFuzzer; Homebrew's LLVM is keg-only, so ask brew.
# brew prints a path even for an uninstalled formula, so check it exists.
BREW_LLVM = $(shell brew --prefix llvm 2>/dev/null)
FUZZ_CC  ?= $(if $(wildcard $(BREW_LLVM)/bin/clang),$(BREW_LLVM)/bin/clang,clang)
FUZZ_SECONDS ?= 60
DUDECT_N     ?= 2000
# Without this, UBSan findings print and the run still exits 0.
FUZZ_FLAGS   := -std=c99 -g -O1 -fsanitize=fuzzer,address,undefined \
                -fno-sanitize-recover=all -fno-omit-frame-pointer
# Must stay lazy: NO_OS_RNG adds -DTECDSA_NO_OS_RNG further down.
FUZZ_CPPFLAGS = $(filter-out -MMD -MP,$(CPPFLAGS))
CT_CPPFLAGS = $(filter-out -MMD -MP,$(CPPFLAGS)) -DTECDSA_CTCHECK

SRC := src/bigint.c src/modular.c src/curve.c src/curves/p256.c \
       src/curves/secp256k1.c src/ec.c src/ecdsa.c src/sha256.c src/hmac.c \
       src/rfc6979.c src/util.c src/tecdsa.c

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
         tests/test_ecdsa tests/test_hash tests/test_api tests/test_secp256k1

.PHONY: all test clean timing ctcheck wycheproof interop dudect \
        fuzz fuzz-verify fuzz-sign fuzz-seed
.SECONDARY:

all: libtecdsa.a $(EXAMPLES)

libtecdsa.a: $(OBJ)
	$(AR) rcs $@ $^

examples/sign_verify: examples/sign_verify.o libtecdsa.a
	$(CC) $(LDFLAGS) -o $@ $< libtecdsa.a $(LDLIBS)

bench/timing: bench/timing.o libtecdsa.a
	$(CC) $(LDFLAGS) -o $@ $< libtecdsa.a $(LDLIBS)

timing: bench/timing
	./bench/timing

bench/dudect: bench/dudect.o libtecdsa.a
	$(CC) $(LDFLAGS) -o $@ $< libtecdsa.a $(LDLIBS) -lm

dudect: bench/dudect
	./bench/dudect sign $(DUDECT_N)
	./bench/dudect keygen $(DUDECT_N)

# Constant-time check under Valgrind (Linux). Compiles the library together
# with the check at every optimization level, so a compiler that turns our
# masks into branches gets caught.
ctcheck:
	@command -v valgrind >/dev/null || { echo "valgrind not found (Linux only)"; exit 1; }
	@for o in 0 1 2 3; do \
	  echo "== $(CC) -O$$o"; \
	  $(CC) $(CT_CPPFLAGS) $(CFLAGS) -std=c99 -g -O$$o -o tests/ctcheck tests/ctcheck.c $(SRC) $(LDLIBS) || exit 1; \
	  valgrind -q --error-exitcode=1 ./tests/ctcheck && echo "  clean" || exit 1; \
	done

fuzz/seed: fuzz/seed.c libtecdsa.a
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< libtecdsa.a $(LDLIBS)

# From source, not libtecdsa.a: coverage has to reach the library. No .d files,
# so the headers are listed by hand.
fuzz/fuzz_%: fuzz/fuzz_%.c $(SRC) \
              $(wildcard include/*.h src/*.h src/curves/*.h)
	$(FUZZ_CC) $(FUZZ_CPPFLAGS) $(FUZZ_FLAGS) -o $@ $< $(SRC) $(LDLIBS)

fuzz-seed: fuzz/seed
	@mkdir -p fuzz/corpus/verify fuzz/corpus/sign
	./fuzz/seed p256 fuzz/corpus/verify/valid-p256
	./fuzz/seed secp256k1 fuzz/corpus/verify/valid-secp256k1
	./fuzz/seed sign-p256 fuzz/corpus/sign/valid-p256
	./fuzz/seed sign-secp256k1 fuzz/corpus/sign/valid-secp256k1

fuzz: fuzz-verify fuzz-sign

fuzz-verify: fuzz/fuzz_verify fuzz-seed
	@mkdir -p fuzz/crashes
	./fuzz/fuzz_verify -max_total_time=$(FUZZ_SECONDS) -timeout=60 \
	                   -max_len=161 -artifact_prefix=fuzz/crashes/ \
	                   fuzz/corpus/verify

fuzz-sign: fuzz/fuzz_sign fuzz-seed
	@mkdir -p fuzz/crashes
	./fuzz/fuzz_sign -max_total_time=$(FUZZ_SECONDS) -timeout=60 \
	                 -max_len=73 -artifact_prefix=fuzz/crashes/ fuzz/corpus/sign

tests/%: tests/%.o libtecdsa.a
	$(CC) $(LDFLAGS) -o $@ $< libtecdsa.a $(LDLIBS)

test: $(TESTS)
	@for t in $(TESTS); do ./$$t || exit 1; done

wycheproof: tests/test_wycheproof
	./tests/test_wycheproof p256 tests/vectors/ecdsa_secp256r1_sha256_p1363.txt
	./tests/test_wycheproof secp256k1 tests/vectors/ecdsa_secp256k1_sha256_p1363.txt

interop: tests/interop
	$(PYTHON) tests/interop.py ./tests/interop p256
	$(PYTHON) tests/interop.py ./tests/interop secp256k1

%.o: %.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -c -o $@ $<

clean:
	rm -f src/*.[od] src/curves/*.[od] tests/*.[od] examples/*.[od] \
	      bench/*.[od] fuzz/*.[od] $(TESTS) examples/sign_verify bench/timing \
	      bench/dudect fuzz/fuzz_verify fuzz/fuzz_sign fuzz/seed tests/ctcheck \
	      tests/test_wycheproof tests/interop libtecdsa.a
	rm -rf fuzz/*.dSYM

-include $(wildcard src/*.d src/curves/*.d tests/*.d examples/*.d bench/*.d \
                   fuzz/*.d)
