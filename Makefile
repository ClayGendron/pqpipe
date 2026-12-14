# pqpipe - TLS 1.3 client with X25519MLKEM768
#
#   make              pqpipe (size-optimised, LTO) and libpqpipe.a (no LTO)
#   make help         this text
#   make test         offline tests (KATs, unit, CLI, examples, docs, local
#                     OpenSSL and Python servers, X.509 matrix)
#   make test-net     online tests (api.anthropic.com, example.com, Let's
#                     Encrypt test sites)
#   make size         print the binary size; fail above 131072 bytes
#   make warn         strict C89 warning check of pqpipe's own sources
#   make anchors      regenerate src/anchors_data.h from anchors/*.pem
#   make fuzz         build the fuzz targets (ASan + UBSan + coverage)
#   make fuzz-run     smoke-run, then run each target for FUZZ_TIME seconds
#   make install      copy pqpipe, libpqpipe.a, pqpipe.h and the licenses
#                     under DESTDIR/PREFIX
#   make uninstall    remove what make install copied
#   make clean        remove build/, pqpipe and libpqpipe.a
#
# Variables: CC, CFLAGS, LDFLAGS, AR, RANLIB, PYTHON, ARCHFLAGS (e.g.
# "-arch x86_64 -mmacosx-version-min=10.13"), LTO=0, IPV6=1 (getaddrinfo
# instead of gethostbyname), TINY=1 (omit stack protector / CET /
# __DATA_CONST for smallest retro builds), PREFIX (default /usr/local),
# DESTDIR, FUZZ_CC (default: probed by fuzz/cc.sh), FUZZ_TIME (default 60).
# Environment for the tests: OPENSSL, REQUIRE_ALL=1, HANG_MARGIN.
#
# GNU make 3.81+ (what macOS ships).

CC        ?= cc
AR        ?= ar
RANLIB    ?= ranlib
PYTHON    ?= python3
FUZZ_TIME ?= 60
SIZE_MAX  := 131072
LTO       ?= 1
IPV6      ?= 0
TINY      ?= 0
PREFIX    ?= /usr/local

B         := build
UNAME_S   := $(shell uname -s)

# Try a compiler flag; keep it if the compiler accepts it.
cc-option = $(shell if $(CC) $(ARCHFLAGS) -Werror $(1) -c -x c /dev/null -o /dev/null >/dev/null 2>&1; then echo "$(1)"; fi)
comma     := ,
# Try a linker flag the same way (old Mac OS X linkers lack the newer ones).
ld-option = $(shell if echo 'int main(void){return 0;}' | $(CC) $(ARCHFLAGS) -x c - $(1) -o /dev/null >/dev/null 2>&1; then echo "$(1)"; fi)

# ------------------------------------------------------------------ #
# Sources                                                             #
# ------------------------------------------------------------------ #

LIB_SRCS  := src/tls.c src/x509.c src/anchors.c src/mlkem768.c
BEAR_SRCS := $(sort $(wildcard vendor/bearssl/src/*/*.c))
OWN_SRCS  := $(LIB_SRCS) src/main.c
HDRS      := src/pqpipe.h src/internal.h src/mlkem768.h src/anchors_data.h

INC       := -Isrc -isystem vendor/bearssl/inc -Ivendor/mlkem-native -Ivendor/mlkem-native/mlkem
BEAR_INC  := -Ivendor/bearssl/inc -Ivendor/bearssl/src

# ------------------------------------------------------------------ #
# Flags                                                               #
# ------------------------------------------------------------------ #

STD       := -std=gnu89
WARN      := -Wall -Wextra -pedantic
STRICT    := $(STD) -pedantic -Wall -Wextra -Werror

# Release optimisation: small code, with memory-safety hardening enabled by
# default (TINY=1 drops mitigations for retro / minimal-footprint builds).
OPT_BASE  := $(call cc-option,-Oz)
ifeq ($(OPT_BASE),)
OPT_BASE  := -Os
endif
OPT_BASE  += -ffunction-sections -fdata-sections

ifeq ($(TINY),1)
OPT_BASE  += -fomit-frame-pointer
OPT_BASE  += $(call cc-option,-fno-asynchronous-unwind-tables)
OPT_BASE  += $(call cc-option,-fno-unwind-tables)
OPT_BASE  += $(call cc-option,-fno-stack-protector)
OPT_BASE  += $(call cc-option,-fcf-protection=none)
else
OPT_SSP   := $(call cc-option,-fstack-protector-strong)
ifeq ($(OPT_SSP),)
OPT_SSP   := $(call cc-option,-fstack-protector)
endif
OPT_BASE  += $(OPT_SSP)
ifneq ($(UNAME_S),Darwin)
ifneq ($(call cc-option,-O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2),)
OPT_BASE  += -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2
endif
endif
endif

ifeq ($(LTO),1)
OPT_LTO   := $(call cc-option,-flto)
endif

ifeq ($(UNAME_S),Darwin)
LD_GC     := $(call ld-option,-Wl$(comma)-dead_strip) \
             $(call ld-option,-Wl$(comma)-exported_symbol$(comma)_main) \
             $(call ld-option,-Wl$(comma)-no_function_starts)
ifeq ($(TINY),1)
LD_GC     += $(call ld-option,-Wl$(comma)-no_data_const)
endif
# LLVM options for link-time code generation, each tried with -flto so the
# linker's LTO plugin sees it (older plugins lack the outliner option).
ifneq ($(OPT_LTO),)
ifneq ($(call ld-option,-flto -Wl$(comma)-mllvm$(comma)-enable-machine-outliner=always),)
LD_GC     += -Wl,-mllvm,-enable-machine-outliner=always
endif
ifneq ($(call ld-option,-flto -Wl$(comma)-mllvm$(comma)-tail-merge-size=1),)
LD_GC     += -Wl,-mllvm,-tail-merge-size=1
endif
endif
else
LD_GC     := $(call ld-option,-Wl$(comma)--gc-sections) $(call ld-option,-s)
ifneq ($(TINY),1)
LD_GC     += $(call ld-option,-Wl$(comma)-z$(comma)relro) \
             $(call ld-option,-Wl$(comma)-z$(comma)now) \
             $(call ld-option,-Wl$(comma)-z$(comma)noexecstack)
endif
endif

ifeq ($(IPV6),1)
DEFS      := -DPQPIPE_HAVE_GETADDRINFO
endif

ALL_CFLAGS  = $(ARCHFLAGS) $(STD) $(DEFS) $(CFLAGS)

# The fuzz build (null cipher, ignored verification) and the test hooks
# must never reach pqpipe or libpqpipe.a.
GUARD_FLAGS := $(CFLAGS) $(ARCHFLAGS) $(DEFS) $(CPPFLAGS) $(CC)
ifneq ($(findstring PQPIPE_FUZZ,$(GUARD_FLAGS))$(findstring PQPIPE_TEST_HOOK,$(GUARD_FLAGS)),)
$(error PQPIPE_FUZZ / PQPIPE_TEST_HOOK are for the fuzz and test targets only)
endif

# ------------------------------------------------------------------ #
# Release binary (LTO objects) and library (plain objects)            #
# ------------------------------------------------------------------ #

BIN_OBJS  := $(patsubst src/%.c,$(B)/bin/%.o,$(OWN_SRCS)) \
             $(patsubst vendor/bearssl/src/%.c,$(B)/bin/bearssl/%.o,$(BEAR_SRCS))
LIB_OBJS  := $(patsubst src/%.c,$(B)/lib/%.o,$(LIB_SRCS)) \
             $(patsubst vendor/bearssl/src/%.c,$(B)/lib/bearssl/%.o,$(BEAR_SRCS))

.PHONY: all help test test-net size warn anchors fuzz fuzz-run install uninstall clean FORCE

all: pqpipe libpqpipe.a

help:
	@sed -n '3,/^# GNU make/s/^# \{0,1\}//p' Makefile

pqpipe: $(BIN_OBJS)
	$(CC) $(ARCHFLAGS) $(OPT_BASE) $(OPT_LTO) -o $@ $(BIN_OBJS) $(LD_GC) $(LDFLAGS)

libpqpipe.a: $(LIB_OBJS)
	rm -f $@
	$(AR) rc $@ $(LIB_OBJS)
	$(RANLIB) $@

$(B)/bin/mlkem768.o: src/mlkem768.c $(HDRS)
	@mkdir -p $(dir $@)
	$(CC) $(ALL_CFLAGS) $(WARN) -Wno-long-long $(OPT_BASE) $(OPT_LTO) $(INC) -c $< -o $@

$(B)/bin/%.o: src/%.c $(HDRS)
	@mkdir -p $(dir $@)
	$(CC) $(ALL_CFLAGS) $(WARN) $(OPT_BASE) $(OPT_LTO) $(INC) -c $< -o $@

$(B)/bin/bearssl/%.o: vendor/bearssl/src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(ALL_CFLAGS) -w $(OPT_BASE) $(OPT_LTO) $(BEAR_INC) -c $< -o $@

$(B)/lib/mlkem768.o: src/mlkem768.c $(HDRS)
	@mkdir -p $(dir $@)
	$(CC) $(ALL_CFLAGS) $(WARN) -Wno-long-long $(OPT_BASE) $(INC) -c $< -o $@

$(B)/lib/%.o: src/%.c $(HDRS)
	@mkdir -p $(dir $@)
	$(CC) $(ALL_CFLAGS) $(WARN) $(OPT_BASE) $(INC) -c $< -o $@

$(B)/lib/bearssl/%.o: vendor/bearssl/src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(ALL_CFLAGS) -w $(OPT_BASE) $(BEAR_INC) -c $< -o $@

size: pqpipe
	@n=$$(wc -c < pqpipe | tr -d ' '); \
	echo "pqpipe: $$n bytes (limit $(SIZE_MAX))"; \
	if [ $$n -gt $(SIZE_MAX) ]; then echo "pqpipe is over $(SIZE_MAX) bytes" >&2; exit 1; fi

# Regenerate the embedded trust anchors from anchors/*.pem.
anchors:
	$(PYTHON) scripts/gen_anchors.py anchors/*.pem > src/anchors_data.h

# Strict check of our own files (mlkem768.c: vendored Keccak uses ULL constants).
warn:
	@for f in $(filter-out src/mlkem768.c,$(OWN_SRCS)); do \
	  echo "  $(CC) $(STRICT) $$f"; \
	  $(CC) $(ARCHFLAGS) $(STRICT) $(DEFS) $(INC) -fsyntax-only $$f || exit 1; \
	done
	@echo "  $(CC) $(STRICT) -Wno-long-long src/mlkem768.c"
	@$(CC) $(ARCHFLAGS) $(STRICT) -Wno-long-long $(INC) -fsyntax-only src/mlkem768.c

# ------------------------------------------------------------------ #
# Tests                                                               #
# ------------------------------------------------------------------ #

T         := $(B)/test
TEST_SRCS := $(LIB_SRCS) $(BEAR_SRCS)
TEST_FLAGS = $(ARCHFLAGS) $(STD) -O1 -g -w $(INC) -Ivendor/bearssl/src

$(T)/kat: tests/kat.c src/mlkem768.c src/mlkem768.h
	@mkdir -p $(T)
	$(CC) $(TEST_FLAGS) -Ivendor/mlkem-native/test/test_vectors -o $@ tests/kat.c src/mlkem768.c

# Upstream KAT generator, full API, unmodified; its output hash is in META.yml.
$(T)/gen_kat: vendor/mlkem-native/test/src/gen_KAT.c
	@mkdir -p $(T)
	$(CC) $(ARCHFLAGS) $(STD) -O2 -w -Ivendor/mlkem-native/mlkem \
	  -DMLK_CONFIG_PARAMETER_SET=768 -DMLK_CONFIG_NO_RANDOMIZED_API \
	  -o $@ $< vendor/mlkem-native/mlkem/mlkem_native.c

$(T)/tlsprobe: tests/tlsprobe.c $(TEST_SRCS) $(HDRS)
	@mkdir -p $(T)
	$(CC) $(TEST_FLAGS) -DPQPIPE_TEST_HOOK -o $@ tests/tlsprobe.c $(TEST_SRCS)

$(T)/unit: tests/unit.c $(TEST_SRCS) $(HDRS)
	@mkdir -p $(T)
	$(CC) $(TEST_FLAGS) -o $@ tests/unit.c $(TEST_SRCS)

# The library from outside: public header only, strict C89, no include path.
$(T)/libcheck: tests/libcheck.c src/pqpipe.h libpqpipe.a
	@mkdir -p $(T)
	$(CC) $(ARCHFLAGS) -std=c89 -pedantic -Wall -Wextra -Werror -o $@ tests/libcheck.c libpqpipe.a

# The examples, built as their users would: strict, public header only.
EX_FLAGS   = $(ARCHFLAGS) $(STD) -pedantic -Wall -Wextra -Werror

$(T)/fetch: examples/fetch.c src/pqpipe.h libpqpipe.a
	@mkdir -p $(T)
	$(CC) $(EX_FLAGS) -Isrc -o $@ examples/fetch.c libpqpipe.a

$(T)/spawn: examples/spawn.c
	@mkdir -p $(T)
	$(CC) $(EX_FLAGS) -o $@ examples/spawn.c

test: all warn $(T)/kat $(T)/gen_kat $(T)/tlsprobe $(T)/unit $(T)/libcheck \
      $(T)/fetch $(T)/spawn
	@sh tests/run.sh

test-net: pqpipe $(T)/tlsprobe $(T)/fetch $(T)/spawn
	@sh tests/net.sh

# ------------------------------------------------------------------ #
# Fuzzing (portable driver: works with GCC and Apple clang)           #
# ------------------------------------------------------------------ #

F         := $(B)/fuzz

# Fuzzing compiler: the first one whose sanitizer runtime starts (fuzz/cc.sh
# tries Homebrew GCC newest first, then $(CC)). GCC 15's and Apple clang
# 17's ASan runtimes hang before main() on macOS 26. FUZZ_CC=... skips the
# probe. Only evaluated when a fuzz goal is on the command line.
ifneq ($(filter fuzz fuzz-run,$(MAKECMDGOALS)),)
ifeq ($(origin FUZZ_CC),undefined)
FUZZ_CC := $(shell sh fuzz/cc.sh $(CC))
ifeq ($(FUZZ_CC),)
$(error no compiler with a working ASan + UBSan runtime (see above); set FUZZ_CC)
endif
endif
endif
FUZZ_CC   ?= $(CC)

FUZZ_SAN  := -fsanitize=address,undefined -fno-sanitize-recover=undefined -g -O1
FUZZ_COV  := -fsanitize-coverage=trace-pc
FUZZ_FLAGS = $(FUZZ_SAN) $(STD) -w $(INC) -Ivendor/bearssl/src
FUZZ_LIB  := $(LIB_SRCS) $(BEAR_SRCS)
FUZZ_DRV  := fuzz/driver.c fuzz/common.c

fuzz: $(F)/fuzz_pq $(F)/fuzz_pq_real $(F)/fuzz_x509b

# Rebuild the fuzz targets when the fuzzing compiler changes.
$(F)/cc: FORCE
	@mkdir -p $(F)
	@echo '$(FUZZ_CC)' | cmp -s - $@ || echo '$(FUZZ_CC)' > $@

# fuzz_pq: null cipher, fixed randomness, verification failures ignored
$(F)/fuzz_pq: fuzz/fuzz_tls.c $(FUZZ_LIB) $(FUZZ_DRV) fuzz/fuzz.h $(HDRS) $(F)/cc
	@mkdir -p $(F)
	$(FUZZ_CC) $(FUZZ_FLAGS) -c fuzz/driver.c -o $(F)/driver.o
	$(FUZZ_CC) $(FUZZ_FLAGS) -c fuzz/common.c -o $(F)/common.o
	$(FUZZ_CC) $(FUZZ_FLAGS) $(FUZZ_COV) -DPQPIPE_FUZZ -o $@ fuzz/fuzz_tls.c $(FUZZ_LIB) $(F)/driver.o $(F)/common.o

# fuzz_pq_real: the release code paths (real crypto)
$(F)/fuzz_pq_real: fuzz/fuzz_tls.c $(FUZZ_LIB) $(FUZZ_DRV) fuzz/fuzz.h $(HDRS) $(F)/fuzz_pq
	$(FUZZ_CC) $(FUZZ_FLAGS) $(FUZZ_COV) -o $@ fuzz/fuzz_tls.c $(FUZZ_LIB) $(F)/driver.o $(F)/common.o

# fuzz_x509b: certificate chains and anchor parsing
$(F)/fuzz_x509b: fuzz/fuzz_x509.c $(FUZZ_LIB) $(FUZZ_DRV) fuzz/fuzz.h $(HDRS) $(F)/fuzz_pq
	$(FUZZ_CC) $(FUZZ_FLAGS) $(FUZZ_COV) -o $@ fuzz/fuzz_x509.c $(FUZZ_LIB) $(F)/driver.o $(F)/common.o

fuzz-run: fuzz
	@sh fuzz/run.sh $(FUZZ_TIME)

# mkdir/cp/chmod rather than install(1): same behaviour on Mac OS X 10.0.
# The binary and the library contain BearSSL and mlkem-native, so their
# licenses go along (share/doc/pqpipe).
DOC       := $(DESTDIR)$(PREFIX)/share/doc/pqpipe

install: all
	mkdir -p $(DESTDIR)$(PREFIX)/bin $(DESTDIR)$(PREFIX)/lib $(DESTDIR)$(PREFIX)/include $(DOC)
	cp pqpipe $(DESTDIR)$(PREFIX)/bin/pqpipe
	chmod 755 $(DESTDIR)$(PREFIX)/bin/pqpipe
	cp libpqpipe.a $(DESTDIR)$(PREFIX)/lib/libpqpipe.a
	chmod 644 $(DESTDIR)$(PREFIX)/lib/libpqpipe.a
	cp src/pqpipe.h $(DESTDIR)$(PREFIX)/include/pqpipe.h
	chmod 644 $(DESTDIR)$(PREFIX)/include/pqpipe.h
	cp LICENSE $(DOC)/LICENSE
	cp vendor/bearssl/LICENSE.txt $(DOC)/LICENSE.BearSSL
	cp vendor/mlkem-native/LICENSE $(DOC)/LICENSE.mlkem-native
	chmod 644 $(DOC)/LICENSE $(DOC)/LICENSE.BearSSL $(DOC)/LICENSE.mlkem-native

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/pqpipe $(DESTDIR)$(PREFIX)/lib/libpqpipe.a $(DESTDIR)$(PREFIX)/include/pqpipe.h
	rm -f $(DOC)/LICENSE $(DOC)/LICENSE.BearSSL $(DOC)/LICENSE.mlkem-native
	rmdir $(DOC) 2>/dev/null || true

clean:
	rm -rf $(B) pqpipe libpqpipe.a pqpipe.dSYM
