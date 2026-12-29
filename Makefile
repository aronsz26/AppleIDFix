# host build (mac): unit tests + login-test
# ios build (armv7, iOS 6): tweak/build.sh

CC ?= clang
MBED = third_party/mbedtls
B = build/host
CFLAGS += -O2 -g -Wall -Wextra -Wno-unused-parameter -I$(MBED)/include -Ilib/gsa
LDLIBS = -framework CoreFoundation

# fetch before the wildcard below, else a fresh clone gets an empty list
$(shell test -f $(MBED)/include/mbedtls/build_info.h || third_party/fetch-mbedtls.sh >&2)
MBED_SRC = $(wildcard $(MBED)/library/*.c)
MBED_OBJ = $(patsubst $(MBED)/library/%.c,$(B)/mbedtls/%.o,$(MBED_SRC))
GSA_SRC = $(wildcard lib/gsa/*.c)
GSA_OBJ = $(patsubst lib/gsa/%.c,$(B)/gsa/%.o,$(GSA_SRC))

all: $(B)/test_gsa $(B)/login-test

$(MBED)/include/mbedtls/build_info.h:
	third_party/fetch-mbedtls.sh

$(B)/mbedtls/%.o: $(MBED)/library/%.c | $(MBED)/include/mbedtls/build_info.h
	@mkdir -p $(dir $@)
	@$(CC) -O2 -I$(MBED)/include -I$(MBED)/library -c $< -o $@

$(B)/libmbedtls.a: $(MBED_OBJ)
	@rm -f $@; ar rcs $@ $^

$(B)/gsa/%.o: lib/gsa/%.c lib/gsa/*.h | $(MBED)/include/mbedtls/build_info.h
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(B)/libgsa.a: $(GSA_OBJ)
	@rm -f $@; ar rcs $@ $^

$(B)/test_gsa: tests/test_gsa.c $(B)/libgsa.a $(B)/libmbedtls.a
	$(CC) $(CFLAGS) $^ $(LDLIBS) -o $@

$(B)/login-test: tools/login-test/login_test.c $(B)/libgsa.a $(B)/libmbedtls.a
	$(CC) $(CFLAGS) $^ $(LDLIBS) -o $@

$(B)/test_alerts: tests/test_alerts.m tweak/AIFCore.m tweak/AIFCore.h $(B)/libgsa.a $(B)/libmbedtls.a
	$(CC) $(CFLAGS) -fobjc-arc $< $(B)/libgsa.a $(B)/libmbedtls.a $(LDLIBS) -framework Foundation -o $@

test: $(B)/test_gsa $(B)/test_alerts
	$(B)/test_gsa
	$(B)/test_alerts 2>/dev/null

# loads apple's real files (no sign-in), needs internet
$(B)/test_gc: tests/test_gc.m tweak/AIFGameCenter.m tweak/AIFCore.h $(B)/libgsa.a $(B)/libmbedtls.a
	$(CC) $(CFLAGS) -Wno-deprecated-declarations -fobjc-arc $< $(B)/libgsa.a $(B)/libmbedtls.a $(LDLIBS) -framework Foundation -lz -o $@

gctest: $(B)/test_gc
	$(B)/test_gc

mocktest: $(B)/login-test
	python3 tests/run_mock.py $(B)/login-test

clean:
	rm -rf build

.PHONY: all test gctest mocktest clean
