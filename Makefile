# Makefile — build slow_monitor with GNUstep or Apple clang
#
# Targets:
#   all      – compile slow_monitor (default)
#   install  – install to DESTDIR (requires root / doas)
#   clean    – remove build artifacts

BINARY  = slow_monitor
SOURCE  = monitor.m
DESTDIR = /usr/local/bin

# ---------------------------------------------------------------------------
# Detect toolchain at make-time
# ---------------------------------------------------------------------------
GNUSTEP_CONFIG := $(shell command -v gnustep-config 2>/dev/null)

ifdef GNUSTEP_CONFIG
    OBJC_FLAGS := $(shell gnustep-config --objc-flags)
    BASE_LIBS  := $(shell gnustep-config --base-libs)
    CC         := clang
    CFLAGS     := $(OBJC_FLAGS)
    LDFLAGS    := $(BASE_LIBS)
else
    # macOS fallback (pledge/unveil not available; for syntax checking only)
    CC      := clang
    CFLAGS  := -Wall -Wextra -Wno-unused-parameter
    LDFLAGS := -framework Foundation
endif

# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------
.PHONY: all install clean

all: $(BINARY)

$(BINARY): $(SOURCE)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

install: $(BINARY)
	doas install -o root -g wheel -m 700 $(BINARY) $(DESTDIR)/$(BINARY)
	@echo "Installed $(DESTDIR)/$(BINARY)"

clean:
	rm -f $(BINARY)
