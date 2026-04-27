# Makefile — build slow_monitor with GNUstep
#
# Targets:
#   all      – compile slow_monitor (default)
#   install  – install to DESTDIR (requires root / doas)
#   clean    – remove build artifacts

BINARY  = slow_monitor
SOURCE  = monitor.m
DESTDIR = /usr/local/bin

CC      = cc
CFLAGS  = -isystem /usr/local/include \
          -I/usr/local/include/GNUstep \
          -fobjc-runtime=gnustep-2.0 \
          -fblocks
LDFLAGS = -L/usr/local/lib \
          -lgnustep-base -lobjc2 -lpthread

.PHONY: all install clean

all: $(BINARY)

$(BINARY): $(SOURCE)
	$(CC) $(CFLAGS) -o $(BINARY) $(SOURCE) $(LDFLAGS)

install: $(BINARY)
	doas install -o root -g wheel -m 700 $(BINARY) $(DESTDIR)/$(BINARY)
	@echo "Installed $(DESTDIR)/$(BINARY)"

clean:
	rm -f $(BINARY)
