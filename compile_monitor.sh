#!/bin/sh
# compile_monitor.sh — compile slow_monitor and install it to /usr/local/bin
#
# Usage:  sh compile_monitor.sh
#
# Requires either GNUstep (OpenBSD / Linux) or Apple's clang (macOS).
# On OpenBSD, install GNUstep first:
#   doas pkg_add gnustep-base

set -e

BINARY=slow_monitor
SOURCE=monitor.m
DESTDIR=/usr/local/bin

# ---------------------------------------------------------------------------
# Detect toolchain
# ---------------------------------------------------------------------------
if command -v gnustep-config > /dev/null 2>&1; then
    echo "==> Using GNUstep toolchain"
    OBJC_FLAGS=$(gnustep-config --objc-flags)
    BASE_LIBS=$(gnustep-config --base-libs)
    # shellcheck disable=SC2086
    clang $OBJC_FLAGS $BASE_LIBS -o "$BINARY" "$SOURCE"
elif [ "$(uname -s)" = "Darwin" ]; then
    echo "==> Using Apple clang (macOS)"
    # Note: pledge/unveil are not available on macOS; the code is
    # intended for OpenBSD.  This path is provided for syntax-checking only.
    clang -framework Foundation -o "$BINARY" "$SOURCE"
else
    echo "ERROR: Neither gnustep-config nor Apple clang found." >&2
    echo "       Install GNUstep:  doas pkg_add gnustep-base" >&2
    exit 1
fi

# ---------------------------------------------------------------------------
# Install
# ---------------------------------------------------------------------------
echo "==> Compiled successfully: $BINARY"
doas mv "$BINARY" "$DESTDIR/$BINARY"
doas chmod 700 "$DESTDIR/$BINARY"
doas chown root:wheel "$DESTDIR/$BINARY"
echo "==> Installed: $DESTDIR/$BINARY (mode 700, owner root:wheel)"
