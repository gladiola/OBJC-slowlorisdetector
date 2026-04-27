# OBJC-slowlorisdetector

An **Objective-C** daemon for OpenBSD that detects and automatically blocks
[Slowloris](https://en.wikipedia.org/wiki/Slowloris_(computer_security))-style
HTTP denial-of-service attacks.

It works by inspecting active TCP connections with `netstat(1)` and, when a
single IP address exceeds a configurable threshold, adding that address to a
[pf(4)](https://man.openbsd.org/pf.4) table (`slowloris_abuse`) so that pf
can drop further packets from it.

---

## Files

| File | Description |
|---|---|
| `monitor.m` | Objective-C source – detection, blocking, and logging |
| `Makefile` | Build rules (GNUstep on OpenBSD; Apple clang on macOS for syntax checking) |
| `compile_monitor.sh` | Alternative shell-based compilation script |
| `crontab.example` | Ready-to-use crontab entry and setup instructions |

---

## Requirements

- **OpenBSD** (uses `pledge(2)` and `unveil(2)`)
- **GNUstep** base libraries: `doas pkg_add gnustep-base`
- **pf** enabled and a `slowloris_abuse` table declared in `pf.conf`

### pf.conf snippet

```
table <slowloris_abuse> persist
block in quick from <slowloris_abuse>
```

---

## Build and install

```sh
# Option A – Makefile
make
make install          # installs to /usr/local/bin/slow_monitor (root:wheel 700)

# Option B – shell script
sh compile_monitor.sh
```

---

## Configuration

The binary is configured via environment variables so that no privileged
config file is required:

| Variable | Default | Description |
|---|---|---|
| `SLOWLORIS_THRESHOLD` | `20` | Connections from one IP that trigger a block |
| `SLOWLORIS_PORTS` | `80,443` | Comma-separated list of local ports to watch |

---

## Dedicated service account

It is recommended to run the monitor as a dedicated, locked-down account:

```sh
doas useradd -s /sbin/nologin -d /var/empty \
             -c "Slowloris Monitor Account" _slowmonitor
```

Allow `_slowmonitor` to invoke `pfctl` without a password by adding to
`/etc/doas.conf`:

```
permit nopass _slowmonitor as root cmd /sbin/pfctl
```

---

## Crontab

See `crontab.example` for a ready-to-use entry.  The typical setup runs the
monitor every five minutes as `_slowmonitor`:

```
*/5  *  *  *  *  _slowmonitor  /usr/local/bin/slow_monitor
```

---

## Security hardening

The binary uses two OpenBSD-specific hardening primitives:

* **`unveil(2)`** – restricts filesystem access to exactly the paths that
  `netstat`, `pfctl`, `awk`, `sed`, `sort`, and `uniq` require.
* **`pledge(2)`** – restricts the set of permitted system calls to
  `stdio proc exec rpath` after startup, preventing a wide range of
  exploitation techniques.

---

## Improvements over original sample code

| Area | Change |
|---|---|
| Detection | Port-aware matching (`netstat` filtered by `SLOWLORIS_PORTS`) |
| Detection | Configurable threshold via `SLOWLORIS_THRESHOLD` |
| Blocking | Automatic `pfctl -T add` when threshold exceeded |
| Logging | Per-IP count and block decision logged to syslog |
| Error handling | `@try/@catch` around every `NSTask` launch |
| Hardening | `unveil` covers `sed` (needed by the detection pipeline) |
| Hardening | `unveil` return value checked; `LOG_NDELAY` added to `openlog` |
| Build | `Makefile` supports both GNUstep and macOS toolchains |
| Install | `install(1)` used for atomic, permission-correct installation |

---

## License

[BSD 2-Clause](LICENSE)
