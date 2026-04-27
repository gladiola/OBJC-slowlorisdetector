/*
 * monitor.m — Slowloris connection monitor
 *
 * Detects IP addresses that hold an unusual number of concurrent TCP
 * connections to the web ports (80 / 443) and automatically adds them
 * to the "slowloris_abuse" PF table so that pf(4) can block them.
 *
 * Platform: OpenBSD (uses pledge(2) and unveil(2)).
 * Build:    see Makefile or compile_monitor.sh
 * Install:  /usr/local/bin/slow_monitor  (mode 0700, owner root)
 *
 * Configuration (environment variables):
 *   SLOWLORIS_THRESHOLD  – connections-per-IP that triggers a block
 *                          (default: 20)
 *   SLOWLORIS_PORTS      – comma-separated list of ports to watch
 *                          (default: "80,443")
 */

#import <Foundation/Foundation.h>
#include <syslog.h>
#include <stdlib.h>
#include <unistd.h>

/* --------------------------------------------------------------------------
 * Constants / defaults
 * -------------------------------------------------------------------------- */

static const NSInteger kDefaultThreshold = 20;
static NSString * const kDefaultPorts    = @"80,443";
static NSString * const kAbuseTable      = @"slowloris_abuse";

/* --------------------------------------------------------------------------
 * Helper: run a shell command and return trimmed stdout, or nil on error.
 * -------------------------------------------------------------------------- */

static NSString *runCommand(NSString *cmd)
{
    NSTask  *task = [[NSTask alloc] init];
    NSPipe  *pipe = [NSPipe pipe];

    [task setLaunchPath:@"/bin/sh"];
    [task setArguments:@[@"-c", cmd]];
    [task setStandardOutput:pipe];
    [task setStandardError:[NSPipe pipe]]; /* discard stderr */

    @try {
        [task launch];
        [task waitUntilExit];
    } @catch (NSException *ex) {
        syslog(LOG_ERR, "runCommand launch error: %s — cmd: %s",
               [[ex reason] UTF8String], [cmd UTF8String]);
        return nil;
    }

    NSData   *data   = [[pipe fileHandleForReading] readDataToEndOfFile];
    NSString *output = [[NSString alloc] initWithData:data
                                             encoding:NSUTF8StringEncoding];
    return [output stringByTrimmingCharactersInSet:
            [NSCharacterSet whitespaceAndNewlineCharacterSet]];
}

/* --------------------------------------------------------------------------
 * Detection: return a dictionary mapping IP → connection-count for all IPs
 * that exceed the threshold on the monitored ports.
 * -------------------------------------------------------------------------- */

static NSDictionary<NSString *, NSNumber *> *
detectSuspiciousIPs(NSInteger threshold, NSString *ports)
{
    /*
     * Build an awk port-filter expression from the comma-separated port list
     * so we only count connections to our watched ports.
     *
     * netstat -ant produces lines like:
     *   tcp   0   0  *.80   192.168.1.1.54321  ESTABLISHED
     * Field $4 is the local address; field $5 is the remote address.
     * We match on $4 (local port) to find inbound connections.
     */
    NSMutableArray<NSString *> *awkConds = [NSMutableArray array];
    for (NSString *p in [ports componentsSeparatedByString:@","]) {
        NSString *trimmed = [p stringByTrimmingCharactersInSet:
                             [NSCharacterSet whitespaceCharacterSet]];
        if (trimmed.length == 0) continue;
        /* Reject any port value that is not purely numeric to prevent
         * shell metacharacter injection via the SLOWLORIS_PORTS env var. */
        NSCharacterSet *nonDigit =
            [[NSCharacterSet decimalDigitCharacterSet] invertedSet];
        if ([trimmed rangeOfCharacterFromSet:nonDigit].location != NSNotFound) {
            syslog(LOG_WARNING, "Ignoring non-numeric port value: %s",
                   [trimmed UTF8String]);
            continue;
        }
        /* Match either "*.PORT" or "addr.PORT" at the end of field $4 */
        [awkConds addObject:[NSString stringWithFormat:
                             @"$4 ~ /\\.%@$/", trimmed]];
    }

    if (awkConds.count == 0) {
        syslog(LOG_WARNING, "No valid ports configured; skipping detection.");
        return @{};
    }

    NSString *awkFilter = [awkConds componentsJoinedByString:@" || "];

    /*
     * Pipeline:
     *   netstat -ant
     *     | awk 'state==ESTABLISHED && local port matches'
     *     | extract remote host (strip port suffix)
     *     | sort | uniq -c | sort -rn
     */
    NSString *cmd = [NSString stringWithFormat:
        @"netstat -ant | awk '$6==\"ESTABLISHED\" && (%@) {print $5}'"
         " | sed 's/\\.[0-9]\\+$//' | sort | uniq -c | sort -rn",
        awkFilter];

    NSString *output = runCommand(cmd);
    if (output.length == 0) return @{};

    NSMutableDictionary<NSString *, NSNumber *> *result =
        [NSMutableDictionary dictionary];

    for (NSString *line in [output componentsSeparatedByString:@"\n"]) {
        NSString *trimmed = [line stringByTrimmingCharactersInSet:
                             [NSCharacterSet whitespaceCharacterSet]];
        if (trimmed.length == 0) continue;

        /* Each line: "  <count>  <ip>" */
        NSArray<NSString *> *parts =
            [trimmed componentsSeparatedByCharactersInSet:
             [NSCharacterSet whitespaceCharacterSet]];
        NSMutableArray<NSString *> *nonEmpty = [NSMutableArray array];
        for (NSString *p in parts) {
            if (p.length > 0) [nonEmpty addObject:p];
        }
        if (nonEmpty.count < 2) continue;

        NSInteger count = [nonEmpty[0] integerValue];
        NSString *ip    = nonEmpty[1];

        if (count >= threshold) {
            result[ip] = @(count);
        }
    }
    return result;
}

/* --------------------------------------------------------------------------
 * Blocking: add an IP to the PF abuse table.
 * -------------------------------------------------------------------------- */

static void blockIP(NSString *ip)
{
    NSString *cmd = [NSString stringWithFormat:
                     @"pfctl -t %@ -T add %@", kAbuseTable, ip];
    NSString *out = runCommand(cmd);
    syslog(LOG_NOTICE, "Blocked %s in PF table '%s': %s",
           [ip UTF8String],
           [kAbuseTable UTF8String],
           out ? [out UTF8String] : "(no output)");
}

/* --------------------------------------------------------------------------
 * Reporting: log the current contents of the PF abuse table.
 * -------------------------------------------------------------------------- */

static void logAbuseTable(void)
{
    NSString *cmd = [NSString stringWithFormat:
                     @"pfctl -t %@ -T show 2>/dev/null", kAbuseTable];
    NSString *out = runCommand(cmd);
    if (out.length > 0) {
        syslog(LOG_NOTICE, "PF abuse table '%s' contents: %s",
               [kAbuseTable UTF8String], [out UTF8String]);
    } else {
        syslog(LOG_NOTICE, "PF abuse table '%s' is empty.",
               [kAbuseTable UTF8String]);
    }
}

/* --------------------------------------------------------------------------
 * main
 * -------------------------------------------------------------------------- */

int main(int argc, const char * argv[])
{
    @autoreleasepool {

        /* --- 1. unveil: restrict filesystem access ----------------------- */
#define UNVEIL(path, perms)                          \
        do {                                         \
            if (unveil((path), (perms)) == -1) {     \
                perror("unveil " path);              \
                return 1;                            \
            }                                        \
        } while (0)

        UNVEIL("/bin/sh",          "x");
        UNVEIL("/usr/bin/netstat", "x");
        UNVEIL("/sbin/pfctl",      "x");
        UNVEIL("/usr/bin/awk",     "x");
        UNVEIL("/usr/bin/sed",     "x");
        UNVEIL("/usr/bin/sort",    "x");
        UNVEIL("/usr/bin/uniq",    "x");
        UNVEIL("/dev/null",        "rw");
        /* Finalize: no further unveil changes allowed */
        if (unveil(NULL, NULL) == -1) {
            perror("unveil finalize");
            return 1;
        }
#undef UNVEIL

        /* --- 2. pledge: restrict system calls ---------------------------- */
        /*
         * stdio  – basic I/O and memory allocation
         * proc   – fork/exec for NSTask
         * exec   – execve for child processes
         * rpath  – read paths (dynamic linker, GNUstep bundles, etc.)
         */
        if (pledge("stdio proc exec rpath", NULL) == -1) {
            perror("pledge");
            return 1;
        }

        /* --- 3. Configuration from environment --------------------------- */
        NSInteger threshold = kDefaultThreshold;
        const char *envThreshold = getenv("SLOWLORIS_THRESHOLD");
        if (envThreshold != NULL) {
            char *endptr = NULL;
            long val = strtol(envThreshold, &endptr, 10);
            /* Accept only if the entire string was consumed and value > 0 */
            if (endptr != envThreshold && *endptr == '\0' && val > 0) {
                threshold = (NSInteger)val;
            } else {
                syslog(LOG_WARNING,
                       "Invalid SLOWLORIS_THRESHOLD '%s'; using default %ld.",
                       envThreshold, (long)kDefaultThreshold);
            }
        }

        NSString *ports = kDefaultPorts;
        const char *envPorts = getenv("SLOWLORIS_PORTS");
        if (envPorts != NULL && strlen(envPorts) > 0) {
            ports = [NSString stringWithUTF8String:envPorts];
        }

        /* --- 4. Logging -------------------------------------------------- */
        openlog("SlowlorisMonitor", LOG_PID | LOG_NDELAY, LOG_DAEMON);
        syslog(LOG_NOTICE,
               "Starting — threshold=%ld connections, ports=%s",
               (long)threshold, [ports UTF8String]);

        /* --- 5. Detection and blocking ----------------------------------- */
        NSDictionary<NSString *, NSNumber *> *suspects =
            detectSuspiciousIPs(threshold, ports);

        if (suspects.count == 0) {
            syslog(LOG_NOTICE, "No suspicious IPs detected.");
        } else {
            for (NSString *ip in suspects) {
                NSInteger count = [suspects[ip] integerValue];
                syslog(LOG_WARNING,
                       "Suspicious IP %s has %ld connections — blocking.",
                       [ip UTF8String], (long)count);
                blockIP(ip);
            }
        }

        /* --- 6. Report current abuse-table state ------------------------- */
        logAbuseTable();

        closelog();
    }
    return 0;
}
