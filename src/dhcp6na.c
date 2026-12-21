/*
 * dhcp6na.c - Unified Single-Process Event-Driven Stateful DHCPv6 (IA_NA) Daemon
 *             for Android (11 - 17+)
 *
 * Key features:
 *   - Single-process architecture: NETLINK_ROUTE + nl80211 + ICMPv6 RS/RA +
 *     signalfd + timerfd(CLOCK_BOOTTIME_ALARM) + inotify (zero periodic polling).
 *   - Automatic interface role classification (WLAN STA vs SoftAP/P2P vs Cellular).
 *   - RA M/A/RDNSS-driven state machine: zero packets on SLAAC-only/IPv4-only
 *     networks, Rapid Commit 1-RTT acquisition, CONFIRM on roaming/SSID change.
 *   - Coexists with Android NetworkStack UDP/546 via AF_PACKET + kernel BPF,
 *     closing DHCPv6 sockets during BOUND/DORMANT states.
 *   - Direct netlink /128 address & Android per-interface policy route sync.
 *   - Atomic JSON status snapshot for KernelSU WebUI and action.sh.
 *
 * License: MIT
 */

#define _GNU_SOURCE
#include "dhcp6.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <linux/if_addr.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if_arp.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef CLOCK_BOOTTIME_ALARM
#define CLOCK_BOOTTIME_ALARM 9
#endif

#define MAX_IPV4_TRACKED 4

struct iface_ipv4_track {
    uint32_t addrs[MAX_IPV4_TRACKED];
    int count;
};

static struct dhcp6_daemon_cfg g_cfg;
static struct dhcp6_daemon_meta g_meta;
static struct dhcp6_iface g_ifaces[MAX_IFACES];
static struct iface_ipv4_track g_ipv4[MAX_IFACES];
static int g_iface_count = 0;

static int g_rt_nl_fd = -1;
static int g_ra_fd = -1;
static int g_sig_fd = -1;
static int g_timer_fd = -1;
static int g_inotify_fd = -1;
static int g_lock_fd = -1;
static clockid_t g_mono_clock = CLOCK_MONOTONIC;

static int g_running = 1;
static int g_status_dirty = 1;
static int g_captive_applied = -1;
static int g_cli_force_raw = 0;
static int g_cli_verbose = 0;
static int g_nl_resync_needed = 0;
static int g_resync_in_progress = 0;
static int g_resync_seen_link[MAX_IFACES];
static int g_resync_seen_ll[MAX_IFACES];
static int g_resync_seen_lease[MAX_IFACES];
static uint64_t g_oneshot_deadline_ms = 0;

static uint64_t now_boot_ms(void) {
    struct timespec ts;
    if (clock_gettime(g_mono_clock, &ts) != 0) {
        clock_gettime(CLOCK_MONOTONIC, &ts);
    }
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((format(printf, 3, 4)))
#endif
static void log_msg(const struct dhcp6_daemon_cfg *cfg, int verbose_only, const char *fmt, ...) {
    if (!fmt) return;
    if (verbose_only && (!cfg || !cfg->verbose)) return;

    time_t t = time(NULL);
    struct tm tm_now;
    localtime_r(&t, &tm_now);
    char tbuf[32];
    strftime(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M:%S", &tm_now);

    FILE *out = stderr;
    FILE *fp = NULL;
    if (cfg && cfg->log_file[0]) {
        struct stat st;
        if (stat(cfg->log_file, &st) == 0 && st.st_size > MAX_LOG_BYTES) {
            char bak[280];
            snprintf(bak, sizeof(bak), "%s.1", cfg->log_file);
            rename(cfg->log_file, bak);
        }
        fp = fopen(cfg->log_file, "a");
        if (fp) out = fp;
    }

    va_list ap;
    fprintf(out, "%s [dhcp6na] ", tbuf);
    va_start(ap, fmt);
    vfprintf(out, fmt, ap);
    va_end(ap);
    fprintf(out, "\n");
    fflush(out);
    if (fp) fclose(fp);
}

static void gen_xid(uint8_t xid[3]) {
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t n = read(fd, xid, 3);
        close(fd);
        if (n == 3) return;
    }
    uint32_t r = (uint32_t)rand();
    xid[0] = (uint8_t)((r >> 16) & 0xFFU);
    xid[1] = (uint8_t)((r >> 8) & 0xFFU);
    xid[2] = (uint8_t)(r & 0xFFU);
}

static void write_pidfile_atomic(const char *pid_file) {
    if (!pid_file || !pid_file[0]) return;
    char tmp[300];
    snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", pid_file, (long)getpid());
    FILE *pf = fopen(tmp, "w");
    if (!pf) return;
    fprintf(pf, "%ld\n", (long)getpid());
    if (fclose(pf) == 0) {
        if (rename(tmp, pid_file) != 0) unlink(tmp);
    } else {
        unlink(tmp);
    }
}

static void remove_own_pidfile(const char *pid_file) {
    if (!pid_file || !pid_file[0]) return;
    FILE *pf = fopen(pid_file, "r");
    if (!pf) return;
    long recorded = 0;
    int matched = (fscanf(pf, "%ld", &recorded) == 1 && recorded == (long)getpid());
    fclose(pf);
    if (matched) unlink(pid_file);
}

static size_t load_or_create_duid(const char *path, const uint8_t mac_hint[6],
                                  uint8_t *out, size_t max_len) {
    if (max_len < 14) return 0;
    if (path && path[0]) {
        FILE *f = fopen(path, "rb");
        if (f) {
            uint8_t buf[MAX_DUID_LEN];
            size_t n = fread(buf, 1, sizeof(buf), f);
            fclose(f);
            if (n >= 4 && n <= max_len) {
                memcpy(out, buf, n);
                return n;
            }
        }
    }

    uint8_t mac[6];
    memcpy(mac, mac_hint, 6);
    int all_zero = 1;
    for (int i = 0; i < 6; i++) {
        if (mac[i] != 0) {
            all_zero = 0;
            break;
        }
    }
    if (all_zero) {
        int ufd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (ufd >= 0) {
            ssize_t r = read(ufd, mac, 6);
            close(ufd);
            (void)r;
        }
        mac[0] = (uint8_t)((mac[0] & 0xFEU) | 0x02U);
    }

    time_t now_t = time(NULL);
    uint64_t unix_s = (now_t > 946684800) ? (uint64_t)(now_t - 946684800) : 0ULL;
    uint32_t t = (uint32_t)(unix_s & 0xFFFFFFFFULL);
    out[0] = 0x00; out[1] = 0x01;
    out[2] = 0x00; out[3] = 0x01;
    out[4] = (uint8_t)((t >> 24) & 0xFFU);
    out[5] = (uint8_t)((t >> 16) & 0xFFU);
    out[6] = (uint8_t)((t >> 8) & 0xFFU);
    out[7] = (uint8_t)(t & 0xFFU);
    memcpy(out + 8, mac, 6);

    if (path && path[0]) {
        char tmp[300];
        snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
        FILE *f = fopen(tmp, "wb");
        if (f) {
            size_t written = fwrite(out, 1, 14, f);
            int rc = fclose(f);
            if (written == 14 && rc == 0) {
                if (link(tmp, path) != 0) {
                    if (errno == EEXIST) {
                        unlink(tmp);
                        FILE *ef = fopen(path, "rb");
                        if (ef) {
                            uint8_t buf[MAX_DUID_LEN];
                            size_t n = fread(buf, 1, sizeof(buf), ef);
                            fclose(ef);
                            if (n >= 4 && n <= max_len) {
                                memcpy(out, buf, n);
                                return n;
                            }
                        }
                    } else if (rename(tmp, path) != 0) {
                        unlink(tmp);
                    }
                } else {
                    unlink(tmp);
                }
            } else {
                unlink(tmp);
            }
        }
    }
    return 14;
}

static char *trim_ws(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    size_t n = strlen(s);
    while (n > 0 && isspace((unsigned char)s[n - 1])) {
        s[--n] = '\0';
    }
    return s;
}

static void strip_quotes(char *s) {
    size_t n = strlen(s);
    if (n >= 2 && ((s[0] == '"' && s[n - 1] == '"') ||
                   (s[0] == '\'' && s[n - 1] == '\''))) {
        memmove(s, s + 1, n - 2);
        s[n - 2] = '\0';
    }
}

static void set_default_cfg(struct dhcp6_daemon_cfg *cfg) {
    cfg->iface_mode = IFACE_MODE_AUTO;
    cfg->custom_iface_count = 1;
    snprintf(cfg->custom_ifaces[0], IFNAMSIZ, "wlan0");
    cfg->include_ethernet = 0;
    cfg->force_raw = 1;
    cfg->probe_m0 = PROBE_M0_ONCE;
    cfg->sync_android_route = 1;
    cfg->dns_mode = DNS_MODE_AUTO;
    cfg->disable_captive_portal = 0;
    cfg->verbose = g_cli_verbose ? 1 : 0;
}

static void load_config_file(struct dhcp6_daemon_cfg *cfg) {
    set_default_cfg(cfg);

    if (cfg->config_file[0]) {
        FILE *f = fopen(cfg->config_file, "r");
        if (f) {
            int dns_mode_explicit = 0;
            int legacy_dns_nat = -1;
            char line[512];

            while (fgets(line, sizeof(line), f)) {
                char *p = trim_ws(line);
                if (!p[0] || p[0] == '#') continue;

                char *eq = strchr(p, '=');
                if (!eq) continue;
                *eq = '\0';
                char *key = trim_ws(p);
                char *val = trim_ws(eq + 1);
                strip_quotes(val);

                if (strcmp(key, "INTERFACE_MODE") == 0) {
                    cfg->iface_mode = (strcmp(val, "custom") == 0) ? IFACE_MODE_CUSTOM : IFACE_MODE_AUTO;
                } else if (strcmp(key, "INTERFACES") == 0) {
                    cfg->custom_iface_count = 0;
                    char *savep = NULL;
                    char *tok = strtok_r(val, " \t,", &savep);
                    while (tok && cfg->custom_iface_count < MAX_CUSTOM_IFACES) {
                        snprintf(cfg->custom_ifaces[cfg->custom_iface_count++], IFNAMSIZ, "%s", tok);
                        tok = strtok_r(NULL, " \t,", &savep);
                    }
                } else if (strcmp(key, "INCLUDE_ETHERNET") == 0) {
                    cfg->include_ethernet = (atoi(val) != 0) ? 1 : 0;
                } else if (strcmp(key, "MODE") == 0) {
                    cfg->force_raw = (strcmp(val, "auto") == 0) ? 0 : 1;
                } else if (strcmp(key, "PROBE_WHEN_M0") == 0) {
                    cfg->probe_m0 = (strcmp(val, "strict") == 0) ? PROBE_M0_STRICT : PROBE_M0_ONCE;
                } else if (strcmp(key, "SYNC_ANDROID_ROUTE") == 0) {
                    cfg->sync_android_route = (atoi(val) != 0) ? 1 : 0;
                } else if (strcmp(key, "DNS_MODE") == 0) {
                    dns_mode_explicit = 1;
                    if (strcmp(val, "always") == 0) cfg->dns_mode = DNS_MODE_ALWAYS;
                    else if (strcmp(val, "off") == 0) cfg->dns_mode = DNS_MODE_OFF;
                    else cfg->dns_mode = DNS_MODE_AUTO;
                } else if (strcmp(key, "ENABLE_DNS_NAT") == 0) {
                    legacy_dns_nat = atoi(val);
                } else if (strcmp(key, "DISABLE_CAPTIVE_PORTAL") == 0) {
                    cfg->disable_captive_portal = (atoi(val) != 0) ? 1 : 0;
                } else if (strcmp(key, "VERBOSE") == 0) {
                    cfg->verbose = (atoi(val) != 0) ? 1 : 0;
                }
            }
            fclose(f);

            if (!dns_mode_explicit && legacy_dns_nat >= 0) {
                cfg->dns_mode = (legacy_dns_nat != 0) ? DNS_MODE_ALWAYS : DNS_MODE_AUTO;
            }
        }
    }

    if (cfg->single_iface[0]) {
        cfg->iface_mode = IFACE_MODE_CUSTOM;
        cfg->custom_iface_count = 1;
        snprintf(cfg->custom_ifaces[0], IFNAMSIZ, "%s", cfg->single_iface);
    }
    if (g_cli_force_raw) cfg->force_raw = 1;
    if (g_cli_verbose) cfg->verbose = 1;
}

static int wait_child_with_timeout(pid_t pid, int pipe_fd, char *out, size_t out_cap,
                                   int timeout_ms, int *out_status) {
    uint64_t deadline = now_boot_ms() + (uint64_t)timeout_ms;
    size_t total = 0;
    int pipe_open = (pipe_fd >= 0);

    while (pipe_open) {
        uint64_t now = now_boot_ms();
        if (now >= deadline) break;
        uint64_t rem = deadline - now;
        int wait_ms = (rem > 1000ULL) ? 1000 : (int)rem;
        struct pollfd pfd = { .fd = pipe_fd, .events = POLLIN };
        int pr = poll(&pfd, 1, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) continue;
        if (pfd.revents & POLLIN) {
            if (out && total + 1 < out_cap) {
                ssize_t r = read(pipe_fd, out + total, out_cap - 1 - total);
                if (r > 0) {
                    total += (size_t)r;
                    continue;
                }
                if (r == 0 || (r < 0 && errno != EAGAIN && errno != EINTR)) {
                    pipe_open = 0;
                }
            } else {
                char discard[128];
                ssize_t r = read(pipe_fd, discard, sizeof(discard));
                if (r == 0 || (r < 0 && errno != EAGAIN && errno != EINTR)) {
                    pipe_open = 0;
                }
            }
        } else if (pfd.revents & (POLLHUP | POLLERR)) {
            pipe_open = 0;
        }
    }

    if (out && out_cap > 0) {
        out[total] = '\0';
        out[strcspn(out, "\r\n")] = '\0';
    }

    int status = 0;
    int reaped = 0;
    for (;;) {
        pid_t wp = waitpid(pid, &status, WNOHANG);
        if (wp == pid) {
            reaped = 1;
            break;
        }
        if (wp < 0 && errno != EINTR) break;
        uint64_t now = now_boot_ms();
        if (now >= deadline) break;
        uint64_t rem = deadline - now;
        int step_ms = (rem > 20ULL) ? 20 : (int)rem;
        poll(NULL, 0, step_ms);
    }

    if (!reaped) {
        kill(pid, SIGTERM);
        uint64_t kill_dl = now_boot_ms() + 200ULL;
        for (;;) {
            pid_t wp = waitpid(pid, &status, WNOHANG);
            if (wp == pid) {
                reaped = 1;
                break;
            }
            if (wp < 0 && errno != EINTR) break;
            if (now_boot_ms() >= kill_dl) break;
            poll(NULL, 0, 20);
        }
        if (!reaped) {
            kill(pid, SIGKILL);
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        }
        if (out_status) *out_status = -1;
        return -1;
    }

    if (out_status) *out_status = status;
    return 0;
}

static void run_cmd_capture(const char *const argv[], char *out, size_t out_cap) {
    if (out && out_cap > 0) out[0] = '\0';
    int pipefd[2] = { -1, -1 };
    if (out && pipe2(pipefd, O_CLOEXEC | O_NONBLOCK) < 0) return;

    pid_t pid = fork();
    if (pid == 0) {
        sigset_t empty;
        sigemptyset(&empty);
        sigprocmask(SIG_SETMASK, &empty, NULL);
        if (out) {
            close(pipefd[0]);
            dup2(pipefd[1], STDOUT_FILENO);
            close(pipefd[1]);
        }
        int devnull = open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (devnull >= 0) {
            dup2(devnull, STDERR_FILENO);
            close(devnull);
        }
        execv(argv[0], (char *const *)(uintptr_t)argv);
        _exit(127);
    }

    if (out) close(pipefd[1]);
    if (pid > 0) {
        int status = 0;
        if (wait_child_with_timeout(pid, out ? pipefd[0] : -1, out, out_cap, 3000, &status) < 0) {
            log_msg(&g_cfg, 0, "Warning: command %s timed out", argv[0]);
        }
    }
    if (out) close(pipefd[0]);
}

static void build_run_sibling_path(const struct dhcp6_daemon_cfg *cfg,
                                   const char *filename, char *out, size_t cap) {
    const char *ref = cfg->status_file[0] ? cfg->status_file :
                      (cfg->pid_file[0] ? cfg->pid_file : "");
    if (ref[0]) {
        char copy[256];
        snprintf(copy, sizeof(copy), "%s", ref);
        char *dir = dirname(copy);
        snprintf(out, cap, "%s/%s", dir, filename);
    } else {
        snprintf(out, cap, "/data/adb/dhcpv6_ng/run/%s", filename);
    }
}

static int acquire_instance_lock(const struct dhcp6_daemon_cfg *cfg) {
    if (cfg->oneshot || (!cfg->pid_file[0] && !cfg->status_file[0])) return 0;

    char lock_path[300];
    build_run_sibling_path(cfg, "dhcp6na.lock", lock_path, sizeof(lock_path));
    int fd = open(lock_path, O_CREAT | O_RDWR | O_CLOEXEC, 0644);
    if (fd < 0) {
        log_msg(cfg, 0, "Warning: failed to open lock file %s: %s", lock_path, strerror(errno));
        return 0;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) < 0) {
        int err = errno;
        close(fd);
        if (err == EWOULDBLOCK || err == EAGAIN) {
            fprintf(stderr, "dhcp6na is already running (lock held: %s)\n", lock_path);
            return -1;
        }
        log_msg(cfg, 0, "Warning: flock(%s) failed: %s", lock_path, strerror(err));
        return 0;
    }
    g_lock_fd = fd;
    return 0;
}

static void build_lease_marker_path(const struct dhcp6_daemon_cfg *cfg,
                                    const char *ifname, char *out, size_t cap) {
    char safe[IFNAMSIZ];
    size_t j = 0;
    for (size_t i = 0; ifname[i] != '\0' && j + 1U < sizeof(safe); i++) {
        unsigned char c = (unsigned char)ifname[i];
        if (isalnum(c) || c == '_' || c == '.' || c == '-') {
            safe[j++] = (char)c;
        } else {
            safe[j++] = '_';
        }
    }
    safe[j] = '\0';

    char fname[64];
    snprintf(fname, sizeof(fname), "lease_%s", safe);
    build_run_sibling_path(cfg, fname, out, cap);
}

static void record_lease_marker(const struct dhcp6_daemon_cfg *cfg,
                                const char *ifname, const struct in6_addr *addr) {
    if (cfg->oneshot || (!cfg->pid_file[0] && !cfg->status_file[0])) return;
    if (!ifname || !ifname[0] || !addr || IN6_IS_ADDR_UNSPECIFIED(addr)) return;

    char astr[INET6_ADDRSTRLEN];
    if (!inet_ntop(AF_INET6, addr, astr, sizeof(astr))) return;

    char path[320];
    build_lease_marker_path(cfg, ifname, path, sizeof(path));
    char tmp[340];
    snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid());
    FILE *fp = fopen(tmp, "w");
    if (!fp) return;
    fprintf(fp, "%s\n", astr);
    if (fclose(fp) == 0) {
        if (rename(tmp, path) != 0) unlink(tmp);
    } else {
        unlink(tmp);
    }
}

static void remove_lease_marker(const struct dhcp6_daemon_cfg *cfg, const char *ifname) {
    if (cfg->oneshot || (!cfg->pid_file[0] && !cfg->status_file[0])) return;
    if (!ifname || !ifname[0]) return;

    char path[320];
    build_lease_marker_path(cfg, ifname, path, sizeof(path));
    unlink(path);
}

static void cleanup_stale_lease_markers(const struct dhcp6_daemon_cfg *cfg) {
    if (cfg->oneshot || (!cfg->pid_file[0] && !cfg->status_file[0])) return;

    char dir_path[280];
    const char *ref = cfg->status_file[0] ? cfg->status_file : cfg->pid_file;
    char copy[256];
    snprintf(copy, sizeof(copy), "%s", ref);
    snprintf(dir_path, sizeof(dir_path), "%s", dirname(copy));

    DIR *dir = opendir(dir_path);
    if (!dir) return;

    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        if (strncmp(de->d_name, "lease_", 6) != 0) continue;
        if (strstr(de->d_name, ".tmp.") != NULL) continue;

        char full_path[540];
        int pn = snprintf(full_path, sizeof(full_path), "%s/%s", dir_path, de->d_name);
        if (pn < 0 || (size_t)pn >= sizeof(full_path)) continue;

        const char *ifname = de->d_name + 6;
        FILE *fp = fopen(full_path, "r");
        if (fp) {
            char line[128] = "";
            if (fgets(line, sizeof(line), fp)) {
                line[strcspn(line, "\r\n")] = '\0';
                struct in6_addr stale_addr;
                if (inet_pton(AF_INET6, line, &stale_addr) == 1 &&
                    !IN6_IS_ADDR_UNSPECIFIED(&stale_addr)) {
                    unsigned int ifidx = if_nametoindex(ifname);
                    if (ifidx > 0U) {
                        if (nl_addr_configure((int)ifidx, &stale_addr, 0, 0, 0) == 0) {
                            log_msg(cfg, 0, "%s: cleaned stale /128 lease %s", ifname, line);
                        }
                    }
                }
            }
            fclose(fp);
        }
        unlink(full_path);
    }
    closedir(dir);
}

static void apply_captive_portal_setting(const struct dhcp6_daemon_cfg *cfg, int want_disable) {
    if (cfg->oneshot) return;
    if (g_captive_applied == want_disable) return;
    if (access("/system/bin/settings", X_OK) != 0) return;

    char backup_path[300];
    build_run_sibling_path(cfg, "captive_portal_mode.orig", backup_path, sizeof(backup_path));

    if (want_disable) {
        struct stat st;
        if (stat(backup_path, &st) != 0) {
            char cur[64];
            const char *get_argv[] = {
                "/system/bin/settings", "get", "global", "captive_portal_mode", NULL
            };
            run_cmd_capture(get_argv, cur, sizeof(cur));
            FILE *bf = fopen(backup_path, "w");
            if (bf) {
                fprintf(bf, "%s\n", cur[0] ? cur : "null");
                fclose(bf);
            }
        }
        const char *put_argv[] = {
            "/system/bin/settings", "put", "global", "captive_portal_mode", "0", NULL
        };
        run_cmd_capture(put_argv, NULL, 0);
        g_captive_applied = 1;
        log_msg(cfg, 0, "Disabled Android captive_portal_mode");
    } else {
        FILE *bf = fopen(backup_path, "r");
        if (bf) {
            char orig[64] = "";
            if (fgets(orig, sizeof(orig), bf)) {
                orig[strcspn(orig, "\r\n")] = '\0';
            }
            fclose(bf);
            if (orig[0] && strcmp(orig, "null") != 0) {
                const char *put_argv[] = {
                    "/system/bin/settings", "put", "global", "captive_portal_mode", orig, NULL
                };
                run_cmd_capture(put_argv, NULL, 0);
            } else {
                const char *del_argv[] = {
                    "/system/bin/settings", "delete", "global", "captive_portal_mode", NULL
                };
                run_cmd_capture(del_argv, NULL, 0);
            }
            unlink(backup_path);
            log_msg(cfg, 0, "Restored Android captive_portal_mode (%s)",
                    orig[0] ? orig : "null");
        }
        g_captive_applied = 0;
    }
}

static int run_dns_helper(const struct dhcp6_daemon_cfg *cfg, const char *action,
                          const char *iface, const char *dns_ip) {
    if (!cfg->dns_script[0]) return -1;
    if (access(cfg->dns_script, R_OK) != 0) return -1;

    const char *if_label = (iface && iface[0]) ? iface : "all";
    pid_t pid = fork();
    if (pid == 0) {
        sigset_t empty;
        sigemptyset(&empty);
        sigprocmask(SIG_SETMASK, &empty, NULL);
        if (!iface || !iface[0]) {
            execl("/system/bin/sh", "sh", cfg->dns_script, action, (char *)NULL);
            execl("/bin/sh", "sh", cfg->dns_script, action, (char *)NULL);
        } else if (dns_ip && dns_ip[0]) {
            execl("/system/bin/sh", "sh", cfg->dns_script, action, iface, dns_ip, (char *)NULL);
            execl("/bin/sh", "sh", cfg->dns_script, action, iface, dns_ip, (char *)NULL);
        } else {
            execl("/system/bin/sh", "sh", cfg->dns_script, action, iface, (char *)NULL);
            execl("/bin/sh", "sh", cfg->dns_script, action, iface, (char *)NULL);
        }
        _exit(127);
    } else if (pid > 0) {
        int status = 0;
        if (wait_child_with_timeout(pid, -1, NULL, 0, 8000, &status) < 0) {
            log_msg(cfg, 0, "Warning: DNS helper %s(%s) timed out", action, if_label);
            return -1;
        }
        if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
            return 0;
        }
        if (WIFEXITED(status)) {
            log_msg(cfg, 0, "DNS helper %s(%s) exited with status %d",
                    action, if_label, WEXITSTATUS(status));
        }
        return -1;
    }
    log_msg(cfg, 0, "Failed to fork DNS helper %s(%s): %s", action, if_label, strerror(errno));
    return -1;
}

static int iface_has_active_lease(const struct dhcp6_iface *ifp) {
    return (ifp->state == STATE_BOUND ||
            ifp->state == STATE_RENEW ||
            ifp->state == STATE_REBIND) &&
           ifp->active_lease.has_addr &&
           !IN6_IS_ADDR_UNSPECIFIED(&ifp->active_lease.addr);
}

static void sync_iface_dns_nat(const struct dhcp6_daemon_cfg *cfg, struct dhcp6_iface *ifp) {
    int want_nat = 0;
    struct in6_addr target_dns;
    memset(&target_dns, 0, sizeof(target_dns));

    int has_valid_lease = iface_has_active_lease(ifp);

    if (has_valid_lease && cfg->dns_mode != DNS_MODE_OFF) {
        int found_dns = 0;
        for (int i = 0; i < ifp->active_lease.dns_count; i++) {
            if (!IN6_IS_ADDR_LINKLOCAL(&ifp->active_lease.dns[i]) &&
                !IN6_IS_ADDR_UNSPECIFIED(&ifp->active_lease.dns[i])) {
                target_dns = ifp->active_lease.dns[i];
                found_dns = 1;
                break;
            }
        }
        if (found_dns) {
            if (cfg->dns_mode == DNS_MODE_ALWAYS) {
                want_nat = 1;
            } else {
                /* DNS_MODE_AUTO: enable NAT only when no IPv4 and no RA RDNSS */
                want_nat = (!ifp->has_ipv4 && (!ifp->ra.received || !ifp->ra.has_rdnss)) ? 1 : 0;
            }
        }
    }

    if (want_nat) {
        if (ifp->dns_nat_failed) return;
        if (!ifp->dns_nat_active ||
            memcmp(&ifp->active_dns_nat, &target_dns, sizeof(target_dns)) != 0) {
            char dbuf[INET6_ADDRSTRLEN];
            inet_ntop(AF_INET6, &target_dns, dbuf, sizeof(dbuf));
            if (run_dns_helper(cfg, "apply", ifp->name, dbuf) == 0) {
                ifp->dns_nat_active = 1;
                ifp->dns_nat_failed = 0;
                ifp->active_dns_nat = target_dns;
            } else {
                ifp->dns_nat_active = 0;
                ifp->dns_nat_failed = 1;
                memset(&ifp->active_dns_nat, 0, sizeof(ifp->active_dns_nat));
            }
            g_status_dirty = 1;
        }
    } else {
        if (ifp->dns_nat_active) {
            run_dns_helper(cfg, "clear", ifp->name, NULL);
            ifp->dns_nat_active = 0;
            memset(&ifp->active_dns_nat, 0, sizeof(ifp->active_dns_nat));
            g_status_dirty = 1;
        }
        ifp->dns_nat_failed = 0;
    }
}

static void recount_active_sockets(void) {
    int cnt = 0;
    for (int i = 0; i < g_iface_count; i++) {
        if (g_ifaces[i].active && g_ifaces[i].sock_fd >= 0) cnt++;
    }
    g_meta.active_sockets = cnt;
}

static void close_iface_sock(struct dhcp6_iface *ifp) {
    if (ifp->sock_fd >= 0) {
        close(ifp->sock_fd);
        ifp->sock_fd = -1;
        recount_active_sockets();
        g_status_dirty = 1;
    }
}

static int ensure_iface_sock(struct dhcp6_iface *ifp) {
    if (ifp->sock_fd >= 0) return 0;
    if (!ifp->has_ll || ifp->ifindex <= 0) return -1;

    int use_pkt = g_cfg.force_raw;
    int fd = -1;
    if (!use_pkt) {
        fd = dhcp6_open_udp_socket(ifp->name, ifp->ifindex, &ifp->ll_addr);
        if (fd < 0) {
            if (errno == EADDRINUSE) {
                log_msg(&g_cfg, 0,
                        "%s: UDP 546 in use; switching to AF_PACKET bypass", ifp->name);
            } else {
                log_msg(&g_cfg, 0, "%s: UDP/546 open failed (%s); switching to AF_PACKET",
                        ifp->name, strerror(errno));
            }
            use_pkt = 1;
        }
    }
    if (use_pkt) {
        if (ifp->arptype != 0 && ifp->arptype != ARPHRD_ETHER) {
            log_msg(&g_cfg, 0,
                    "%s: skipping AF_PACKET on non-Ethernet L2 (arptype=%u)",
                    ifp->name, (unsigned int)ifp->arptype);
            return -1;
        }
        fd = dhcp6_open_packet_socket(ifp->ifindex);
        if (fd < 0) {
            log_msg(&g_cfg, 0, "%s: failed to open AF_PACKET socket: %s",
                    ifp->name, strerror(errno));
            return -1;
        }
    }

    ifp->sock_fd = fd;
    ifp->use_packet = use_pkt;
    recount_active_sockets();
    g_status_dirty = 1;
    return 0;
}

static void write_status_json_atomic(void) {
    if (!g_cfg.status_file[0]) return;
    g_meta.now_boot_ms = now_boot_ms();
    g_meta.now_epoch = time(NULL);

    size_t jcap = 65536;
    char *jbuf = malloc(jcap);
    if (!jbuf) return;

    int len = dhcp6_format_status_json(jbuf, jcap, &g_meta, &g_cfg, g_ifaces, g_iface_count);
    if (len > 0) {
        char tmp[300];
        snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", g_cfg.status_file, (long)getpid());
        FILE *fp = fopen(tmp, "w");
        if (fp) {
            size_t wr = fwrite(jbuf, 1, (size_t)len, fp);
            int rc = fclose(fp);
            if (wr == (size_t)len && rc == 0) {
                chmod(tmp, 0644);
                if (rename(tmp, g_cfg.status_file) != 0) unlink(tmp);
            } else {
                unlink(tmp);
            }
        }
    }
    free(jbuf);
    g_status_dirty = 0;
}

static int is_role_managed(const struct dhcp6_daemon_cfg *cfg,
                           const char *name, enum if_role role) {
    if (cfg->iface_mode == IFACE_MODE_CUSTOM) {
        if (!name || !name[0] || strcmp(name, "lo") == 0) return 0;
        for (int i = 0; i < cfg->custom_iface_count; i++) {
            if (strcmp(cfg->custom_ifaces[i], name) == 0) return 1;
        }
        return 0;
    }
    if (role == IF_ROLE_WLAN_STA) return 1;
    if (role == IF_ROLE_ETHERNET && cfg->include_ethernet) return 1;
    return 0;
}

static int find_iface_idx(int ifindex) {
    for (int i = 0; i < g_iface_count; i++) {
        if (g_ifaces[i].active && g_ifaces[i].ifindex == ifindex) return i;
    }
    return -1;
}

static int alloc_iface_slot(int ifindex, const char *name) {
    int idx = find_iface_idx(ifindex);
    if (idx >= 0) return idx;
    for (int i = 0; i < g_iface_count; i++) {
        if (!g_ifaces[i].active) {
            memset(&g_ifaces[i], 0, sizeof(g_ifaces[i]));
            memset(&g_ipv4[i], 0, sizeof(g_ipv4[i]));
            g_ifaces[i].active = 1;
            g_ifaces[i].ifindex = ifindex;
            g_ifaces[i].sock_fd = -1;
            snprintf(g_ifaces[i].name, IFNAMSIZ, "%s", name);
            return i;
        }
    }
    if (g_iface_count < MAX_IFACES) {
        idx = g_iface_count++;
        memset(&g_ifaces[idx], 0, sizeof(g_ifaces[idx]));
        memset(&g_ipv4[idx], 0, sizeof(g_ipv4[idx]));
        g_ifaces[idx].active = 1;
        g_ifaces[idx].ifindex = ifindex;
        g_ifaces[idx].sock_fd = -1;
        snprintf(g_ifaces[idx].name, IFNAMSIZ, "%s", name);
        return idx;
    }
    return -1;
}

static void clear_active_lease_addr(struct dhcp6_iface *ifp) {
    if (ifp->active_lease.has_addr && !IN6_IS_ADDR_UNSPECIFIED(&ifp->active_lease.addr)) {
        char astr[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &ifp->active_lease.addr, astr, sizeof(astr));
        if (nl_addr_configure(ifp->ifindex, &ifp->active_lease.addr, 0, 0, 0) == 0) {
            log_msg(&g_cfg, 0, "%s: removed %s/128", ifp->name, astr);
        }
    }
    remove_lease_marker(&g_cfg, ifp->name);
    memset(&ifp->active_lease, 0, sizeof(ifp->active_lease));
    ifp->bound_at_ms = 0;
    ifp->acquired_epoch = 0;
    ifp->infinite_lease = 0;
    ifp->t1_ms = 0;
    ifp->t2_ms = 0;
    ifp->expire_ms = 0;
    ifp->dns_nat_failed = 0;
    sync_iface_dns_nat(&g_cfg, ifp);
}

static void format_hex_prefix(const uint8_t *data, size_t len, char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!data || len == 0) return;

    size_t show = (len > 96U) ? 96U : len;
    size_t pos = 0;
    for (size_t i = 0; i < show && pos + 3U < cap; i++) {
        int n = snprintf(out + pos, cap - pos, "%02x", (unsigned int)data[i]);
        if (n < 0 || (size_t)n >= cap - pos) break;
        pos += (size_t)n;
    }
    if (len > show && pos + 4U <= cap) {
        snprintf(out + pos, cap - pos, "...");
    }
}

static void fmt_ip6_or_none(int has_addr, const struct in6_addr *addr, char *out, size_t cap) {
    if (!out || cap == 0) return;
    if (has_addr && addr && !IN6_IS_ADDR_UNSPECIFIED(addr) &&
        inet_ntop(AF_INET6, addr, out, (socklen_t)cap)) {
        return;
    }
    snprintf(out, cap, "none");
}

static void stop_iface_state(struct dhcp6_iface *ifp, int send_release) {
    if (send_release &&
        (ifp->state == STATE_BOUND || ifp->state == STATE_RENEW || ifp->state == STATE_REBIND) &&
        ifp->active_lease.has_addr && !IN6_IS_ADDR_UNSPECIFIED(&ifp->active_lease.addr) &&
        ifp->has_ll && (ifp->flags & IFF_UP) && (ifp->flags & IFF_LOWER_UP)) {
        if (ensure_iface_sock(ifp) == 0) {
            uint8_t pkt[512];
            gen_xid(ifp->xid);
            struct dhcp6_ia_hint hint;
            memset(&hint, 0, sizeof(hint));
            hint.addr = ifp->active_lease.addr;
            hint.has_addr = 1;
            size_t plen = dhcp6_build_message(pkt, sizeof(pkt), DHCP6_RELEASE, ifp->xid,
                                              g_meta.client_duid, g_meta.client_duid_len,
                                              ifp->active_lease.server_duid,
                                              ifp->active_lease.server_duid_len,
                                              ifp->iaid, &hint, 0, 0);
            if (plen > 0) {
                dhcp6_send_packet(ifp->sock_fd, ifp->use_packet, ifp->ifindex,
                                  &ifp->ll_addr, pkt, plen);
            }
        }
    }

    close_iface_sock(ifp);
    if (ifp->own_default_route && ifp->android_table > 0) {
        nl_remove_own_default_route(ifp->ifindex, ifp->android_table);
        ifp->own_default_route = 0;
    }
    clear_active_lease_addr(ifp);

    if (ifp->state != STATE_IDLE) {
        ifp->state = STATE_IDLE;
        g_status_dirty = 1;
    }
    ifp->have_offer = 0;
    ifp->rs_sent = 0;
    ifp->rs_count = 0;
    ifp->next_rs_ms = 0;
    ifp->probe_attempts = 0;
    ifp->solicit_tx_count = 0;
    ifp->m1_no_offer = 0;
    ifp->m1_dormant_until_ms = 0;
    ifp->req_retries = 0;
    ifp->req_fail_count = 0;
    ifp->probe_deadline_ms = 0;
    ifp->next_tx_ms = 0;
    ifp->offer_deadline_ms = 0;
    ifp->android_table = 0;
    ifp->default_route_ok = 0;
    memset(&ifp->ra, 0, sizeof(ifp->ra));
    memset(ifp->ra_routers, 0, sizeof(ifp->ra_routers));
}

static void enter_solicit(struct dhcp6_iface *ifp, uint64_t now, int m0_probe) {
    if (ensure_iface_sock(ifp) != 0) {
        ifp->state = STATE_DORMANT;
        ifp->probe_deadline_ms = 0;
        g_status_dirty = 1;
        return;
    }
    ifp->state = STATE_SOLICIT;
    ifp->have_offer = 0;
    ifp->req_retries = 0;
    ifp->solicit_tx_count = 0;
    ifp->m1_no_offer = 0;
    gen_xid(ifp->xid);
    ifp->state_start_ms = now;
    ifp->next_tx_ms = now;
    ifp->tx_backoff_ms = 1000ULL;
    if (m0_probe) {
        ifp->probe_attempts = 1;
        ifp->probe_deadline_ms = now + 4000ULL;
    } else {
        ifp->probe_deadline_ms = 0;
    }
    g_status_dirty = 1;
    log_msg(&g_cfg, 1, "%s: entering SOLICIT%s", ifp->name, m0_probe ? " (M=0 probe)" : "");
}

static void restart_solicit_after_failure(struct dhcp6_iface *ifp, uint64_t now) {
    ifp->req_fail_count++;
    enter_solicit(ifp, now, 0);
    if (ifp->req_fail_count >= 3 && ifp->state == STATE_SOLICIT) {
        uint32_t shift = (uint32_t)(ifp->req_fail_count - 3);
        if (shift > 5U) shift = 5U;
        uint64_t delay_ms = 2000ULL << shift;
        if (delay_ms > 60000ULL) delay_ms = 60000ULL;
        ifp->state_start_ms = now + delay_ms;
        ifp->next_tx_ms = now + delay_ms;
    }
}

static void enter_dormant(struct dhcp6_iface *ifp) {
    close_iface_sock(ifp);
    ifp->state = STATE_DORMANT;
    ifp->have_offer = 0;
    ifp->next_tx_ms = 0;
    ifp->offer_deadline_ms = 0;
    ifp->probe_deadline_ms = 0;
    g_status_dirty = 1;
    log_msg(&g_cfg, 1, "%s: entering DORMANT (zero polling/packets)", ifp->name);
}

static void enter_confirm(struct dhcp6_iface *ifp, uint64_t now) {
    if (!ifp->active_lease.has_addr || IN6_IS_ADDR_UNSPECIFIED(&ifp->active_lease.addr)) {
        return;
    }
    if (ensure_iface_sock(ifp) != 0) return;

    ifp->state = STATE_CONFIRM;
    ifp->confirm_retries = 0;
    gen_xid(ifp->xid);
    ifp->state_start_ms = now;
    ifp->next_tx_ms = now;
    ifp->tx_backoff_ms = 500ULL;
    g_status_dirty = 1;
    log_msg(&g_cfg, 0, "%s: link/SSID changed, confirming existing lease", ifp->name);
}

static void send_initial_rs(struct dhcp6_iface *ifp, uint64_t now) {
    if (!ifp->rs_sent && g_ra_fd >= 0) {
        if (icmp6_send_rs(g_ra_fd, ifp->ifindex,
                          (ifp->arptype == ARPHRD_ETHER) ? ifp->mac : NULL) < 0) {
            log_msg(&g_cfg, 1, "%s: failed to send ICMPv6 RS: %s",
                    ifp->name, strerror(errno));
        }
        ifp->rs_sent = 1;
        ifp->rs_count = 1;
        ifp->next_rs_ms = ifp->ra.received ? 0ULL : (now + RS_INTERVAL_MS);
    }
}

static void start_discovery_for_iface(struct dhcp6_iface *ifp, uint64_t now) {
    if (ifp->android_table == 0) {
        ifp->android_table = nl_find_android_table(ifp->name, ifp->ifindex);
    }

    send_initial_rs(ifp, now);
    ifp->m1_no_offer = 0;
    ifp->m1_dormant_until_ms = 0;

    if (ifp->ra.received) {
        if (ifp->ra.m_flag) {
            enter_solicit(ifp, now, 0);
        } else if (g_cfg.probe_m0 == PROBE_M0_STRICT) {
            enter_dormant(ifp);
        } else if (ifp->probe_attempts == 0) {
            enter_solicit(ifp, now, 1);
        } else {
            enter_dormant(ifp);
        }
    } else if (g_cfg.probe_m0 == PROBE_M0_STRICT) {
        enter_dormant(ifp);
    } else {
        /* Wait briefly (1.2s) for RA before deciding whether to run quick M=0 probe */
        close_iface_sock(ifp);
        ifp->state = STATE_DORMANT;
        ifp->probe_attempts = 0;
        ifp->probe_deadline_ms = now + 1200ULL;
        g_status_dirty = 1;
        log_msg(&g_cfg, 1, "%s: awaiting Router Advertisement (1.2s)", ifp->name);
    }
}

static void evaluate_iface_readiness(struct dhcp6_iface *ifp, uint64_t now) {
    int ready = (ifp->active &&
                 ifp->managed &&
                 (ifp->flags & IFF_UP) &&
                 (ifp->flags & IFF_LOWER_UP) &&
                 ifp->has_ll);

    if (!ready) {
        if (ifp->state != STATE_IDLE || ifp->active_lease.has_addr) {
            stop_iface_state(ifp, 0);
        }
        return;
    }

    if (ifp->state != STATE_IDLE) return;
    start_discovery_for_iface(ifp, now);
}

static void sync_routes_for_iface(struct dhcp6_iface *ifp) {
    if (!g_cfg.sync_android_route || ifp->ifindex <= 0) return;
    if (ifp->android_table == 0) {
        ifp->android_table = nl_find_android_table(ifp->name, ifp->ifindex);
    }
    if (ifp->android_table > 0) {
        int prev_ok = ifp->default_route_ok;
        const struct in6_addr *gw = (ifp->ra.received &&
                                     ifp->ra.router_lifetime > 0 &&
                                     !IN6_IS_ADDR_UNSPECIFIED(&ifp->ra.router_ll))
                                    ? &ifp->ra.router_ll : NULL;
        int rc = nl_check_and_sync_default_route(ifp->ifindex, ifp->android_table,
                                                 gw, &ifp->default_route_ok,
                                                 &ifp->own_default_route);
        if (rc > 0) {
            log_msg(&g_cfg, 0, "%s: synced IPv6 default route in Android table %d",
                    ifp->name, ifp->android_table);
            g_status_dirty = 1;
        } else if (prev_ok != ifp->default_route_ok) {
            g_status_dirty = 1;
        }
    }
}

static void apply_bound_lease(struct dhcp6_iface *ifp, struct dhcp6_lease *parsed,
                              const char *ev_name, uint64_t now) {
    uint32_t plft, vlft, t1, t2;
    dhcp6_compute_timers(parsed->plft, parsed->vlft, parsed->t1, parsed->t2,
                         &plft, &vlft, &t1, &t2);
    parsed->plft = plft;
    parsed->vlft = vlft;
    parsed->t1 = t1;
    parsed->t2 = t2;

    if (ifp->active_lease.has_addr &&
        !IN6_IS_ADDR_UNSPECIFIED(&ifp->active_lease.addr) &&
        memcmp(&ifp->active_lease.addr, &parsed->addr, sizeof(struct in6_addr)) != 0) {
        char old_s[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &ifp->active_lease.addr, old_s, sizeof(old_s));
        nl_addr_configure(ifp->ifindex, &ifp->active_lease.addr, 0, 0, 0);
        log_msg(&g_cfg, 0, "%s: removed previous %s/128", ifp->name, old_s);
    } else if (parsed->has_revoked_addr &&
               memcmp(&parsed->revoked_addr, &parsed->addr, sizeof(struct in6_addr)) != 0) {
        nl_addr_configure(ifp->ifindex, &parsed->revoked_addr, 0, 0, 0);
    }

    if (nl_addr_configure(ifp->ifindex, &parsed->addr, plft, vlft, 1) != 0) {
        log_msg(&g_cfg, 0, "%s: failed to configure IPv6 /128 via netlink: %s",
                ifp->name, strerror(errno));
    }

    ifp->active_lease = *parsed;
    record_lease_marker(&g_cfg, ifp->name, &ifp->active_lease.addr);
    ifp->bound_at_ms = now;
    ifp->acquired_epoch = time(NULL);
    ifp->infinite_lease = (vlft == DHCP6_INFINITY);
    if (!ifp->infinite_lease) {
        ifp->t1_ms = now + (uint64_t)t1 * 1000ULL;
        ifp->t2_ms = now + (uint64_t)t2 * 1000ULL;
        ifp->expire_ms = now + (uint64_t)vlft * 1000ULL;
    } else {
        ifp->t1_ms = 0;
        ifp->t2_ms = 0;
        ifp->expire_ms = 0;
    }
    ifp->state = STATE_BOUND;
    ifp->have_offer = 0;
    ifp->req_fail_count = 0;
    ifp->probe_deadline_ms = 0;
    ifp->next_tx_ms = 0;
    ifp->offer_deadline_ms = 0;

    /* Close DHCPv6 socket while BOUND to save power & eliminate BPF overhead */
    close_iface_sock(ifp);

    char astr[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &ifp->active_lease.addr, astr, sizeof(astr));
    log_msg(&g_cfg, 0, "%s: Lease %s: %s (plft=%us, vlft=%us, t1=%us, t2=%us%s)",
            ifp->name, ev_name, astr, plft, vlft, t1, t2,
            parsed->rapid_commit ? ", rapid-commit" : "");

    sync_routes_for_iface(ifp);
    ifp->dns_nat_failed = 0;
    sync_iface_dns_nat(&g_cfg, ifp);
    g_status_dirty = 1;
}

static void handle_rt_newlink(const struct nlmsghdr *hdr, const uint8_t *msg_bytes,
                              uint64_t now) {
    if (hdr->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifinfomsg))) return;
    struct ifinfomsg ifi;
    memcpy(&ifi, msg_bytes + NLMSG_HDRLEN, sizeof(ifi));

    char ifname[IFNAMSIZ] = "";
    uint8_t mac[6] = {0};
    int have_mac = 0;

    size_t attr_off = NLMSG_ALIGN(NLMSG_HDRLEN + sizeof(struct ifinfomsg));
    size_t attr_rem = (hdr->nlmsg_len > attr_off) ? (hdr->nlmsg_len - attr_off) : 0;
    const uint8_t *aptr = msg_bytes + attr_off;

    while (attr_rem >= sizeof(struct rtattr)) {
        struct rtattr rta;
        memcpy(&rta, aptr, sizeof(rta));
        if (rta.rta_len < sizeof(struct rtattr) || rta.rta_len > attr_rem) break;
        size_t pay_len = rta.rta_len - RTA_LENGTH(0);
        const uint8_t *pay = aptr + RTA_LENGTH(0);

        if (rta.rta_type == IFLA_IFNAME && pay_len > 0) {
            size_t cpy = (pay_len < sizeof(ifname)) ? pay_len : (sizeof(ifname) - 1);
            memcpy(ifname, pay, cpy);
            ifname[cpy] = '\0';
        } else if (rta.rta_type == IFLA_ADDRESS && pay_len >= 6) {
            memcpy(mac, pay, 6);
            have_mac = 1;
        }

        size_t astep = RTA_ALIGN(rta.rta_len);
        if (astep > attr_rem) break;
        aptr += astep;
        attr_rem -= astep;
    }

    if (hdr->nlmsg_type == RTM_DELLINK) {
        int idx = find_iface_idx(ifi.ifi_index);
        if (idx >= 0) {
            stop_iface_state(&g_ifaces[idx], 0);
            g_ifaces[idx].active = 0;
            g_status_dirty = 1;
        }
        return;
    }

    if (!ifname[0]) {
        if_indextoname((unsigned int)ifi.ifi_index, ifname);
    }
    if (!ifname[0]) return;

    int existing_idx = find_iface_idx(ifi.ifi_index);

    unsigned short sys_arptype = ifi.ifi_type;
    int has_wireless = 0;
    sysfs_read_iface_meta(ifname, &sys_arptype, &has_wireless);

    enum if_role prelim_role = dhcp6_classify_iface_role(ifname, sys_arptype, ifi.ifi_flags,
                                                         has_wireless, 0);
    int nl80211_iftype = (existing_idx >= 0) ? g_ifaces[existing_idx].nl80211_iftype : 0;
    char new_ssid[MAX_SSID_LEN] = "";
    int nl80211_ok = 0;
    if (has_wireless || prelim_role == IF_ROLE_WLAN_STA ||
        prelim_role == IF_ROLE_WLAN_AP || prelim_role == IF_ROLE_WLAN_P2P ||
        prelim_role == IF_ROLE_ETHERNET) {
        int queried_iftype = 0;
        if (nl80211_query_iface(ifi.ifi_index, &queried_iftype,
                                new_ssid, sizeof(new_ssid)) == 0) {
            nl80211_ok = 1;
            nl80211_iftype = queried_iftype;
        }
    }

    enum if_role new_role = dhcp6_classify_iface_role(ifname, sys_arptype, ifi.ifi_flags,
                                                      has_wireless, nl80211_iftype);
    int new_managed = is_role_managed(&g_cfg, ifname, new_role);

    if (new_role == IF_ROLE_IGNORED && !new_managed) {
        if (existing_idx >= 0) {
            stop_iface_state(&g_ifaces[existing_idx], 0);
            g_ifaces[existing_idx].active = 0;
            g_status_dirty = 1;
        }
        return;
    }

    int idx = (existing_idx >= 0) ? existing_idx : alloc_iface_slot(ifi.ifi_index, ifname);
    if (idx < 0) {
        log_msg(&g_cfg, 0, "Warning: interface table full (MAX_IFACES=%d), ignoring %s (ifindex=%d)",
                MAX_IFACES, ifname, ifi.ifi_index);
        return;
    }

    struct dhcp6_iface *ifp = &g_ifaces[idx];
    if (g_resync_in_progress) g_resync_seen_link[idx] = 1;
    snprintf(ifp->name, IFNAMSIZ, "%s", ifname);
    ifp->flags = ifi.ifi_flags;
    if (have_mac) memcpy(ifp->mac, mac, 6);
    ifp->arptype = sys_arptype;
    ifp->has_wireless = has_wireless;
    if (nl80211_ok) {
        ifp->nl80211_iftype = nl80211_iftype;
    }

    if (existing_idx < 0 || ifp->role != new_role || ifp->managed != new_managed) {
        ifp->role = new_role;
        ifp->managed = new_managed;
        log_msg(&g_cfg, new_managed ? 0 : 1,
                "%s: classified role=%s managed=%d (ifindex=%d arptype=%u nl80211=%d)",
                ifp->name, dhcp6_role_str(new_role), new_managed,
                ifp->ifindex, (unsigned int)ifp->arptype, ifp->nl80211_iftype);
        g_status_dirty = 1;
    }

    uint32_t new_iaid = ((uint32_t)ifp->mac[2] << 24) | ((uint32_t)ifp->mac[3] << 16) |
                        ((uint32_t)ifp->mac[4] << 8) | (uint32_t)ifp->mac[5];
    if (new_iaid == 0) new_iaid = (uint32_t)ifp->ifindex;
    ifp->iaid = new_iaid;

    int ssid_changed = 0;
    if (!(ifp->flags & IFF_LOWER_UP)) {
        if (ifp->ssid[0] != '\0') {
            ifp->ssid[0] = '\0';
            g_status_dirty = 1;
        }
    } else if (nl80211_ok && new_ssid[0] != '\0') {
        if (ifp->ssid[0] != '\0' && strcmp(new_ssid, ifp->ssid) != 0) {
            ssid_changed = 1;
        }
        if (strcmp(ifp->ssid, new_ssid) != 0) {
            snprintf(ifp->ssid, sizeof(ifp->ssid), "%s", new_ssid);
            g_status_dirty = 1;
        }
    }

    if (ssid_changed) {
        memset(&ifp->ra, 0, sizeof(ifp->ra));
        memset(ifp->ra_routers, 0, sizeof(ifp->ra_routers));
        ifp->rs_sent = 0;
        ifp->rs_count = 0;
        ifp->next_rs_ms = 0;
        ifp->probe_attempts = 0;
        ifp->m1_no_offer = 0;
        ifp->m1_dormant_until_ms = 0;
        if (ifp->managed && (ifp->flags & IFF_UP) &&
            (ifp->flags & IFF_LOWER_UP) && ifp->has_ll) {
            send_initial_rs(ifp, now);
            if (iface_has_active_lease(ifp)) {
                enter_confirm(ifp, now);
            } else if (ifp->state != STATE_IDLE) {
                start_discovery_for_iface(ifp, now);
            }
        }
    }

    evaluate_iface_readiness(ifp, now);
}

static void handle_rt_addr(const struct nlmsghdr *hdr, const uint8_t *msg_bytes,
                           uint64_t now) {
    if (hdr->nlmsg_len < NLMSG_LENGTH(sizeof(struct ifaddrmsg))) return;
    struct ifaddrmsg ifa;
    memcpy(&ifa, msg_bytes + NLMSG_HDRLEN, sizeof(ifa));

    int idx = find_iface_idx((int)ifa.ifa_index);
    if (idx < 0) return;
    struct dhcp6_iface *ifp = &g_ifaces[idx];

    uint32_t flags32 = ifa.ifa_flags;
    struct in6_addr addr6;
    uint32_t addr4 = 0;
    int has_addr = 0;

    size_t attr_off = NLMSG_ALIGN(NLMSG_HDRLEN + sizeof(struct ifaddrmsg));
    size_t attr_rem = (hdr->nlmsg_len > attr_off) ? (hdr->nlmsg_len - attr_off) : 0;
    const uint8_t *aptr = msg_bytes + attr_off;

    while (attr_rem >= sizeof(struct rtattr)) {
        struct rtattr rta;
        memcpy(&rta, aptr, sizeof(rta));
        if (rta.rta_len < sizeof(struct rtattr) || rta.rta_len > attr_rem) break;
        size_t pay_len = rta.rta_len - RTA_LENGTH(0);
        const uint8_t *pay = aptr + RTA_LENGTH(0);

        if (rta.rta_type == IFA_LOCAL || rta.rta_type == IFA_ADDRESS) {
            if (ifa.ifa_family == AF_INET6 && pay_len >= sizeof(struct in6_addr)) {
                if (rta.rta_type == IFA_LOCAL || !has_addr) {
                    memcpy(&addr6, pay, sizeof(addr6));
                    has_addr = 1;
                }
            } else if (ifa.ifa_family == AF_INET && pay_len >= sizeof(uint32_t)) {
                if (rta.rta_type == IFA_LOCAL || !has_addr) {
                    memcpy(&addr4, pay, sizeof(addr4));
                    has_addr = 1;
                }
            }
        } else if (rta.rta_type == IFA_FLAGS && pay_len >= sizeof(uint32_t)) {
            memcpy(&flags32, pay, sizeof(flags32));
        }

        size_t astep = RTA_ALIGN(rta.rta_len);
        if (astep > attr_rem) break;
        aptr += astep;
        attr_rem -= astep;
    }

    if (!has_addr) return;
    int is_new = (hdr->nlmsg_type == RTM_NEWADDR);

    if (ifa.ifa_family == AF_INET) {
        if (ifa.ifa_scope == RT_SCOPE_HOST || ifa.ifa_scope == RT_SCOPE_LINK) return;
        struct iface_ipv4_track *tr = &g_ipv4[idx];
        int prev_has = ifp->has_ipv4;

        if (is_new) {
            int exists = 0;
            for (int i = 0; i < tr->count; i++) {
                if (tr->addrs[i] == addr4) { exists = 1; break; }
            }
            if (!exists && tr->count < MAX_IPV4_TRACKED) {
                tr->addrs[tr->count++] = addr4;
            }
        } else {
            for (int i = 0; i < tr->count; i++) {
                if (tr->addrs[i] == addr4) {
                    tr->addrs[i] = tr->addrs[--tr->count];
                    break;
                }
            }
        }
        ifp->has_ipv4 = (tr->count > 0) ? 1 : 0;
        if (prev_has != ifp->has_ipv4) {
            sync_iface_dns_nat(&g_cfg, ifp);
            g_status_dirty = 1;
        }
        return;
    }

    if (ifa.ifa_family != AF_INET6) return;

    if (IN6_IS_ADDR_LINKLOCAL(&addr6)) {
        int ready_ll = is_new && ((flags32 & (IFA_F_TENTATIVE | IFA_F_DADFAILED)) == 0);
        if (ready_ll) {
            if (g_resync_in_progress) g_resync_seen_ll[idx] = 1;
            int ll_changed = (ifp->has_ll &&
                              memcmp(&ifp->ll_addr, &addr6, sizeof(addr6)) != 0);
            ifp->has_ll = 1;
            ifp->ll_addr = addr6;
            if (ll_changed && ifp->state != STATE_IDLE) {
                log_msg(&g_cfg, 0, "%s: link-local address changed, resetting state", ifp->name);
                stop_iface_state(ifp, 0);
            }
            evaluate_iface_readiness(ifp, now);
            g_status_dirty = 1;
        } else if (!is_new && ifp->has_ll &&
                   memcmp(&ifp->ll_addr, &addr6, sizeof(addr6)) == 0) {
            ifp->has_ll = 0;
            memset(&ifp->ll_addr, 0, sizeof(ifp->ll_addr));
            stop_iface_state(ifp, 0);
            g_status_dirty = 1;
        }
        return;
    }

    if (IN6_IS_ADDR_MULTICAST(&addr6) || IN6_IS_ADDR_LOOPBACK(&addr6) ||
        IN6_IS_ADDR_UNSPECIFIED(&addr6)) {
        return;
    }

    /* Monitor our own leased /128 for DAD failure or external removal */
    if (ifp->active_lease.has_addr &&
        memcmp(&addr6, &ifp->active_lease.addr, sizeof(addr6)) == 0) {
        if (is_new && !(flags32 & IFA_F_DADFAILED)) {
            if (g_resync_in_progress) g_resync_seen_lease[idx] = 1;
        } else if (is_new && (flags32 & IFA_F_DADFAILED)) {
            char astr[INET6_ADDRSTRLEN];
            inet_ntop(AF_INET6, &addr6, astr, sizeof(astr));
            log_msg(&g_cfg, 0, "%s: DAD failed for leased %s/128, sending DECLINE and restarting SOLICIT",
                    ifp->name, astr);
            if (ifp->active_lease.server_duid_len > 0 && ensure_iface_sock(ifp) == 0) {
                uint8_t dpkt[512];
                gen_xid(ifp->xid);
                struct dhcp6_ia_hint hint;
                memset(&hint, 0, sizeof(hint));
                hint.addr = ifp->active_lease.addr;
                hint.has_addr = 1;
                size_t dlen = dhcp6_build_message(dpkt, sizeof(dpkt), DHCP6_DECLINE, ifp->xid,
                                                  g_meta.client_duid, g_meta.client_duid_len,
                                                  ifp->active_lease.server_duid,
                                                  ifp->active_lease.server_duid_len,
                                                  ifp->iaid, &hint, 0, 0);
                if (dlen > 0) {
                    dhcp6_send_packet(ifp->sock_fd, ifp->use_packet, ifp->ifindex,
                                      &ifp->ll_addr, dpkt, dlen);
                }
            }
            clear_active_lease_addr(ifp);
            if (ifp->managed && (ifp->flags & IFF_UP) &&
                (ifp->flags & IFF_LOWER_UP) && ifp->has_ll) {
                start_discovery_for_iface(ifp, now);
                if (ifp->state == STATE_SOLICIT) ifp->next_tx_ms = now + 500ULL;
            } else {
                stop_iface_state(ifp, 0);
            }
        } else if (!is_new &&
                   (ifp->state == STATE_BOUND || ifp->state == STATE_RENEW ||
                    ifp->state == STATE_REBIND)) {
            char astr[INET6_ADDRSTRLEN];
            inet_ntop(AF_INET6, &addr6, astr, sizeof(astr));
            log_msg(&g_cfg, 0, "%s: leased %s/128 removed externally, restarting discovery",
                    ifp->name, astr);
            remove_lease_marker(&g_cfg, ifp->name);
            memset(&ifp->active_lease, 0, sizeof(ifp->active_lease));
            ifp->bound_at_ms = 0;
            ifp->acquired_epoch = 0;
            ifp->infinite_lease = 0;
            ifp->t1_ms = 0;
            ifp->t2_ms = 0;
            ifp->expire_ms = 0;
            ifp->dns_nat_failed = 0;
            sync_iface_dns_nat(&g_cfg, ifp);
            if (ifp->managed && (ifp->flags & IFF_UP) &&
                (ifp->flags & IFF_LOWER_UP) && ifp->has_ll) {
                start_discovery_for_iface(ifp, now);
                if (ifp->state == STATE_SOLICIT) ifp->next_tx_ms = now + 500ULL;
            } else {
                stop_iface_state(ifp, 0);
            }
        }
        return;
    }

    if (ifa.ifa_prefixlen == 128) {
        return;
    }

    if (is_new && (flags32 & (IFA_F_TENTATIVE | IFA_F_DADFAILED)) == 0) {
        int exists = 0;
        for (int i = 0; i < ifp->slaac_count; i++) {
            if (memcmp(&ifp->slaac_addrs[i], &addr6, sizeof(addr6)) == 0) {
                if (ifp->slaac_prefixlen[i] != ifa.ifa_prefixlen) {
                    ifp->slaac_prefixlen[i] = ifa.ifa_prefixlen;
                    g_status_dirty = 1;
                }
                exists = 1;
                break;
            }
        }
        if (!exists && ifp->slaac_count < MAX_SLAAC_ADDRS) {
            ifp->slaac_addrs[ifp->slaac_count] = addr6;
            ifp->slaac_prefixlen[ifp->slaac_count] = ifa.ifa_prefixlen;
            ifp->slaac_count++;
            g_status_dirty = 1;
        }
    } else if (!is_new) {
        for (int i = 0; i < ifp->slaac_count; i++) {
            if (memcmp(&ifp->slaac_addrs[i], &addr6, sizeof(addr6)) == 0) {
                int last = --ifp->slaac_count;
                ifp->slaac_addrs[i] = ifp->slaac_addrs[last];
                ifp->slaac_prefixlen[i] = ifp->slaac_prefixlen[last];
                g_status_dirty = 1;
                break;
            }
        }
    }
}

static void handle_rt_route(const struct nlmsghdr *hdr, const uint8_t *msg_bytes) {
    if (hdr->nlmsg_len < NLMSG_LENGTH(sizeof(struct rtmsg))) return;
    struct rtmsg rtm;
    memcpy(&rtm, msg_bytes + NLMSG_HDRLEN, sizeof(rtm));
    if (rtm.rtm_family != AF_INET6 || rtm.rtm_protocol == RTPROT_DHCP6NA) return;

    int oif = 0;
    size_t attr_off = NLMSG_ALIGN(NLMSG_HDRLEN + sizeof(struct rtmsg));
    size_t attr_rem = (hdr->nlmsg_len > attr_off) ? (hdr->nlmsg_len - attr_off) : 0;
    const uint8_t *aptr = msg_bytes + attr_off;

    while (attr_rem >= sizeof(struct rtattr)) {
        struct rtattr rta;
        memcpy(&rta, aptr, sizeof(rta));
        if (rta.rta_len < sizeof(struct rtattr) || rta.rta_len > attr_rem) break;
        if (rta.rta_type == RTA_OIF && rta.rta_len >= RTA_LENGTH(sizeof(uint32_t))) {
            uint32_t v = 0;
            memcpy(&v, aptr + RTA_LENGTH(0), sizeof(v));
            oif = (int)v;
            break;
        }
        size_t astep = RTA_ALIGN(rta.rta_len);
        if (astep > attr_rem) break;
        aptr += astep;
        attr_rem -= astep;
    }

    if (oif <= 0) return;
    int idx = find_iface_idx(oif);
    if (idx < 0) return;
    struct dhcp6_iface *ifp = &g_ifaces[idx];
    if (iface_has_active_lease(ifp)) {
        if (hdr->nlmsg_type == RTM_DELROUTE && rtm.rtm_dst_len == 0) {
            ifp->default_route_ok = 0;
            ifp->own_default_route = 0;
            sync_routes_for_iface(ifp);
        } else if (hdr->nlmsg_type == RTM_NEWROUTE && !ifp->default_route_ok) {
            sync_routes_for_iface(ifp);
        }
    }
}

static void drain_rt_netlink(int wait_initial_dump) {
    uint8_t buf[32768];
    int keep_reading = 1;

    while (keep_reading) {
        if (wait_initial_dump) {
            struct pollfd pfd = { .fd = g_rt_nl_fd, .events = POLLIN };
            int pr = poll(&pfd, 1, 500);
            if (pr < 0 && errno == EINTR) continue;
            if (pr <= 0) break;
        }

        ssize_t n = recv(g_rt_nl_fd, buf, sizeof(buf), 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            if (errno == EINTR) continue;
            if (errno == ENOBUFS) {
                log_msg(&g_cfg, 0, "NETLINK_ROUTE buffer overflow (ENOBUFS); scheduling resync");
                g_nl_resync_needed = 1;
                break;
            }
            break;
        }
        if (n == 0) break;

        uint64_t now = now_boot_ms();
        size_t rem = (size_t)n;
        const uint8_t *cur = buf;
        int saw_done = 0;

        while (rem >= sizeof(struct nlmsghdr)) {
            struct nlmsghdr hdr;
            memcpy(&hdr, cur, sizeof(hdr));
            if (hdr.nlmsg_len < sizeof(struct nlmsghdr) || hdr.nlmsg_len > rem) break;

            if (hdr.nlmsg_type == NLMSG_DONE || hdr.nlmsg_type == NLMSG_ERROR) {
                saw_done = 1;
            } else if (hdr.nlmsg_type == RTM_NEWLINK || hdr.nlmsg_type == RTM_DELLINK) {
                handle_rt_newlink(&hdr, cur, now);
            } else if (hdr.nlmsg_type == RTM_NEWADDR || hdr.nlmsg_type == RTM_DELADDR) {
                handle_rt_addr(&hdr, cur, now);
            } else if (hdr.nlmsg_type == RTM_NEWROUTE || hdr.nlmsg_type == RTM_DELROUTE) {
                handle_rt_route(&hdr, cur);
            }

            size_t step = NLMSG_ALIGN(hdr.nlmsg_len);
            if (step > rem) break;
            cur += step;
            rem -= step;
        }

        if (wait_initial_dump && saw_done) break;
    }
}

static void perform_nl_resync(void) {
    g_nl_resync_needed = 0;
    g_resync_in_progress = 1;
    memset(g_resync_seen_link, 0, sizeof(g_resync_seen_link));
    memset(g_resync_seen_ll, 0, sizeof(g_resync_seen_ll));
    memset(g_resync_seen_lease, 0, sizeof(g_resync_seen_lease));

    int prev_ipv4[MAX_IFACES];
    memset(prev_ipv4, 0, sizeof(prev_ipv4));

    for (int i = 0; i < g_iface_count; i++) {
        if (!g_ifaces[i].active) continue;
        prev_ipv4[i] = g_ifaces[i].has_ipv4;
        g_ipv4[i].count = 0;
        g_ifaces[i].has_ipv4 = 0;
        g_ifaces[i].slaac_count = 0;
    }

    if (nl_send_dump(g_rt_nl_fd, RTM_GETLINK, AF_UNSPEC) == 0) drain_rt_netlink(1);
    if (nl_send_dump(g_rt_nl_fd, RTM_GETADDR, AF_INET) == 0) drain_rt_netlink(1);
    if (nl_send_dump(g_rt_nl_fd, RTM_GETADDR, AF_INET6) == 0) drain_rt_netlink(1);

    g_resync_in_progress = 0;

    if (!g_nl_resync_needed) {
        uint64_t now_resync = now_boot_ms();
        for (int i = 0; i < g_iface_count; i++) {
            struct dhcp6_iface *ifp = &g_ifaces[i];
            if (!ifp->active) continue;
            if (!g_resync_seen_link[i]) {
                stop_iface_state(ifp, 0);
                ifp->active = 0;
            } else if (ifp->has_ll && !g_resync_seen_ll[i]) {
                ifp->has_ll = 0;
                memset(&ifp->ll_addr, 0, sizeof(ifp->ll_addr));
                stop_iface_state(ifp, 0);
            } else {
                if (iface_has_active_lease(ifp) && !g_resync_seen_lease[i]) {
                    char astr[INET6_ADDRSTRLEN];
                    inet_ntop(AF_INET6, &ifp->active_lease.addr, astr, sizeof(astr));
                    log_msg(&g_cfg, 0, "%s: leased %s/128 missing after netlink resync, restarting discovery",
                            ifp->name, astr);
                    remove_lease_marker(&g_cfg, ifp->name);
                    memset(&ifp->active_lease, 0, sizeof(ifp->active_lease));
                    ifp->bound_at_ms = 0;
                    ifp->acquired_epoch = 0;
                    ifp->infinite_lease = 0;
                    ifp->t1_ms = 0;
                    ifp->t2_ms = 0;
                    ifp->expire_ms = 0;
                    ifp->dns_nat_failed = 0;
                    sync_iface_dns_nat(&g_cfg, ifp);
                    if (ifp->managed && (ifp->flags & IFF_UP) &&
                        (ifp->flags & IFF_LOWER_UP) && ifp->has_ll) {
                        start_discovery_for_iface(ifp, now_resync);
                        if (ifp->state == STATE_SOLICIT) ifp->next_tx_ms = now_resync + 500ULL;
                    } else {
                        stop_iface_state(ifp, 0);
                    }
                }
                if (prev_ipv4[i] != ifp->has_ipv4) {
                    sync_iface_dns_nat(&g_cfg, ifp);
                }
            }
        }
    }
    g_status_dirty = 1;
}

static void drain_ra_socket(void) {
    for (;;) {
        int ifindex = 0;
        struct dhcp6_ra_info ra;
        int rc = icmp6_recv_ra(g_ra_fd, &ifindex, &ra);
        if (rc < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            if (errno == EINTR) continue;
            break;
        }
        if (rc == 0) continue;

        int idx = find_iface_idx(ifindex);
        if (idx < 0) continue;
        struct dhcp6_iface *ifp = &g_ifaces[idx];

        uint64_t now = now_boot_ms();
        ra.last_seen_epoch = time(NULL);
        ra.last_seen_ms = now;
        ifp->next_rs_ms = 0;

        int router_changed = dhcp6_update_ra_state(ifp, &ra, now);
        ifp->stats.ra_received++;
        g_status_dirty = 1;

        log_msg(&g_cfg, 1, "%s: RA received (M=%d O=%d A=%d RDNSS=%d lft=%u, agg M=%d A=%d lft=%u)",
                ifp->name, ra.m_flag, ra.o_flag, ra.a_flag, ra.has_rdnss,
                (unsigned int)ra.router_lifetime,
                ifp->ra.m_flag, ifp->ra.a_flag, (unsigned int)ifp->ra.router_lifetime);

        if (!ifp->managed || !ifp->has_ll ||
            !(ifp->flags & IFF_UP) || !(ifp->flags & IFF_LOWER_UP)) {
            continue;
        }

        if (router_changed && iface_has_active_lease(ifp)) {
            enter_confirm(ifp, now);
        } else if (ifp->state == STATE_DORMANT) {
            if (ifp->ra.m_flag) {
                if (!ifp->m1_no_offer || now >= ifp->m1_dormant_until_ms) {
                    enter_solicit(ifp, now, 0);
                }
            } else if (g_cfg.probe_m0 == PROBE_M0_STRICT) {
                ifp->probe_deadline_ms = 0;
            }
        } else if (ifp->state == STATE_SOLICIT) {
            if (ifp->ra.m_flag && ifp->probe_deadline_ms > 0) {
                /* Network turned out to have M=1 after all */
                ifp->probe_deadline_ms = 0;
            } else if (!ifp->ra.m_flag) {
                if (g_cfg.probe_m0 == PROBE_M0_STRICT) {
                    enter_dormant(ifp);
                } else if (ifp->probe_deadline_ms == 0) {
                    ifp->probe_attempts = 1;
                    ifp->probe_deadline_ms = now + 4000ULL;
                }
            }
        }

        if (iface_has_active_lease(ifp)) {
            sync_routes_for_iface(ifp);
            sync_iface_dns_nat(&g_cfg, ifp);
        }
    }
}

static void handle_dhcp6_rx(struct dhcp6_iface *ifp) {
    for (;;) {
        uint8_t rbuf[MAX_PKT_SIZE];
        ssize_t rlen = dhcp6_recv_packet(ifp->sock_fd, ifp->use_packet,
                                         &ifp->ll_addr, rbuf, sizeof(rbuf));
        if (rlen < 0) break;
        if (rlen == 0) continue;

        uint8_t rtype = 0;
        uint8_t rxid[3];
        struct dhcp6_lease parsed;
        if (dhcp6_parse_message(rbuf, (size_t)rlen, &rtype, rxid,
                                g_meta.client_duid, g_meta.client_duid_len,
                                ifp->iaid, &parsed) != 0) {
            continue;
        }
        if (memcmp(rxid, ifp->xid, 3) != 0) continue;

        uint64_t now = now_boot_ms();

        if (rtype == DHCP6_ADVERTISE) ifp->stats.rx_advertise++;
        else if (rtype == DHCP6_REPLY) ifp->stats.rx_reply++;

        if (ifp->state == STATE_CONFIRM && rtype == DHCP6_REPLY) {
            if (parsed.server_duid_len == 0 || !parsed.has_status_code) {
                continue;
            }
            if (parsed.status_code == STATUS_SUCCESS) {
                log_msg(&g_cfg, 0, "%s: CONFIRM succeeded, keeping lease", ifp->name);
                if (!ifp->infinite_lease && now >= ifp->t1_ms) {
                    ifp->state = STATE_RENEW;
                    gen_xid(ifp->xid);
                    ifp->state_start_ms = now;
                    ifp->next_tx_ms = now;
                    ifp->tx_backoff_ms = 2000ULL;
                } else {
                    ifp->state = STATE_BOUND;
                    close_iface_sock(ifp);
                }
                g_status_dirty = 1;
                return;
            } else {
                log_msg(&g_cfg, 0, "%s: CONFIRM rejected (status=%u), restarting discovery",
                        ifp->name, (unsigned int)parsed.status_code);
                clear_active_lease_addr(ifp);
                start_discovery_for_iface(ifp, now);
                return;
            }
        }

        if (ifp->state == STATE_SOLICIT && rtype == DHCP6_REPLY &&
            parsed.rapid_commit && parsed.server_duid_len > 0 &&
            parsed.status_code == STATUS_SUCCESS &&
            parsed.has_addr && parsed.vlft > 0 &&
            !IN6_IS_ADDR_UNSPECIFIED(&parsed.addr)) {
            apply_bound_lease(ifp, &parsed, "bound", now);
            return;
        }

        if (ifp->state == STATE_SOLICIT && rtype == DHCP6_ADVERTISE &&
            parsed.server_duid_len > 0 &&
            parsed.status_code == STATUS_SUCCESS &&
            parsed.has_addr && parsed.vlft > 0 &&
            !IN6_IS_ADDR_UNSPECIFIED(&parsed.addr)) {
            char astr[INET6_ADDRSTRLEN];
            fmt_ip6_or_none(parsed.has_addr, &parsed.addr, astr, sizeof(astr));
            log_msg(&g_cfg, 1,
                    "%s: ADVERTISE pref=%d addr=%s plft=%u vlft=%u t1=%u t2=%u sduid_len=%zu dns=%d",
                    ifp->name, parsed.preference, astr, parsed.plft, parsed.vlft,
                    parsed.t1, parsed.t2, parsed.server_duid_len, parsed.dns_count);
            ifp->probe_deadline_ms = 0;
            if (!ifp->have_offer || parsed.preference > ifp->best_offer.preference) {
                ifp->best_offer = parsed;
            }
            if (parsed.preference == 255) {
                ifp->state = STATE_REQUEST;
                ifp->have_offer = 0;
                ifp->req_retries = 0;
                gen_xid(ifp->xid);
                ifp->state_start_ms = now;
                ifp->next_tx_ms = now;
                ifp->tx_backoff_ms = 1000ULL;
                g_status_dirty = 1;
                log_msg(&g_cfg, 1, "%s: received ADVERTISE (pref=255), sending REQUEST", ifp->name);
            } else if (!ifp->have_offer) {
                ifp->have_offer = 1;
                ifp->offer_deadline_ms = now + 150ULL;
                g_status_dirty = 1;
                log_msg(&g_cfg, 1, "%s: received ADVERTISE (pref=%d)", ifp->name, parsed.preference);
            }
            continue;
        }

        if ((ifp->state == STATE_REQUEST || ifp->state == STATE_RENEW ||
             ifp->state == STATE_REBIND) && rtype == DHCP6_REPLY) {
            int server_ok = 0;
            if (ifp->state == STATE_REQUEST) {
                server_ok = (parsed.server_duid_len > 0 &&
                             parsed.server_duid_len == ifp->best_offer.server_duid_len &&
                             memcmp(parsed.server_duid, ifp->best_offer.server_duid,
                                    ifp->best_offer.server_duid_len) == 0);
            } else if (ifp->state == STATE_RENEW) {
                server_ok = (parsed.server_duid_len > 0 &&
                             parsed.server_duid_len == ifp->active_lease.server_duid_len &&
                             memcmp(parsed.server_duid, ifp->active_lease.server_duid,
                                    ifp->active_lease.server_duid_len) == 0);
            } else {
                server_ok = (parsed.server_duid_len > 0);
            }
            if (!server_ok) continue;

            if (parsed.status_code != STATUS_SUCCESS) {
                if (ifp->state == STATE_REQUEST) {
                    char req_s[INET6_ADDRSTRLEN], rep_s[INET6_ADDRSTRLEN], hex[224];
                    fmt_ip6_or_none(ifp->best_offer.has_addr, &ifp->best_offer.addr,
                                    req_s, sizeof(req_s));
                    fmt_ip6_or_none(parsed.has_addr, &parsed.addr, rep_s, sizeof(rep_s));
                    format_hex_prefix(rbuf, (size_t)rlen, hex, sizeof(hex));
                    log_msg(&g_cfg, 0,
                            "%s: REQUEST rejected (status=%u req_addr=%s reply_addr=%s vlft=%u fail=%d raw=%s)",
                            ifp->name, (unsigned int)parsed.status_code, req_s, rep_s,
                            parsed.vlft, ifp->req_fail_count + 1, hex);
                    restart_solicit_after_failure(ifp, now);
                    return;
                }
                if (parsed.status_code == STATUS_NO_BINDING ||
                    parsed.status_code == STATUS_NOT_ON_LINK) {
                    log_msg(&g_cfg, 0, "%s: %s returned status=%u, restarting discovery",
                            ifp->name, dhcp6_state_str(ifp->state),
                            (unsigned int)parsed.status_code);
                    clear_active_lease_addr(ifp);
                    start_discovery_for_iface(ifp, now);
                    return;
                }
                if (ifp->state == STATE_RENEW) {
                    log_msg(&g_cfg, 0, "%s: RENEW rejected (status=%u), entering REBIND",
                            ifp->name, (unsigned int)parsed.status_code);
                    ifp->state = STATE_REBIND;
                    gen_xid(ifp->xid);
                    ifp->state_start_ms = now;
                    ifp->next_tx_ms = now;
                    ifp->tx_backoff_ms = 2000ULL;
                    g_status_dirty = 1;
                    return;
                }
                log_msg(&g_cfg, 0, "%s: REBIND rejected (status=%u), restarting SOLICIT",
                        ifp->name, (unsigned int)parsed.status_code);
                clear_active_lease_addr(ifp);
                restart_solicit_after_failure(ifp, now);
                return;
            }

            if (parsed.status_code == STATUS_SUCCESS &&
                parsed.has_addr && parsed.vlft == 0) {
                char req_s[INET6_ADDRSTRLEN], rep_s[INET6_ADDRSTRLEN], hex[224];
                const struct in6_addr *req_a = (ifp->state == STATE_REQUEST)
                                               ? &ifp->best_offer.addr : &ifp->active_lease.addr;
                int has_req = (ifp->state == STATE_REQUEST)
                              ? ifp->best_offer.has_addr : ifp->active_lease.has_addr;
                fmt_ip6_or_none(has_req, req_a, req_s, sizeof(req_s));
                fmt_ip6_or_none(parsed.has_addr, &parsed.addr, rep_s, sizeof(rep_s));
                format_hex_prefix(rbuf, (size_t)rlen, hex, sizeof(hex));
                log_msg(&g_cfg, 0,
                        "%s: REPLY vlft=0 (state=%s req_addr=%s reply_addr=%s plft=%u t1=%u t2=%u fail=%d raw=%s)",
                        ifp->name, dhcp6_state_str(ifp->state), req_s, rep_s,
                        parsed.plft, parsed.t1, parsed.t2, ifp->req_fail_count + 1, hex);
                clear_active_lease_addr(ifp);
                restart_solicit_after_failure(ifp, now);
                return;
            }

            if (ifp->state == STATE_REQUEST && parsed.status_code == STATUS_SUCCESS &&
                !parsed.has_addr) {
                char hex[224];
                format_hex_prefix(rbuf, (size_t)rlen, hex, sizeof(hex));
                log_msg(&g_cfg, 0,
                        "%s: REPLY missing IAADDR (state=%s status=%u has_addr=0 fail=%d raw=%s)",
                        ifp->name, dhcp6_state_str(ifp->state),
                        (unsigned int)parsed.status_code, ifp->req_fail_count + 1, hex);
                restart_solicit_after_failure(ifp, now);
                return;
            }

            if (parsed.status_code == STATUS_SUCCESS &&
                parsed.has_addr && parsed.vlft > 0 &&
                !IN6_IS_ADDR_UNSPECIFIED(&parsed.addr)) {
                const char *ev = (ifp->state == STATE_RENEW) ? "renew" :
                                 (ifp->state == STATE_REBIND) ? "rebind" : "bound";
                apply_bound_lease(ifp, &parsed, ev, now);
                return;
            }
        }
    }
}

static uint64_t apply_rfc8415_jitter(uint64_t base_ms) {
    uint64_t factor = 900ULL + ((uint64_t)(unsigned int)rand() % 201ULL);
    uint64_t res = (base_ms * factor) / 1000ULL;
    return (res > 0ULL) ? res : 1ULL;
}

static void transmit_for_iface(struct dhcp6_iface *ifp, uint64_t now) {
    if (ensure_iface_sock(ifp) != 0) {
        ifp->next_tx_ms = now + 30000ULL;
        return;
    }

    uint8_t pkt[512];
    uint16_t elapsed_cs = dhcp6_elapsed_cs(ifp->state_start_ms, now);
    uint8_t mtype = DHCP6_SOLICIT;
    const uint8_t *sduid = NULL;
    size_t sduid_len = 0;
    struct dhcp6_ia_hint hint;
    memset(&hint, 0, sizeof(hint));
    const struct dhcp6_ia_hint *ia_hint = NULL;
    int want_rc = 0;
    int omit_iaaddr = 0;

    if (ifp->state == STATE_SOLICIT) {
        mtype = DHCP6_SOLICIT;
        want_rc = (ifp->req_fail_count == 0) ? 1 : 0;
        ifp->solicit_tx_count++;
        ifp->stats.tx_solicit++;
    } else if (ifp->state == STATE_REQUEST) {
        mtype = DHCP6_REQUEST;
        sduid = ifp->best_offer.server_duid;
        sduid_len = ifp->best_offer.server_duid_len;
        omit_iaaddr = (ifp->req_fail_count >= 2 && (ifp->req_fail_count % 2) == 0);
        if (!omit_iaaddr) {
            hint.addr = ifp->best_offer.addr;
            hint.has_addr = ifp->best_offer.has_addr;
            hint.t1 = ifp->best_offer.t1;
            hint.t2 = ifp->best_offer.t2;
            hint.plft = ifp->best_offer.plft;
            hint.vlft = ifp->best_offer.vlft;
            ia_hint = &hint;
        }
        ifp->req_retries++;
        ifp->stats.tx_request++;
    } else if (ifp->state == STATE_CONFIRM) {
        mtype = DHCP6_CONFIRM;
        hint.addr = ifp->active_lease.addr;
        hint.has_addr = 1;
        ia_hint = &hint;
        ifp->confirm_retries++;
        ifp->stats.tx_confirm++;
    } else if (ifp->state == STATE_RENEW) {
        mtype = DHCP6_RENEW;
        sduid = ifp->active_lease.server_duid;
        sduid_len = ifp->active_lease.server_duid_len;
        hint.addr = ifp->active_lease.addr;
        hint.has_addr = 1;
        hint.t1 = ifp->active_lease.t1;
        hint.t2 = ifp->active_lease.t2;
        hint.plft = ifp->active_lease.plft;
        hint.vlft = ifp->active_lease.vlft;
        ia_hint = &hint;
        ifp->stats.tx_renew++;
    } else if (ifp->state == STATE_REBIND) {
        mtype = DHCP6_REBIND;
        hint.addr = ifp->active_lease.addr;
        hint.has_addr = 1;
        hint.t1 = ifp->active_lease.t1;
        hint.t2 = ifp->active_lease.t2;
        hint.plft = ifp->active_lease.plft;
        hint.vlft = ifp->active_lease.vlft;
        ia_hint = &hint;
        ifp->stats.tx_rebind++;
    }

    size_t plen = dhcp6_build_message(pkt, sizeof(pkt), mtype, ifp->xid,
                                      g_meta.client_duid, g_meta.client_duid_len,
                                      sduid, sduid_len, ifp->iaid, ia_hint,
                                      elapsed_cs, want_rc);
    if (plen > 0) {
        if (dhcp6_send_packet(ifp->sock_fd, ifp->use_packet, ifp->ifindex,
                              &ifp->ll_addr, pkt, plen) == 0) {
            if (mtype == DHCP6_SOLICIT) {
                log_msg(&g_cfg, 1, "%s: sent msg_type=1 (rc=%d)", ifp->name, want_rc);
            } else if (mtype == DHCP6_REQUEST) {
                log_msg(&g_cfg, 1,
                        "%s: sent msg_type=3 (omit_iaaddr=%d plft=%u vlft=%u)",
                        ifp->name, omit_iaaddr,
                        ia_hint ? ia_hint->plft : 0U,
                        ia_hint ? ia_hint->vlft : 0U);
            } else {
                log_msg(&g_cfg, 1, "%s: sent msg_type=%u", ifp->name, (unsigned int)mtype);
            }
        } else {
            log_msg(&g_cfg, 0, "%s: failed to send msg_type=%u: %s",
                    ifp->name, (unsigned int)mtype, strerror(errno));
        }
    }

    if (ifp->state == STATE_SOLICIT && ifp->probe_deadline_ms > 0) {
        /* Quick M=0 probe: 0s and 2s */
        ifp->next_tx_ms = now + 2000ULL;
    } else {
        ifp->next_tx_ms = now + apply_rfc8415_jitter(ifp->tx_backoff_ms);
        uint64_t max_rt = (ifp->state == STATE_SOLICIT) ? 3600000ULL : 600000ULL;
        ifp->tx_backoff_ms *= 2ULL;
        if (ifp->tx_backoff_ms > max_rt) ifp->tx_backoff_ms = max_rt;
    }
    g_status_dirty = 1;
}

static void process_timers(uint64_t now) {
    for (int i = 0; i < g_iface_count; i++) {
        struct dhcp6_iface *ifp = &g_ifaces[i];
        if (!ifp->active || !ifp->managed || ifp->state == STATE_IDLE) continue;

        if (!ifp->ra.received && ifp->next_rs_ms > 0 && now >= ifp->next_rs_ms) {
            if (ifp->rs_count < MAX_RS_TRIES && g_ra_fd >= 0 &&
                (ifp->flags & IFF_UP) && (ifp->flags & IFF_LOWER_UP) && ifp->has_ll) {
                if (icmp6_send_rs(g_ra_fd, ifp->ifindex,
                                  (ifp->arptype == ARPHRD_ETHER) ? ifp->mac : NULL) < 0) {
                    log_msg(&g_cfg, 1, "%s: RS retry %d failed: %s",
                            ifp->name, ifp->rs_count + 1, strerror(errno));
                }
                ifp->rs_count++;
                ifp->next_rs_ms = (ifp->rs_count < MAX_RS_TRIES) ? (now + RS_INTERVAL_MS) : 0ULL;
            } else {
                ifp->next_rs_ms = 0ULL;
            }
        }

        if (ifp->state == STATE_DORMANT) {
            if (ifp->probe_deadline_ms > 0 && now >= ifp->probe_deadline_ms) {
                ifp->probe_deadline_ms = 0;
                if (ifp->ra.received && !ifp->ra.m_flag && g_cfg.probe_m0 == PROBE_M0_STRICT) {
                    enter_dormant(ifp);
                } else if (g_cfg.probe_m0 == PROBE_M0_ONCE && ifp->probe_attempts == 0) {
                    enter_solicit(ifp, now, 1);
                }
            }
            continue;
        }

        if (ifp->state == STATE_SOLICIT) {
            if (ifp->have_offer && now >= ifp->offer_deadline_ms) {
                ifp->state = STATE_REQUEST;
                ifp->have_offer = 0;
                ifp->req_retries = 0;
                gen_xid(ifp->xid);
                ifp->state_start_ms = now;
                ifp->next_tx_ms = now;
                ifp->tx_backoff_ms = 1000ULL;
                g_status_dirty = 1;
                log_msg(&g_cfg, 1, "%s: selected ADVERTISE (pref=%d), sending REQUEST",
                        ifp->name, ifp->best_offer.preference);
            } else if (ifp->probe_deadline_ms > 0 && now >= ifp->probe_deadline_ms) {
                log_msg(&g_cfg, 1, "%s: no DHCPv6 response to M=0 probe", ifp->name);
                enter_dormant(ifp);
                continue;
            } else if (!ifp->have_offer && ifp->probe_deadline_ms == 0 &&
                       ifp->solicit_tx_count >= MAX_M1_SOLICIT_TRIES &&
                       ifp->next_tx_ms > 0 && now >= ifp->next_tx_ms) {
                log_msg(&g_cfg, 0,
                        "%s: no DHCPv6 response after %d SOLICITs, entering DORMANT",
                        ifp->name, ifp->solicit_tx_count);
                ifp->m1_no_offer = 1;
                ifp->m1_dormant_until_ms = now + M1_DORMANT_COOLDOWN_MS;
                enter_dormant(ifp);
                continue;
            }
        } else if (ifp->state == STATE_BOUND) {
            if (!ifp->infinite_lease && now >= ifp->t1_ms) {
                if (ensure_iface_sock(ifp) == 0) {
                    ifp->state = STATE_RENEW;
                    gen_xid(ifp->xid);
                    ifp->state_start_ms = now;
                    ifp->next_tx_ms = now;
                    ifp->tx_backoff_ms = 2000ULL;
                    g_status_dirty = 1;
                    log_msg(&g_cfg, 1, "%s: T1 reached, entering RENEW", ifp->name);
                } else {
                    ifp->t1_ms = now + 5000ULL;
                }
            }
        } else if (ifp->state == STATE_RENEW) {
            if (!ifp->infinite_lease && now >= ifp->t2_ms) {
                ifp->state = STATE_REBIND;
                gen_xid(ifp->xid);
                ifp->state_start_ms = now;
                ifp->next_tx_ms = now;
                ifp->tx_backoff_ms = 2000ULL;
                g_status_dirty = 1;
                log_msg(&g_cfg, 1, "%s: T2 reached, entering REBIND", ifp->name);
            }
        } else if (ifp->state == STATE_REBIND) {
            if (!ifp->infinite_lease && now >= ifp->expire_ms) {
                log_msg(&g_cfg, 0, "%s: lease expired, returning to SOLICIT", ifp->name);
                clear_active_lease_addr(ifp);
                enter_solicit(ifp, now, 0);
            }
        }

        if (ifp->state == STATE_REQUEST && ifp->req_retries >= MAX_REQUEST_RETRY &&
            now >= ifp->next_tx_ms) {
            log_msg(&g_cfg, 0, "%s: REQUEST timed out, returning to SOLICIT (fail=%d)",
                    ifp->name, ifp->req_fail_count + 1);
            restart_solicit_after_failure(ifp, now);
        } else if (ifp->state == STATE_CONFIRM && ifp->confirm_retries >= MAX_CONFIRM_RETRY &&
                   now >= ifp->next_tx_ms) {
            log_msg(&g_cfg, 0, "%s: CONFIRM timed out, restarting discovery", ifp->name);
            clear_active_lease_addr(ifp);
            start_discovery_for_iface(ifp, now);
        }

        if (ifp->state != STATE_IDLE && ifp->state != STATE_DORMANT &&
            ifp->state != STATE_BOUND &&
            !(ifp->state == STATE_SOLICIT && ifp->have_offer) &&
            ifp->next_tx_ms > 0 && now >= ifp->next_tx_ms) {
            transmit_for_iface(ifp, now);
        }
    }
}

static uint64_t compute_next_deadline_ms(void) {
    uint64_t earliest = 0;

    for (int i = 0; i < g_iface_count; i++) {
        const struct dhcp6_iface *ifp = &g_ifaces[i];
        if (!ifp->active || !ifp->managed || ifp->state == STATE_IDLE) continue;

        uint64_t cand = 0;
        switch (ifp->state) {
            case STATE_DORMANT:
                cand = ifp->probe_deadline_ms;
                break;
            case STATE_SOLICIT:
                if (ifp->have_offer) {
                    cand = ifp->offer_deadline_ms;
                } else {
                    cand = ifp->next_tx_ms;
                    if (ifp->probe_deadline_ms > 0 &&
                        (cand == 0 || ifp->probe_deadline_ms < cand)) {
                        cand = ifp->probe_deadline_ms;
                    }
                }
                break;
            case STATE_REQUEST:
            case STATE_CONFIRM:
                cand = ifp->next_tx_ms;
                break;
            case STATE_BOUND:
                if (!ifp->infinite_lease) cand = ifp->t1_ms;
                break;
            case STATE_RENEW:
                cand = ifp->next_tx_ms;
                if (!ifp->infinite_lease && ifp->t2_ms > 0 &&
                    (cand == 0 || ifp->t2_ms < cand)) {
                    cand = ifp->t2_ms;
                }
                break;
            case STATE_REBIND:
                cand = ifp->next_tx_ms;
                if (!ifp->infinite_lease && ifp->expire_ms > 0 &&
                    (cand == 0 || ifp->expire_ms < cand)) {
                    cand = ifp->expire_ms;
                }
                break;
            default:
                break;
        }

        if (!ifp->ra.received && ifp->next_rs_ms > 0 &&
            (cand == 0 || ifp->next_rs_ms < cand)) {
            cand = ifp->next_rs_ms;
        }

        if (cand > 0 && (earliest == 0 || cand < earliest)) {
            earliest = cand;
        }
    }
    if (g_cfg.oneshot && g_oneshot_deadline_ms > 0 &&
        (earliest == 0 || g_oneshot_deadline_ms < earliest)) {
        earliest = g_oneshot_deadline_ms;
    }
    return earliest;
}

static void arm_timerfd(uint64_t deadline_ms) {
    if (g_timer_fd < 0) return;
    struct itimerspec its;
    memset(&its, 0, sizeof(its));

    if (deadline_ms > 0) {
        its.it_value.tv_sec = (time_t)(deadline_ms / 1000ULL);
        its.it_value.tv_nsec = (long)((deadline_ms % 1000ULL) * 1000000ULL);
        if (its.it_value.tv_sec == 0 && its.it_value.tv_nsec == 0) {
            its.it_value.tv_nsec = 1000000L;
        }
    }
    timerfd_settime(g_timer_fd, TFD_TIMER_ABSTIME, &its, NULL);
}

static void handle_reload_signal(uint64_t now) {
    log_msg(&g_cfg, 0, "Reloading configuration");
    int prev_force_raw = g_cfg.force_raw;
    enum probe_m0_mode prev_probe_m0 = g_cfg.probe_m0;
    enum iface_disc_mode prev_iface_mode = g_cfg.iface_mode;
    int prev_custom_count = g_cfg.custom_iface_count;
    char prev_custom_ifaces[MAX_CUSTOM_IFACES][IFNAMSIZ];
    memcpy(prev_custom_ifaces, g_cfg.custom_ifaces, sizeof(prev_custom_ifaces));

    load_config_file(&g_cfg);

    int custom_changed = (prev_iface_mode != g_cfg.iface_mode ||
                          prev_custom_count != g_cfg.custom_iface_count);
    if (!custom_changed && g_cfg.iface_mode == IFACE_MODE_CUSTOM) {
        for (int i = 0; i < g_cfg.custom_iface_count; i++) {
            if (strcmp(prev_custom_ifaces[i], g_cfg.custom_ifaces[i]) != 0) {
                custom_changed = 1;
                break;
            }
        }
    }
    if (custom_changed) {
        g_nl_resync_needed = 1;
    }

    apply_captive_portal_setting(&g_cfg, g_cfg.disable_captive_portal);

    for (int i = 0; i < g_iface_count; i++) {
        struct dhcp6_iface *ifp = &g_ifaces[i];
        if (!ifp->active) continue;
        ifp->dns_nat_failed = 0;
        ifp->managed = is_role_managed(&g_cfg, ifp->name, ifp->role);
        evaluate_iface_readiness(ifp, now);
        if (ifp->managed) {
            if (prev_force_raw != g_cfg.force_raw && ifp->sock_fd >= 0) {
                close_iface_sock(ifp);
                ensure_iface_sock(ifp);
            }
            if (prev_probe_m0 == PROBE_M0_STRICT &&
                g_cfg.probe_m0 == PROBE_M0_ONCE &&
                ifp->state == STATE_DORMANT &&
                ifp->probe_deadline_ms == 0 &&
                ifp->has_ll &&
                (ifp->flags & IFF_UP) &&
                (ifp->flags & IFF_LOWER_UP)) {
                enter_solicit(ifp, now, !ifp->ra.m_flag);
            }
            if (!g_cfg.sync_android_route && ifp->own_default_route && ifp->android_table > 0) {
                nl_remove_own_default_route(ifp->ifindex, ifp->android_table);
                ifp->own_default_route = 0;
                ifp->default_route_ok = 0;
            }
        }
        if (iface_has_active_lease(ifp)) {
            sync_routes_for_iface(ifp);
            sync_iface_dns_nat(&g_cfg, ifp);
        }
    }
    detect_udp546_holder(g_meta.udp546_holder, sizeof(g_meta.udp546_holder));
    g_status_dirty = 1;
}

static void handle_force_renew_signal(uint64_t now) {
    log_msg(&g_cfg, 0, "Manual renew / probe requested (SIGUSR2)");
    for (int i = 0; i < g_iface_count; i++) {
        struct dhcp6_iface *ifp = &g_ifaces[i];
        if (!ifp->active || !ifp->managed) continue;
        if (!ifp->has_ll || !(ifp->flags & IFF_UP) || !(ifp->flags & IFF_LOWER_UP)) continue;

        ifp->req_fail_count = 0;
        ifp->m1_no_offer = 0;
        ifp->m1_dormant_until_ms = 0;
        if (ifp->state == STATE_BOUND) {
            if (ensure_iface_sock(ifp) == 0) {
                ifp->state = STATE_RENEW;
                gen_xid(ifp->xid);
                ifp->state_start_ms = now;
                ifp->next_tx_ms = now;
                ifp->tx_backoff_ms = 2000ULL;
            }
        } else if (ifp->state == STATE_DORMANT) {
            if (g_ra_fd >= 0) {
                if (icmp6_send_rs(g_ra_fd, ifp->ifindex,
                                  (ifp->arptype == ARPHRD_ETHER) ? ifp->mac : NULL) < 0) {
                    log_msg(&g_cfg, 1, "%s: failed to send ICMPv6 RS: %s",
                            ifp->name, strerror(errno));
                }
                ifp->rs_sent = 1;
                ifp->rs_count = 1;
                ifp->next_rs_ms = ifp->ra.received ? 0ULL : (now + RS_INTERVAL_MS);
            }
            enter_solicit(ifp, now, !ifp->ra.m_flag);
        }
    }
    g_status_dirty = 1;
}

static int check_mod_disable_flags(const char *mod_dir) {
    if (!mod_dir || !mod_dir[0]) return 0;
    char path[300];
    struct stat st;
    snprintf(path, sizeof(path), "%s/disable", mod_dir);
    if (stat(path, &st) == 0) return 1;
    snprintf(path, sizeof(path), "%s/remove", mod_dir);
    if (stat(path, &st) == 0) return 1;
    return 0;
}

static void usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [options]\n"
            "  -c <config_file>   Path to dhcp6.conf\n"
            "  -d <duid_file>     Path to persistent DUID file\n"
            "  -n <dns_script>    Path to dhcp6_dns.sh helper\n"
            "  -p <pid_file>      Path to PID file\n"
            "  -l <log_file>      Path to log file\n"
            "  -s <status_file>   Path to status.json output\n"
            "  -m <mod_dir>       Module directory to watch for disable/remove\n"
            "  -i <iface>         Manage only single named interface\n"
            "  -R                 Force AF_PACKET raw mode\n"
            "  -1                 Oneshot mode (exit after acquiring lease on -i iface)\n"
            "  -v                 Verbose logging\n",
            prog);
}

int main(int argc, char **argv) {
    memset(&g_cfg, 0, sizeof(g_cfg));
    memset(&g_meta, 0, sizeof(g_meta));
    memset(g_ifaces, 0, sizeof(g_ifaces));
    memset(g_ipv4, 0, sizeof(g_ipv4));

    int opt;
    while ((opt = getopt(argc, argv, "c:d:n:p:l:s:m:i:R1vh")) != -1) {
        switch (opt) {
            case 'c': snprintf(g_cfg.config_file, sizeof(g_cfg.config_file), "%s", optarg); break;
            case 'd': snprintf(g_cfg.duid_file, sizeof(g_cfg.duid_file), "%s", optarg); break;
            case 'n': snprintf(g_cfg.dns_script, sizeof(g_cfg.dns_script), "%s", optarg); break;
            case 'p': snprintf(g_cfg.pid_file, sizeof(g_cfg.pid_file), "%s", optarg); break;
            case 'l': snprintf(g_cfg.log_file, sizeof(g_cfg.log_file), "%s", optarg); break;
            case 's': snprintf(g_cfg.status_file, sizeof(g_cfg.status_file), "%s", optarg); break;
            case 'm': snprintf(g_cfg.mod_dir, sizeof(g_cfg.mod_dir), "%s", optarg); break;
            case 'i': snprintf(g_cfg.single_iface, sizeof(g_cfg.single_iface), "%s", optarg); break;
            case 'R': g_cli_force_raw = 1; break;
            case '1': g_cfg.oneshot = 1; break;
            case 'v': g_cli_verbose = 1; break;
            default: usage(argv[0]); return 1;
        }
    }

    if (g_cfg.oneshot && !g_cfg.single_iface[0]) {
        fprintf(stderr, "Error: -1 (oneshot) requires -i <iface>\n");
        return 1;
    }
    if (check_mod_disable_flags(g_cfg.mod_dir)) {
        return 0;
    }

    load_config_file(&g_cfg);

    if (acquire_instance_lock(&g_cfg) < 0) {
        return 0;
    }

    if (!g_cfg.oneshot) {
        run_dns_helper(&g_cfg, "clear-all", NULL, NULL);
    }

    /* Create timerfd first so we know exact clock domain (CLOCK_BOOTTIME_ALARM vs MONOTONIC) */
    g_timer_fd = timerfd_create(CLOCK_BOOTTIME_ALARM, TFD_NONBLOCK | TFD_CLOEXEC);
    if (g_timer_fd >= 0) {
        g_mono_clock = CLOCK_BOOTTIME;
        g_meta.wake_alarm_supported = 1;
    } else {
        g_timer_fd = timerfd_create(CLOCK_BOOTTIME, TFD_NONBLOCK | TFD_CLOEXEC);
        if (g_timer_fd >= 0) {
            g_mono_clock = CLOCK_BOOTTIME;
        } else {
            g_timer_fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
            g_mono_clock = CLOCK_MONOTONIC;
        }
        g_meta.wake_alarm_supported = 0;
    }

    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGTERM);
    sigaddset(&mask, SIGHUP);
    sigaddset(&mask, SIGUSR1);
    sigaddset(&mask, SIGUSR2);
    sigprocmask(SIG_BLOCK, &mask, NULL);
    g_sig_fd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);

    srand((unsigned int)(time(NULL) ^ getpid()));

    g_meta.pid = getpid();
    g_meta.running = 1;
    snprintf(g_meta.version, sizeof(g_meta.version), "%s", DHCP6NA_VERSION);
    g_meta.started_epoch = time(NULL);
    detect_udp546_holder(g_meta.udp546_holder, sizeof(g_meta.udp546_holder));

    write_pidfile_atomic(g_cfg.pid_file);

    g_rt_nl_fd = nl_open_route_monitor();
    if (g_rt_nl_fd < 0) {
        log_msg(&g_cfg, 0, "Failed to open NETLINK_ROUTE monitor: %s", strerror(errno));
        remove_own_pidfile(g_cfg.pid_file);
        return 2;
    }

    g_ra_fd = icmp6_open_ra_socket();
    if (g_ra_fd < 0) {
        log_msg(&g_cfg, 0, "Warning: ICMPv6 RA socket unavailable (%s)", strerror(errno));
    }

    if (g_cfg.mod_dir[0]) {
        g_inotify_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
        if (g_inotify_fd >= 0) {
            inotify_add_watch(g_inotify_fd, g_cfg.mod_dir, IN_CREATE | IN_MOVED_TO);
        }
    }

    /* Initial netlink dumps to populate interfaces, MACs, IPv4 & IPv6 addresses */
    if (nl_send_dump(g_rt_nl_fd, RTM_GETLINK, AF_UNSPEC) == 0) drain_rt_netlink(1);
    if (!g_cfg.oneshot) {
        cleanup_stale_lease_markers(&g_cfg);
    }

    uint8_t duid_mac[6] = {0};
    for (int pass = 0; pass < 2; pass++) {
        int found_mac = 0;
        for (int i = 0; i < g_iface_count; i++) {
            if (!g_ifaces[i].active || g_ifaces[i].role == IF_ROLE_IGNORED) continue;
            if (pass == 0 && g_ifaces[i].role != IF_ROLE_WLAN_STA) continue;
            int nz = 0;
            for (int b = 0; b < 6; b++) {
                if (g_ifaces[i].mac[b] != 0) { nz = 1; break; }
            }
            if (nz) {
                memcpy(duid_mac, g_ifaces[i].mac, 6);
                found_mac = 1;
                break;
            }
        }
        if (found_mac) break;
    }
    g_meta.client_duid_len = load_or_create_duid(g_cfg.duid_file, duid_mac,
                                                 g_meta.client_duid, sizeof(g_meta.client_duid));

    if (nl_send_dump(g_rt_nl_fd, RTM_GETADDR, AF_INET) == 0) drain_rt_netlink(1);
    if (nl_send_dump(g_rt_nl_fd, RTM_GETADDR, AF_INET6) == 0) drain_rt_netlink(1);

    apply_captive_portal_setting(&g_cfg, g_cfg.disable_captive_portal);

    log_msg(&g_cfg, 0,
            "Daemon v%s started (mode=%s, iface_mode=%s, alarm=%s, udp546=%s)",
            DHCP6NA_VERSION,
            g_cfg.force_raw ? "raw" : "auto",
            g_cfg.iface_mode == IFACE_MODE_CUSTOM ? "custom" : "auto",
            g_meta.wake_alarm_supported ? "BOOTTIME_ALARM" : "BOOTTIME",
            g_meta.udp546_holder);

    int exit_code = 0;
    if (g_cfg.oneshot) {
        g_oneshot_deadline_ms = now_boot_ms() + 20000ULL;
    }

    while (g_running) {
        if (g_nl_resync_needed) {
            perform_nl_resync();
        }
        uint64_t now = now_boot_ms();
        process_timers(now);

        if (g_cfg.oneshot) {
            int done_oneshot = 0;
            for (int i = 0; i < g_iface_count; i++) {
                if (!g_ifaces[i].active || !g_ifaces[i].managed) continue;
                if (g_ifaces[i].state == STATE_BOUND) {
                    exit_code = 0;
                    done_oneshot = 1;
                    break;
                }
                if (g_ifaces[i].state == STATE_DORMANT &&
                    g_ifaces[i].probe_deadline_ms == 0 &&
                    (g_ifaces[i].ra.received || g_ifaces[i].next_rs_ms == 0)) {
                    log_msg(&g_cfg, 0, "%s: no DHCPv6 lease available (DORMANT), exiting oneshot",
                            g_ifaces[i].name);
                    exit_code = 4;
                    done_oneshot = 1;
                    break;
                }
            }
            if (!done_oneshot && g_oneshot_deadline_ms > 0 && now >= g_oneshot_deadline_ms) {
                log_msg(&g_cfg, 0, "Oneshot timed out waiting for DHCPv6 lease on %s",
                        g_cfg.single_iface);
                exit_code = 2;
                done_oneshot = 1;
            }
            if (done_oneshot) break;
        }

        uint64_t next_deadline = compute_next_deadline_ms();
        arm_timerfd(next_deadline);

        if (g_status_dirty) {
            write_status_json_atomic();
        }

        struct pollfd pfds[5 + MAX_IFACES];
        int pmap[5 + MAX_IFACES];
        nfds_t nfds = 0;

        if (g_sig_fd >= 0) {
            pfds[nfds] = (struct pollfd){ .fd = g_sig_fd, .events = POLLIN };
            pmap[nfds++] = -1;
        }
        if (g_timer_fd >= 0) {
            pfds[nfds] = (struct pollfd){ .fd = g_timer_fd, .events = POLLIN };
            pmap[nfds++] = -2;
        }
        if (g_rt_nl_fd >= 0) {
            pfds[nfds] = (struct pollfd){ .fd = g_rt_nl_fd, .events = POLLIN };
            pmap[nfds++] = -3;
        }
        if (g_ra_fd >= 0) {
            pfds[nfds] = (struct pollfd){ .fd = g_ra_fd, .events = POLLIN };
            pmap[nfds++] = -4;
        }
        if (g_inotify_fd >= 0) {
            pfds[nfds] = (struct pollfd){ .fd = g_inotify_fd, .events = POLLIN };
            pmap[nfds++] = -5;
        }

        for (int i = 0; i < g_iface_count; i++) {
            if (g_ifaces[i].active && g_ifaces[i].sock_fd >= 0) {
                pfds[nfds] = (struct pollfd){ .fd = g_ifaces[i].sock_fd, .events = POLLIN };
                pmap[nfds++] = i;
            }
        }

        /* Infinite wait: wake strictly on netlink, RA, packet, signal, inotify, or timerfd */
        int pr = poll(pfds, nfds, -1);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }

        for (nfds_t p = 0; p < nfds; p++) {
            if (!(pfds[p].revents & (POLLIN | POLLERR | POLLHUP))) continue;
            int tag = pmap[p];

            if (tag == -1) {
                struct signalfd_siginfo si;
                while (read(g_sig_fd, &si, sizeof(si)) == (ssize_t)sizeof(si)) {
                    if (si.ssi_signo == SIGINT || si.ssi_signo == SIGTERM) {
                        g_running = 0;
                    } else if (si.ssi_signo == SIGHUP) {
                        handle_reload_signal(now_boot_ms());
                    } else if (si.ssi_signo == SIGUSR1) {
                        detect_udp546_holder(g_meta.udp546_holder, sizeof(g_meta.udp546_holder));
                        g_status_dirty = 1;
                    } else if (si.ssi_signo == SIGUSR2) {
                        handle_force_renew_signal(now_boot_ms());
                    }
                }
            } else if (tag == -2) {
                uint64_t expirations = 0;
                ssize_t tr = read(g_timer_fd, &expirations, sizeof(expirations));
                (void)tr;
            } else if (tag == -3) {
                drain_rt_netlink(0);
            } else if (tag == -4) {
                drain_ra_socket();
            } else if (tag == -5) {
                uint8_t ibuf[1024];
                ssize_t ir = read(g_inotify_fd, ibuf, sizeof(ibuf));
                (void)ir;
                if (check_mod_disable_flags(g_cfg.mod_dir)) {
                    log_msg(&g_cfg, 0, "Module disabled/removed flag detected, exiting");
                    g_running = 0;
                }
            } else if (tag >= 0 && tag < g_iface_count) {
                if (g_ifaces[tag].active && g_ifaces[tag].sock_fd >= 0) {
                    handle_dhcp6_rx(&g_ifaces[tag]);
                }
            }
        }
    }

    if (!g_cfg.oneshot) {
        for (int i = 0; i < g_iface_count; i++) {
            if (g_ifaces[i].active) {
                stop_iface_state(&g_ifaces[i], 1);
            }
        }
        apply_captive_portal_setting(&g_cfg, 0);
        g_meta.running = 0;
        write_status_json_atomic();
    }

    if (g_rt_nl_fd >= 0) close(g_rt_nl_fd);
    if (g_ra_fd >= 0) close(g_ra_fd);
    if (g_sig_fd >= 0) close(g_sig_fd);
    if (g_timer_fd >= 0) close(g_timer_fd);
    if (g_inotify_fd >= 0) close(g_inotify_fd);
    remove_own_pidfile(g_cfg.pid_file);
    if (g_lock_fd >= 0) close(g_lock_fd);
    return exit_code;
}
