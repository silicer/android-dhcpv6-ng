/*
 * dhcp6na.c - Lightweight Stateful DHCPv6 (IA_NA) Client for Android (11 - 17+)
 *
 * Key feature:
 *   Modern Android (especially Android 15/16/17 NetworkStack) binds UDP port 546
 *   for DHCPv6-PD, causing traditional DHCPv6 clients (wide-dhcpv6 / odhcp6c)
 *   to fail with EADDRINUSE ("Address already in use").
 *
 *   dhcp6na attempts a standard AF_INET6 UDP/546 socket (auto mode) or directly
 *   uses an AF_PACKET/SOCK_DGRAM socket with a kernel BPF filter for UDP dst
 *   port 546 (raw mode / EADDRINUSE fallback), allowing coexistence with
 *   Android's NetworkStack without modifying system_server.
 *
 * License: MIT
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/filter.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <netinet/in.h>
#include <netinet/ip6.h>
#include <netinet/udp.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* DHCPv6 Message Types (RFC 8415) */
#define DHCP6_SOLICIT     1
#define DHCP6_ADVERTISE   2
#define DHCP6_REQUEST     3
#define DHCP6_RENEW       5
#define DHCP6_REBIND      6
#define DHCP6_REPLY       7
#define DHCP6_RELEASE     8

/* DHCPv6 Options */
#define OPT_CLIENTID      1
#define OPT_SERVERID      2
#define OPT_IA_NA         3
#define OPT_IAADDR        5
#define OPT_ORO           6
#define OPT_PREFERENCE    7
#define OPT_ELAPSED_TIME  8
#define OPT_STATUS_CODE   13
#define OPT_DNS_SERVERS   23

/* DHCPv6 Status Codes (RFC 8415) */
#define STATUS_SUCCESS       0
#define STATUS_NO_ADDRS      2
#define STATUS_NO_BINDING    3

/* Linux /proc/net/if_inet6 flags */
#define IFA_F_DADFAILED_FLAG 0x08U
#define IFA_F_TENTATIVE_FLAG 0x40U

#define DHCP6_CLIENT_PORT 546
#define DHCP6_SERVER_PORT 547

#define DHCP6_INFINITY    0xFFFFFFFFU
#define MAX_DUID_LEN      130
#define MAX_DNS_SERVERS   8
#define MAX_PKT_SIZE      1500
#define MAX_REQUEST_RETRY 5
#define MAX_LOG_BYTES     524288

enum client_state {
    STATE_INIT = 0,
    STATE_SOLICIT,
    STATE_REQUEST,
    STATE_BOUND,
    STATE_RENEW,
    STATE_REBIND
};

struct dhcp6_config {
    char iface[IFNAMSIZ];
    char duid_file[256];
    char hook_script[256];
    char pid_file[256];
    char log_file[256];
    int force_raw;
    int oneshot;
    int verbose;
};

struct dhcp6_lease {
    uint32_t iaid;
    uint8_t server_duid[MAX_DUID_LEN];
    size_t server_duid_len;
    struct in6_addr addr;
    int has_addr;
    int has_revoked_addr;
    struct in6_addr revoked_addr;
    uint32_t plft;
    uint32_t vlft;
    uint32_t t1;
    uint32_t t2;
    struct in6_addr dns[MAX_DNS_SERVERS];
    int dns_count;
    int preference;
    uint16_t status_code;
};

static volatile sig_atomic_t g_running = 1;

static void handle_signal(int sig) {
    (void)sig;
    g_running = 0;
}

static uint64_t now_ms(void) {
    struct timespec ts;
#ifdef CLOCK_BOOTTIME
    if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0) {
        clock_gettime(CLOCK_MONOTONIC, &ts);
    }
#else
    clock_gettime(CLOCK_MONOTONIC, &ts);
#endif
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

/* RFC 8415 Section 21.9: elapsed time in 1/100s, saturated at 0xFFFF */
uint16_t dhcp6_elapsed_cs(uint64_t start_ms, uint64_t current_ms) {
    if (current_ms <= start_ms) return 0;
    uint64_t cs = (current_ms - start_ms) / 10ULL;
    return (cs > 0xFFFFULL) ? 0xFFFFU : (uint16_t)cs;
}

/* Compute safe T1/T2/valid/preferred lifetimes without 32-bit overflow.
 * Preserves vlft == 0 (address revocation) and plft == 0 (deprecated address).
 */
void dhcp6_compute_timers(uint32_t req_plft, uint32_t req_vlft,
                          uint32_t req_t1, uint32_t req_t2,
                          uint32_t *out_plft, uint32_t *out_vlft,
                          uint32_t *out_t1, uint32_t *out_t2) {
    if (req_vlft == 0) {
        *out_plft = 0;
        *out_vlft = 0;
        *out_t1 = 0;
        *out_t2 = 0;
        return;
    }

    uint32_t vlft = req_vlft;
    uint32_t plft = (req_plft > vlft) ? vlft : req_plft;

    uint32_t t1, t2;
    if (vlft == DHCP6_INFINITY) {
        t1 = req_t1 ? req_t1 : DHCP6_INFINITY;
        t2 = req_t2 ? req_t2 : DHCP6_INFINITY;
        if (t2 < t1) t2 = t1;
    } else {
        t1 = req_t1 ? req_t1 : (vlft / 2U);
        t2 = req_t2 ? req_t2 : (uint32_t)(((uint64_t)vlft * 4ULL) / 5ULL);
        if (t1 == 0) t1 = 1;
        if (t1 >= vlft) t1 = (vlft > 1) ? (vlft / 2U) : 1;
        if (t2 <= t1) {
            uint64_t next_t2 = (uint64_t)t1 + ((uint64_t)(vlft - t1) / 2ULL);
            t2 = (next_t2 > vlft) ? vlft : (uint32_t)next_t2;
            if (t2 <= t1) t2 = vlft;
        }
        if (t2 > vlft) t2 = vlft;
    }

    *out_plft = plft;
    *out_vlft = vlft;
    *out_t1 = t1;
    *out_t2 = t2;
}

static void log_msg(const struct dhcp6_config *cfg, int verbose_only, const char *fmt, ...) {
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

static void write_pidfile_atomic(const char *pid_file) {
    if (!pid_file || !pid_file[0]) return;
    char tmp[300];
    snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", pid_file, (long)getpid());
    FILE *pf = fopen(tmp, "w");
    if (!pf) return;
    fprintf(pf, "%ld\n", (long)getpid());
    if (fclose(pf) == 0) {
        if (rename(tmp, pid_file) != 0) {
            unlink(tmp);
        }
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
    if (matched) {
        unlink(pid_file);
    }
}

/* Compute IPv6 UDP checksum (RFC 8200) */
uint16_t dhcp6_udp_checksum(const struct in6_addr *src, const struct in6_addr *dst,
                            const uint8_t *udp_pkt, size_t udp_len) {
    uint32_t sum = 0;
    const uint16_t *p;
    size_t i;

    p = (const uint16_t *)src;
    for (i = 0; i < 8; i++) sum += ntohs(p[i]);

    p = (const uint16_t *)dst;
    for (i = 0; i < 8; i++) sum += ntohs(p[i]);

    sum += (uint32_t)udp_len;
    sum += IPPROTO_UDP;

    for (i = 0; i + 1 < udp_len; i += 2) {
        sum += ((uint32_t)udp_pkt[i] << 8) | (uint32_t)udp_pkt[i + 1];
    }
    if (udp_len & 1U) {
        sum += ((uint32_t)udp_pkt[udp_len - 1] << 8);
    }

    while (sum >> 16) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    uint16_t res = (uint16_t)(~sum & 0xFFFFU);
    return res == 0 ? 0xFFFFU : htons(res);
}

/* Check /proc/net/if_inet6 for a non-tentative, non-dadfailed link-local address */
static int find_non_tentative_ll(const char *iface, struct in6_addr *ll_addr) {
    FILE *f = fopen("/proc/net/if_inet6", "r");
    if (!f) return -1;

    char hex[33], dev[IFNAMSIZ + 8];
    unsigned int idx, plen, scope, flags;
    int found = 0;
    while (fscanf(f, "%32s %x %x %x %x %23s", hex, &idx, &plen, &scope, &flags, dev) == 6) {
        if (strcmp(dev, iface) != 0) continue;
        if (scope != 0x20U) continue;
        if (flags & (IFA_F_TENTATIVE_FLAG | IFA_F_DADFAILED_FLAG)) continue;
        if (strlen(hex) == 32) {
            uint8_t raw[16];
            int ok = 1;
            for (int i = 0; i < 16; i++) {
                unsigned int byte = 0;
                if (sscanf(hex + i * 2, "%2x", &byte) != 1) {
                    ok = 0;
                    break;
                }
                raw[i] = (uint8_t)byte;
            }
            if (ok) {
                memcpy(ll_addr, raw, 16);
                found = 1;
                break;
            }
        }
    }
    fclose(f);
    return found ? 1 : 0;
}

/* Get interface MAC address, hardware type, and link-local IPv6 address */
static int get_iface_info(const char *iface, int *ifindex, uint8_t mac[6],
                          unsigned short *hwtype, struct in6_addr *ll_addr) {
    memset(mac, 0, 6);
    if (hwtype) *hwtype = 0;

    unsigned int idx = if_nametoindex(iface);
    if (idx == 0) return -1;
    *ifindex = (int)idx;

    int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd >= 0) {
        struct ifreq ifr;
        memset(&ifr, 0, sizeof(ifr));
        snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", iface);
        if (ioctl(fd, SIOCGIFHWADDR, &ifr) == 0) {
            if (hwtype) *hwtype = ifr.ifr_hwaddr.sa_family;
            memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);
        }
        close(fd);
    }

    int proc_rc = find_non_tentative_ll(iface, ll_addr);
    if (proc_rc == 1) return 0;
    if (proc_rc == 0) return -2;

    struct ifaddrs *ifap = NULL, *ifa;
    int found_ll = 0;
    if (getifaddrs(&ifap) == 0) {
        for (ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
            if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET6) continue;
            if (strcmp(ifa->ifa_name, iface) != 0) continue;
            struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)ifa->ifa_addr;
            if (IN6_IS_ADDR_LINKLOCAL(&sin6->sin6_addr)) {
                *ll_addr = sin6->sin6_addr;
                found_ll = 1;
                break;
            }
        }
        freeifaddrs(ifap);
    }
    return found_ll ? 0 : -2;
}

/* Load or atomically generate persistent DUID-LLT (Type 1) */
static size_t load_or_create_duid(const char *path, const uint8_t mac[6],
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

    /* DUID-LLT: type=1(2B), hwtype=1(2B), time(4B since 2000-01-01), mac(6B) */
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
                    } else {
                        if (rename(tmp, path) != 0) {
                            unlink(tmp);
                        }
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

static size_t append_opt(uint8_t *buf, size_t offset, size_t cap,
                         uint16_t code, const void *data, uint16_t len) {
    if (offset == 0 || cap < 4U + (size_t)len || offset > cap - 4U - (size_t)len) {
        return 0;
    }
    buf[offset] = (uint8_t)((code >> 8) & 0xFFU);
    buf[offset + 1] = (uint8_t)(code & 0xFFU);
    buf[offset + 2] = (uint8_t)((len >> 8) & 0xFFU);
    buf[offset + 3] = (uint8_t)(len & 0xFFU);
    if (len > 0 && data) {
        memcpy(buf + offset + 4, data, len);
    }
    return offset + 4U + (size_t)len;
}

size_t dhcp6_build_message(uint8_t *buf, size_t cap, uint8_t msg_type,
                           const uint8_t xid[3], const uint8_t *client_duid,
                           size_t client_duid_len, const uint8_t *server_duid,
                           size_t server_duid_len, uint32_t iaid,
                           const struct in6_addr *req_addr, uint16_t elapsed_cs) {
    if (cap < 4) return 0;
    buf[0] = msg_type;
    buf[1] = xid[0];
    buf[2] = xid[1];
    buf[3] = xid[2];
    size_t off = 4;

    off = append_opt(buf, off, cap, OPT_CLIENTID, client_duid, (uint16_t)client_duid_len);
    if (off == 0) return 0;

    if (server_duid && server_duid_len > 0 &&
        (msg_type == DHCP6_REQUEST || msg_type == DHCP6_RENEW || msg_type == DHCP6_RELEASE)) {
        off = append_opt(buf, off, cap, OPT_SERVERID, server_duid, (uint16_t)server_duid_len);
        if (off == 0) return 0;
    }

    /* Elapsed Time */
    uint8_t et[2] = { (uint8_t)((elapsed_cs >> 8) & 0xFFU), (uint8_t)(elapsed_cs & 0xFFU) };
    off = append_opt(buf, off, cap, OPT_ELAPSED_TIME, et, 2);
    if (off == 0) return 0;

    /* IA_NA (12-byte header + optional IAADDR 28 bytes) */
    uint8_t ia_buf[40];
    memset(ia_buf, 0, sizeof(ia_buf));
    ia_buf[0] = (uint8_t)((iaid >> 24) & 0xFFU);
    ia_buf[1] = (uint8_t)((iaid >> 16) & 0xFFU);
    ia_buf[2] = (uint8_t)((iaid >> 8) & 0xFFU);
    ia_buf[3] = (uint8_t)(iaid & 0xFFU);
    uint16_t ia_len = 12;

    if (req_addr && !IN6_IS_ADDR_UNSPECIFIED(req_addr)) {
        uint8_t iaaddr[24];
        memset(iaaddr, 0, sizeof(iaaddr));
        memcpy(iaaddr, req_addr, 16);
        /* preferred & valid lifetime left 0 as hint */
        ia_buf[12] = 0; ia_buf[13] = OPT_IAADDR;
        ia_buf[14] = 0; ia_buf[15] = 24;
        memcpy(ia_buf + 16, iaaddr, 24);
        ia_len = 40;
    }
    off = append_opt(buf, off, cap, OPT_IA_NA, ia_buf, ia_len);
    if (off == 0) return 0;

    if (msg_type != DHCP6_RELEASE) {
        /* Request DNS Recursive Name Server (23) */
        uint8_t oro[2] = { 0x00, OPT_DNS_SERVERS };
        off = append_opt(buf, off, cap, OPT_ORO, oro, 2);
        if (off == 0) return 0;
    }

    return off;
}

int dhcp6_parse_message(const uint8_t *buf, size_t len, uint8_t *msg_type,
                        uint8_t xid[3], const uint8_t *expected_client_duid,
                        size_t expected_client_duid_len, uint32_t expected_iaid,
                        struct dhcp6_lease *lease) {
    if (len < 4) return -1;
    *msg_type = buf[0];
    xid[0] = buf[1];
    xid[1] = buf[2];
    xid[2] = buf[3];

    memset(lease, 0, sizeof(*lease));
    int client_matched = (expected_client_duid == NULL);

    size_t off = 4;
    while (off + 4 <= len) {
        uint16_t code = (uint16_t)(((uint16_t)buf[off] << 8) | buf[off + 1]);
        uint16_t olen = (uint16_t)(((uint16_t)buf[off + 2] << 8) | buf[off + 3]);
        off += 4;
        if (off + olen > len) return -2;

        const uint8_t *val = buf + off;
        switch (code) {
            case OPT_CLIENTID:
                if (expected_client_duid && olen == expected_client_duid_len &&
                    memcmp(val, expected_client_duid, olen) == 0) {
                    client_matched = 1;
                }
                break;
            case OPT_SERVERID:
                if (olen > 0 && olen <= MAX_DUID_LEN) {
                    memcpy(lease->server_duid, val, olen);
                    lease->server_duid_len = olen;
                }
                break;
            case OPT_PREFERENCE:
                if (olen >= 1) lease->preference = val[0];
                break;
            case OPT_STATUS_CODE:
                if (olen >= 2) {
                    uint16_t st = (uint16_t)(((uint16_t)val[0] << 8) | val[1]);
                    if (st != 0) lease->status_code = st;
                }
                break;
            case OPT_IA_NA:
                if (olen < 12) return -2;
                {
                    uint32_t iaid = ((uint32_t)val[0] << 24) | ((uint32_t)val[1] << 16) |
                                    ((uint32_t)val[2] << 8) | (uint32_t)val[3];
                    if (expected_iaid != 0 && iaid != expected_iaid) {
                        break;
                    }
                    lease->iaid = iaid;
                    lease->t1 = ((uint32_t)val[4] << 24) | ((uint32_t)val[5] << 16) |
                                ((uint32_t)val[6] << 8) | (uint32_t)val[7];
                    lease->t2 = ((uint32_t)val[8] << 24) | ((uint32_t)val[9] << 16) |
                                ((uint32_t)val[10] << 8) | (uint32_t)val[11];

                    size_t sub = 12;
                    while (sub + 4 <= olen) {
                        uint16_t scode = (uint16_t)(((uint16_t)val[sub] << 8) | val[sub + 1]);
                        uint16_t solen = (uint16_t)(((uint16_t)val[sub + 2] << 8) | val[sub + 3]);
                        sub += 4;
                        if (sub + solen > olen) return -2;

                        if (scode == OPT_IAADDR && solen >= 24) {
                            struct in6_addr ia_addr;
                            memcpy(&ia_addr, val + sub, 16);
                            uint32_t ia_plft = ((uint32_t)val[sub + 16] << 24) |
                                               ((uint32_t)val[sub + 17] << 16) |
                                               ((uint32_t)val[sub + 18] << 8) | (uint32_t)val[sub + 19];
                            uint32_t ia_vlft = ((uint32_t)val[sub + 20] << 24) |
                                               ((uint32_t)val[sub + 21] << 16) |
                                               ((uint32_t)val[sub + 22] << 8) | (uint32_t)val[sub + 23];

                            uint16_t iaaddr_status = 0;
                            size_t asub = sub + 24;
                            while (asub + 4 <= sub + solen) {
                                uint16_t acode = (uint16_t)(((uint16_t)val[asub] << 8) | val[asub + 1]);
                                uint16_t aolen = (uint16_t)(((uint16_t)val[asub + 2] << 8) | val[asub + 3]);
                                asub += 4;
                                if (asub + aolen > sub + solen) return -2;
                                if (acode == OPT_STATUS_CODE && aolen >= 2) {
                                    uint16_t ast = (uint16_t)(((uint16_t)val[asub] << 8) | val[asub + 1]);
                                    if (ast != 0) iaaddr_status = ast;
                                }
                                asub += aolen;
                            }
                            if (asub != sub + solen) return -2;

                            if (iaaddr_status != 0) {
                                if (lease->status_code == 0 && !lease->has_addr) {
                                    lease->status_code = iaaddr_status;
                                }
                            } else if (ia_vlft > 0) {
                                if (!lease->has_addr || lease->vlft == 0) {
                                    lease->addr = ia_addr;
                                    lease->plft = ia_plft;
                                    lease->vlft = ia_vlft;
                                    lease->has_addr = 1;
                                }
                            } else {
                                lease->has_revoked_addr = 1;
                                lease->revoked_addr = ia_addr;
                                if (!lease->has_addr) {
                                    lease->addr = ia_addr;
                                    lease->plft = 0;
                                    lease->vlft = 0;
                                    lease->has_addr = 1;
                                }
                            }
                        } else if (scode == OPT_STATUS_CODE && solen >= 2) {
                            uint16_t st = (uint16_t)(((uint16_t)val[sub] << 8) | val[sub + 1]);
                            if (st != 0) lease->status_code = st;
                        }
                        sub += solen;
                    }
                    if (sub != olen) return -2;
                }
                break;
            case OPT_DNS_SERVERS:
                for (size_t i = 0; i + 16 <= olen && lease->dns_count < MAX_DNS_SERVERS; i += 16) {
                    memcpy(&lease->dns[lease->dns_count++], val + i, 16);
                }
                break;
            default:
                break;
        }
        off += olen;
    }

    if (off != len) return -2;
    return client_matched ? 0 : -3;
}

/* Open standard UDP/546 socket bound directly to link-local address without SO_REUSEADDR */
static int open_udp_socket(const char *iface, int ifindex, const struct in6_addr *ll_addr) {
    int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP);
    if (fd < 0) return -1;

    if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, iface, (socklen_t)strlen(iface) + 1) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }

    int mif = ifindex;
    setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_IF, &mif, sizeof(mif));
    int hops = 1;
    setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof(hops));

    struct sockaddr_in6 sin6;
    memset(&sin6, 0, sizeof(sin6));
    sin6.sin6_family = AF_INET6;
    sin6.sin6_port = htons(DHCP6_CLIENT_PORT);
    sin6.sin6_addr = *ll_addr;
    sin6.sin6_scope_id = (uint32_t)ifindex;

    if (bind(fd, (struct sockaddr *)&sin6, sizeof(sin6)) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

/* Open AF_PACKET/SOCK_DGRAM socket with BPF filter for UDP dst port 546 */
static int open_packet_socket(int ifindex) {
    int fd = socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC, htons(ETH_P_IPV6));
    if (fd < 0) return -1;

    /* BPF filter on L3 IPv6 packet (SOCK_DGRAM strips Ethernet header):
     * [0] Load byte at offset 6 (Next Header)
     * [1] Jump if == 17 (UDP) else drop
     * [2] Load half-word at offset 42 (UDP dst port: 40 + 2)
     * [3] Jump if == 546 else drop
     * [4] Return 65535
     * [5] Return 0
     */
    struct sock_filter bpf_code[] = {
        BPF_STMT(BPF_LD | BPF_B | BPF_ABS, 6),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_UDP, 0, 3),
        BPF_STMT(BPF_LD | BPF_H | BPF_ABS, 42),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, DHCP6_CLIENT_PORT, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, 65535),
        BPF_STMT(BPF_RET | BPF_K, 0),
    };
    struct sock_fprog bpf = {
        .len = (unsigned short)(sizeof(bpf_code) / sizeof(bpf_code[0])),
        .filter = bpf_code,
    };
    if (setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &bpf, sizeof(bpf)) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_IPV6);
    sll.sll_ifindex = ifindex;
    if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

static int send_dhcp6(int fd, int use_packet, int ifindex,
                      const struct in6_addr *ll_src,
                      const uint8_t *payload, size_t payload_len) {
    struct in6_addr dst_mcast;
    inet_pton(AF_INET6, "ff02::1:2", &dst_mcast);

    if (!use_packet) {
        struct sockaddr_in6 dst;
        memset(&dst, 0, sizeof(dst));
        dst.sin6_family = AF_INET6;
        dst.sin6_port = htons(DHCP6_SERVER_PORT);
        dst.sin6_addr = dst_mcast;
        dst.sin6_scope_id = (uint32_t)ifindex;
        ssize_t n = sendto(fd, payload, payload_len, 0,
                           (struct sockaddr *)&dst, sizeof(dst));
        return n == (ssize_t)payload_len ? 0 : -1;
    }

    uint8_t frame[MAX_PKT_SIZE];
    size_t total_udp = sizeof(struct udphdr) + payload_len;
    size_t total_ip = sizeof(struct ip6_hdr) + total_udp;
    if (total_ip > sizeof(frame)) return -1;

    memset(frame, 0, total_ip);
    struct ip6_hdr *ip6 = (struct ip6_hdr *)frame;
    ip6->ip6_flow = htonl(0x60000000U);
    ip6->ip6_plen = htons((uint16_t)total_udp);
    ip6->ip6_nxt = IPPROTO_UDP;
    ip6->ip6_hops = 1;
    ip6->ip6_src = *ll_src;
    ip6->ip6_dst = dst_mcast;

    struct udphdr *udp = (struct udphdr *)(frame + sizeof(struct ip6_hdr));
    udp->source = htons(DHCP6_CLIENT_PORT);
    udp->dest = htons(DHCP6_SERVER_PORT);
    udp->len = htons((uint16_t)total_udp);
    memcpy(frame + sizeof(struct ip6_hdr) + sizeof(struct udphdr), payload, payload_len);
    udp->check = dhcp6_udp_checksum(&ip6->ip6_src, &ip6->ip6_dst,
                                    (const uint8_t *)udp, total_udp);

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_IPV6);
    sll.sll_ifindex = ifindex;
    sll.sll_halen = 6;
    /* IPv6 multicast MAC for ff02::1:2 -> 33:33:00:01:00:02 */
    sll.sll_addr[0] = 0x33; sll.sll_addr[1] = 0x33;
    sll.sll_addr[2] = 0x00; sll.sll_addr[3] = 0x01;
    sll.sll_addr[4] = 0x00; sll.sll_addr[5] = 0x02;

    ssize_t n = sendto(fd, frame, total_ip, 0, (struct sockaddr *)&sll, sizeof(sll));
    return n == (ssize_t)total_ip ? 0 : -1;
}

ssize_t dhcp6_extract_udp_payload(const uint8_t *frame, size_t frame_len,
                                  const struct in6_addr *expected_dst,
                                  uint8_t *out, size_t cap) {
    if (frame_len <= sizeof(struct ip6_hdr) + sizeof(struct udphdr)) return -1;

    const struct ip6_hdr *ip6 = (const struct ip6_hdr *)frame;
    if ((ip6->ip6_vfc >> 4) != 6 || ip6->ip6_nxt != IPPROTO_UDP) return -1;

    if (expected_dst &&
        memcmp(&ip6->ip6_dst, expected_dst, sizeof(struct in6_addr)) != 0) {
        return -1;
    }

    const struct udphdr *udp = (const struct udphdr *)(frame + sizeof(struct ip6_hdr));
    if (ntohs(udp->dest) != DHCP6_CLIENT_PORT) return -1;

    size_t ulen = ntohs(udp->len);
    size_t ip_plen = ntohs(ip6->ip6_plen);
    if (ulen < sizeof(struct udphdr) || ip_plen < ulen ||
        sizeof(struct ip6_hdr) + ulen > frame_len) {
        return -1;
    }

    /* RFC 8200: IPv6 UDP packets with zero checksum must be discarded */
    if (udp->check == 0 ||
        dhcp6_udp_checksum(&ip6->ip6_src, &ip6->ip6_dst,
                           (const uint8_t *)udp, ulen) != 0xFFFFU) {
        return -1;
    }

    size_t plen = ulen - sizeof(struct udphdr);
    if (plen > cap) return -1;
    memcpy(out, frame + sizeof(struct ip6_hdr) + sizeof(struct udphdr), plen);
    return (ssize_t)plen;
}

static ssize_t recv_dhcp6(int fd, int use_packet, const struct in6_addr *ll_addr,
                          uint8_t *out, size_t cap) {
    if (!use_packet) {
        return recvfrom(fd, out, cap, 0, NULL, NULL);
    }
    uint8_t frame[MAX_PKT_SIZE];
    struct sockaddr_ll sll;
    socklen_t slen = sizeof(sll);
    ssize_t n = recvfrom(fd, frame, sizeof(frame), 0, (struct sockaddr *)&sll, &slen);
    if (n <= 0) return -1;
    if (sll.sll_pkttype == PACKET_OUTGOING) return -1;
    return dhcp6_extract_udp_payload(frame, (size_t)n, ll_addr, out, cap);
}

static void run_hook(const struct dhcp6_config *cfg, const char *event,
                     const struct dhcp6_lease *lease, const struct in6_addr *old_addr) {
    if (!cfg->hook_script[0]) return;

    char addr_str[INET6_ADDRSTRLEN] = "";
    char old_addr_str[INET6_ADDRSTRLEN] = "";
    char dns_list[MAX_DNS_SERVERS * (INET6_ADDRSTRLEN + 1)] = "";
    if (lease && !IN6_IS_ADDR_UNSPECIFIED(&lease->addr)) {
        inet_ntop(AF_INET6, &lease->addr, addr_str, sizeof(addr_str));
    }
    if (old_addr && !IN6_IS_ADDR_UNSPECIFIED(old_addr)) {
        inet_ntop(AF_INET6, old_addr, old_addr_str, sizeof(old_addr_str));
    }
    if (lease) {
        for (int i = 0; i < lease->dns_count; i++) {
            char dbuf[INET6_ADDRSTRLEN];
            if (inet_ntop(AF_INET6, &lease->dns[i], dbuf, sizeof(dbuf))) {
                if (dns_list[0]) strncat(dns_list, " ", sizeof(dns_list) - strlen(dns_list) - 1);
                strncat(dns_list, dbuf, sizeof(dns_list) - strlen(dns_list) - 1);
            }
        }
    }

    pid_t pid = fork();
    if (pid == 0) {
        setenv("DHCP6_EVENT", event, 1);
        setenv("DHCP6_IFACE", cfg->iface, 1);
        setenv("DHCP6_ADDR", addr_str, 1);
        setenv("DHCP6_OLD_ADDR", old_addr_str, 1);
        setenv("DHCP6_DNS", dns_list, 1);

        char nbuf[32];
        snprintf(nbuf, sizeof(nbuf), "%u", lease ? lease->plft : 0U);
        setenv("DHCP6_PLFT", nbuf, 1);
        snprintf(nbuf, sizeof(nbuf), "%u", lease ? lease->vlft : 0U);
        setenv("DHCP6_VLFT", nbuf, 1);
        snprintf(nbuf, sizeof(nbuf), "%u", lease ? lease->t1 : 0U);
        setenv("DHCP6_T1", nbuf, 1);
        snprintf(nbuf, sizeof(nbuf), "%u", lease ? lease->t2 : 0U);
        setenv("DHCP6_T2", nbuf, 1);

        execl("/system/bin/sh", "sh", cfg->hook_script, (char *)NULL);
        execl("/bin/sh", "sh", cfg->hook_script, (char *)NULL);
        _exit(127);
    } else if (pid > 0) {
        int status = 0;
        while (waitpid(pid, &status, 0) < 0) {
            if (errno != EINTR) {
                log_msg(cfg, 0, "Hook %s waitpid failed: %s", event, strerror(errno));
                return;
            }
        }
        if (WIFEXITED(status) && WEXITSTATUS(status) != 0) {
            log_msg(cfg, 0, "Hook %s exited with status %d", event, WEXITSTATUS(status));
        } else if (WIFSIGNALED(status)) {
            log_msg(cfg, 0, "Hook %s terminated by signal %d", event, WTERMSIG(status));
        }
    } else {
        log_msg(cfg, 0, "Failed to fork hook %s: %s", event, strerror(errno));
    }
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

#ifndef TESTING
static void usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s -i <iface> [-d <duid_file>] [-s <hook_script>] [-p <pid_file>] [-l <log_file>] [-R] [-1] [-v]\n"
            "  -R  Force AF_PACKET raw mode (bypass UDP 546 bind conflict)\n"
            "  -1  Oneshot mode (exit after acquiring lease)\n"
            "  -v  Verbose logging\n",
            prog);
}

int main(int argc, char **argv) {
    struct dhcp6_config cfg;
    memset(&cfg, 0, sizeof(cfg));

    int opt;
    while ((opt = getopt(argc, argv, "i:d:s:p:l:R1vh")) != -1) {
        switch (opt) {
            case 'i': snprintf(cfg.iface, sizeof(cfg.iface), "%s", optarg); break;
            case 'd': snprintf(cfg.duid_file, sizeof(cfg.duid_file), "%s", optarg); break;
            case 's': snprintf(cfg.hook_script, sizeof(cfg.hook_script), "%s", optarg); break;
            case 'p': snprintf(cfg.pid_file, sizeof(cfg.pid_file), "%s", optarg); break;
            case 'l': snprintf(cfg.log_file, sizeof(cfg.log_file), "%s", optarg); break;
            case 'R': cfg.force_raw = 1; break;
            case '1': cfg.oneshot = 1; break;
            case 'v': cfg.verbose = 1; break;
            default: usage(argv[0]); return 1;
        }
    }

    if (!cfg.iface[0]) {
        usage(argv[0]);
        return 1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    srand((unsigned int)(time(NULL) ^ getpid()));

    write_pidfile_atomic(cfg.pid_file);

    int ifindex = 0;
    uint8_t mac[6] = {0};
    unsigned short hwtype = 0;
    struct in6_addr ll_addr;
    memset(&ll_addr, 0, sizeof(ll_addr));
    /* Wait briefly for non-tentative link-local address (DAD completion) */
    for (int retry = 0; retry < 15 && g_running; retry++) {
        if (get_iface_info(cfg.iface, &ifindex, mac, &hwtype, &ll_addr) == 0) break;
        sleep(1);
    }
    if (ifindex == 0 || IN6_IS_ADDR_UNSPECIFIED(&ll_addr)) {
        log_msg(&cfg, 0, "Interface %s has no ready link-local IPv6 address", cfg.iface);
        remove_own_pidfile(cfg.pid_file);
        return 2;
    }

    uint8_t client_duid[MAX_DUID_LEN];
    size_t client_duid_len = load_or_create_duid(cfg.duid_file, mac, client_duid, sizeof(client_duid));
    uint32_t iaid = ((uint32_t)mac[2] << 24) | ((uint32_t)mac[3] << 16) |
                    ((uint32_t)mac[4] << 8) | (uint32_t)mac[5];
    if (iaid == 0) iaid = 1;

    int use_packet = cfg.force_raw;
    int sock = -1;
    if (!use_packet) {
        sock = open_udp_socket(cfg.iface, ifindex, &ll_addr);
        if (sock < 0) {
            if (errno == EADDRINUSE) {
                log_msg(&cfg, 0,
                        "UDP 546 in use (Android NetworkStack); switching to AF_PACKET bypass mode");
            } else {
                log_msg(&cfg, 0, "UDP socket failed (%s); switching to AF_PACKET mode", strerror(errno));
            }
            use_packet = 1;
        }
    }
    if (use_packet) {
        if (hwtype != 0 && hwtype != ARPHRD_ETHER) {
            log_msg(&cfg, 0,
                    "Warning: AF_PACKET mode assumes Ethernet/Wi-Fi L2 framing (iface %s hwtype=%u)",
                    cfg.iface, (unsigned int)hwtype);
        }
        sock = open_packet_socket(ifindex);
        if (sock < 0) {
            log_msg(&cfg, 0, "Failed to open AF_PACKET socket: %s", strerror(errno));
            remove_own_pidfile(cfg.pid_file);
            return 3;
        }
    }

    log_msg(&cfg, 0, "Started on %s (ifindex=%d, mode=%s)",
            cfg.iface, ifindex, use_packet ? "AF_PACKET" : "UDP/546");

    enum client_state state = STATE_SOLICIT;
    struct dhcp6_lease active_lease;
    struct dhcp6_lease best_offer;
    memset(&active_lease, 0, sizeof(active_lease));
    memset(&best_offer, 0, sizeof(best_offer));

    uint8_t xid[3];
    gen_xid(xid);
    uint64_t state_start_ms = now_ms();
    uint64_t next_tx_ms = state_start_ms;
    uint64_t tx_backoff_ms = 1000;
    uint64_t t1_ms = 0, t2_ms = 0, expire_ms = 0;
    uint64_t offer_deadline_ms = 0;
    int have_offer = 0;
    int infinite_lease = 0;
    int req_retries = 0;

    while (g_running) {
        uint64_t now = now_ms();

        if (state == STATE_SOLICIT && have_offer && now >= offer_deadline_ms) {
            state = STATE_REQUEST;
            have_offer = 0;
            req_retries = 0;
            gen_xid(xid);
            state_start_ms = now;
            next_tx_ms = now;
            tx_backoff_ms = 1000;
            log_msg(&cfg, 1, "Selected ADVERTISE (pref=%d), sending REQUEST", best_offer.preference);
        } else if (state == STATE_BOUND) {
            if (!infinite_lease && now >= t1_ms) {
                state = STATE_RENEW;
                gen_xid(xid);
                state_start_ms = now;
                next_tx_ms = now;
                tx_backoff_ms = 2000;
                log_msg(&cfg, 1, "T1 reached, entering RENEW");
            }
        } else if (state == STATE_RENEW) {
            if (now >= t2_ms) {
                state = STATE_REBIND;
                gen_xid(xid);
                state_start_ms = now;
                next_tx_ms = now;
                tx_backoff_ms = 2000;
                log_msg(&cfg, 1, "T2 reached, entering REBIND");
            }
        } else if (state == STATE_REBIND) {
            if (now >= expire_ms) {
                log_msg(&cfg, 0, "Lease expired, returning to SOLICIT");
                run_hook(&cfg, "expire", &active_lease, NULL);
                memset(&active_lease, 0, sizeof(active_lease));
                state = STATE_SOLICIT;
                have_offer = 0;
                gen_xid(xid);
                state_start_ms = now;
                next_tx_ms = now;
                tx_backoff_ms = 1000;
            }
        }

        if (state != STATE_BOUND && !(state == STATE_SOLICIT && have_offer) && now >= next_tx_ms) {
            if (state == STATE_REQUEST && req_retries >= MAX_REQUEST_RETRY) {
                log_msg(&cfg, 0, "REQUEST timed out after %d retries, returning to SOLICIT", req_retries);
                state = STATE_SOLICIT;
                have_offer = 0;
                req_retries = 0;
                gen_xid(xid);
                state_start_ms = now;
                tx_backoff_ms = 1000;
            }

            uint8_t pkt[512];
            uint16_t elapsed_cs = dhcp6_elapsed_cs(state_start_ms, now);
            uint8_t mtype = DHCP6_SOLICIT;
            const uint8_t *sduid = NULL;
            size_t sduid_len = 0;
            const struct in6_addr *req_addr = NULL;

            if (state == STATE_REQUEST) {
                mtype = DHCP6_REQUEST;
                sduid = best_offer.server_duid;
                sduid_len = best_offer.server_duid_len;
                req_addr = &best_offer.addr;
                req_retries++;
            } else if (state == STATE_RENEW) {
                mtype = DHCP6_RENEW;
                sduid = active_lease.server_duid;
                sduid_len = active_lease.server_duid_len;
                req_addr = &active_lease.addr;
            } else if (state == STATE_REBIND) {
                mtype = DHCP6_REBIND;
                req_addr = &active_lease.addr;
            }

            size_t plen = dhcp6_build_message(pkt, sizeof(pkt), mtype, xid,
                                              client_duid, client_duid_len,
                                              sduid, sduid_len, iaid, req_addr, elapsed_cs);
            if (plen > 0) {
                if (send_dhcp6(sock, use_packet, ifindex, &ll_addr, pkt, plen) < 0) {
                    int new_ifindex = 0;
                    uint8_t new_mac[6];
                    unsigned short new_hwtype = 0;
                    struct in6_addr new_ll;
                    memset(&new_ll, 0, sizeof(new_ll));
                    if (get_iface_info(cfg.iface, &new_ifindex, new_mac, &new_hwtype, &new_ll) == 0) {
                        memcpy(mac, new_mac, sizeof(mac));
                        hwtype = new_hwtype;
                        ll_addr = new_ll;
                        if (new_ifindex != ifindex) {
                            int new_sock = use_packet
                                ? open_packet_socket(new_ifindex)
                                : open_udp_socket(cfg.iface, new_ifindex, &ll_addr);
                            if (new_sock >= 0) {
                                close(sock);
                                sock = new_sock;
                                ifindex = new_ifindex;
                                log_msg(&cfg, 0, "Reopened socket on %s (ifindex=%d)", cfg.iface, ifindex);
                            }
                        }
                    }
                } else {
                    log_msg(&cfg, 1, "Sent msg_type=%u", mtype);
                }
            }
            next_tx_ms = now + tx_backoff_ms;
            if (tx_backoff_ms < 30000) tx_backoff_ms *= 2;
        }

        int timeout_ms = 5000;
        if (!(state == STATE_BOUND && infinite_lease)) {
            uint64_t next_wake = next_tx_ms;
            if (state == STATE_BOUND) {
                next_wake = t1_ms;
            } else if (state == STATE_SOLICIT && have_offer) {
                next_wake = offer_deadline_ms;
            } else if (state == STATE_RENEW && t2_ms < next_wake) {
                next_wake = t2_ms;
            } else if (state == STATE_REBIND && expire_ms < next_wake) {
                next_wake = expire_ms;
            }
            timeout_ms = (next_wake > now)
                ? (int)((next_wake - now > 5000ULL) ? 5000ULL : (next_wake - now))
                : 0;
        }

        struct pollfd pfd = { .fd = sock, .events = POLLIN };
        int pr = poll(&pfd, 1, timeout_ms);
        if (pr > 0 && (pfd.revents & POLLIN)) {
            uint8_t rbuf[MAX_PKT_SIZE];
            ssize_t rlen = recv_dhcp6(sock, use_packet, &ll_addr, rbuf, sizeof(rbuf));
            if (rlen > 0) {
                uint8_t rtype = 0;
                uint8_t rxid[3];
                struct dhcp6_lease parsed;
                if (dhcp6_parse_message(rbuf, (size_t)rlen, &rtype, rxid,
                                        client_duid, client_duid_len, iaid, &parsed) == 0 &&
                    memcmp(rxid, xid, 3) == 0) {

                    if ((state == STATE_RENEW || state == STATE_REBIND) &&
                        rtype == DHCP6_REPLY && parsed.status_code == STATUS_NO_BINDING) {
                        log_msg(&cfg, 0, "Server returned NoBinding, expiring lease and restarting SOLICIT");
                        if (!IN6_IS_ADDR_UNSPECIFIED(&active_lease.addr)) {
                            run_hook(&cfg, "expire", &active_lease, NULL);
                            memset(&active_lease, 0, sizeof(active_lease));
                        }
                        state = STATE_SOLICIT;
                        have_offer = 0;
                        gen_xid(xid);
                        state_start_ms = now_ms();
                        next_tx_ms = state_start_ms;
                        tx_backoff_ms = 1000;
                        continue;
                    }

                    if (state == STATE_SOLICIT && rtype == DHCP6_ADVERTISE &&
                        parsed.server_duid_len > 0 &&
                        parsed.status_code == STATUS_SUCCESS &&
                        parsed.has_addr && parsed.vlft > 0 &&
                        !IN6_IS_ADDR_UNSPECIFIED(&parsed.addr)) {
                        if (!have_offer || parsed.preference > best_offer.preference) {
                            best_offer = parsed;
                        }
                        if (parsed.preference == 255) {
                            state = STATE_REQUEST;
                            have_offer = 0;
                            req_retries = 0;
                            gen_xid(xid);
                            state_start_ms = now_ms();
                            next_tx_ms = state_start_ms;
                            tx_backoff_ms = 1000;
                            log_msg(&cfg, 1, "Received ADVERTISE (pref=255), sending REQUEST");
                        } else if (!have_offer) {
                            have_offer = 1;
                            offer_deadline_ms = now_ms() + 500ULL;
                            log_msg(&cfg, 1, "Received ADVERTISE (pref=%d), collecting offers",
                                    parsed.preference);
                        }
                    } else if ((state == STATE_REQUEST || state == STATE_RENEW ||
                                state == STATE_REBIND) &&
                               rtype == DHCP6_REPLY) {
                        int server_ok = 0;
                        if (state == STATE_REQUEST) {
                            server_ok = (parsed.server_duid_len == best_offer.server_duid_len &&
                                         memcmp(parsed.server_duid, best_offer.server_duid,
                                                best_offer.server_duid_len) == 0);
                        } else if (state == STATE_RENEW) {
                            server_ok = (parsed.server_duid_len == active_lease.server_duid_len &&
                                         memcmp(parsed.server_duid, active_lease.server_duid,
                                                active_lease.server_duid_len) == 0);
                        } else {
                            server_ok = (parsed.server_duid_len > 0);
                        }
                        if (!server_ok) continue;

                        if (parsed.status_code == STATUS_SUCCESS &&
                            parsed.has_addr && parsed.vlft == 0) {
                            log_msg(&cfg, 0,
                                    "Server revoked address (vlft=0), expiring lease and restarting SOLICIT");
                            if (!IN6_IS_ADDR_UNSPECIFIED(&active_lease.addr)) {
                                run_hook(&cfg, "expire", &active_lease, NULL);
                                memset(&active_lease, 0, sizeof(active_lease));
                            }
                            state = STATE_SOLICIT;
                            have_offer = 0;
                            gen_xid(xid);
                            state_start_ms = now_ms();
                            next_tx_ms = state_start_ms;
                            tx_backoff_ms = 1000;
                            continue;
                        }

                        if (parsed.status_code == STATUS_SUCCESS &&
                            parsed.has_addr && parsed.vlft > 0 &&
                            !IN6_IS_ADDR_UNSPECIFIED(&parsed.addr)) {
                            const char *ev = (state == STATE_RENEW) ? "renew" :
                                             (state == STATE_REBIND) ? "rebind" : "bound";
                            uint32_t plft, vlft, t1, t2;
                            dhcp6_compute_timers(parsed.plft, parsed.vlft, parsed.t1, parsed.t2,
                                                 &plft, &vlft, &t1, &t2);
                            parsed.plft = plft;
                            parsed.vlft = vlft;
                            parsed.t1 = t1;
                            parsed.t2 = t2;

                            struct in6_addr old_addr;
                            int has_old = 0;
                            if (!IN6_IS_ADDR_UNSPECIFIED(&active_lease.addr) &&
                                memcmp(&active_lease.addr, &parsed.addr, sizeof(struct in6_addr)) != 0) {
                                old_addr = active_lease.addr;
                                has_old = 1;
                            } else if (parsed.has_revoked_addr &&
                                       memcmp(&parsed.revoked_addr, &parsed.addr, sizeof(struct in6_addr)) != 0) {
                                old_addr = parsed.revoked_addr;
                                has_old = 1;
                            }

                            active_lease = parsed;

                            now = now_ms();
                            infinite_lease = (vlft == DHCP6_INFINITY);
                            if (!infinite_lease) {
                                t1_ms = now + (uint64_t)t1 * 1000ULL;
                                t2_ms = now + (uint64_t)t2 * 1000ULL;
                                expire_ms = now + (uint64_t)vlft * 1000ULL;
                            }
                            state = STATE_BOUND;

                            char astr[INET6_ADDRSTRLEN];
                            inet_ntop(AF_INET6, &active_lease.addr, astr, sizeof(astr));
                            log_msg(&cfg, 0, "Lease %s: %s (plft=%us, vlft=%us, t1=%us, t2=%us)",
                                    ev, astr, plft, vlft, t1, t2);
                            run_hook(&cfg, ev, &active_lease, has_old ? &old_addr : NULL);
                            if (cfg.oneshot) break;
                        }
                    }
                }
            }
        }
    }

    if (state == STATE_BOUND || state == STATE_RENEW || state == STATE_REBIND) {
        if (!cfg.oneshot && !IN6_IS_ADDR_UNSPECIFIED(&active_lease.addr)) {
            uint8_t pkt[512];
            gen_xid(xid);
            size_t plen = dhcp6_build_message(pkt, sizeof(pkt), DHCP6_RELEASE, xid,
                                              client_duid, client_duid_len,
                                              active_lease.server_duid, active_lease.server_duid_len,
                                              iaid, &active_lease.addr, 0);
            if (plen > 0) send_dhcp6(sock, use_packet, ifindex, &ll_addr, pkt, plen);
            run_hook(&cfg, "release", &active_lease, NULL);
        }
    }

    close(sock);
    remove_own_pidfile(cfg.pid_file);
    return 0;
}
#endif
