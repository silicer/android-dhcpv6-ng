/*
 * dhcp6_net.c - Linux / Android kernel networking layer for dhcp6na:
 *               NETLINK_ROUTE (monitor, addr/route config, rule lookup),
 *               nl80211 (interface mode & SSID), ICMPv6 RS/RA, sysfs,
 *               /proc/net/udp6 socket owner detection, and UDP/AF_PACKET transport.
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
#include <linux/fib_rules.h>
#include <linux/filter.h>
#include <linux/genetlink.h>
#include <linux/if_addr.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if_arp.h>
#include <netinet/icmp6.h>
#include <netinet/ip6.h>
#include <netinet/udp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

/* Minimal nl80211 numeric IDs (avoid requiring external linux/nl80211.h) */
#define NL80211_CMD_GET_INTERFACE 5U
#define NL80211_ATTR_IFINDEX      3U
#define NL80211_ATTR_IFTYPE       5U
#define NL80211_ATTR_SSID         52U

static uint32_t next_nl_seq(void) {
    static uint32_t seq = 1;
    seq++;
    if (seq == 0) seq = 1;
    return seq;
}

static int add_rtattr(struct nlmsghdr *nlh, size_t max_len, unsigned short type,
                      const void *data, size_t dlen) {
    size_t rta_len = RTA_LENGTH(dlen);
    size_t aligned = NLMSG_ALIGN(nlh->nlmsg_len);
    if (aligned + RTA_ALIGN(rta_len) > max_len) return -1;

    struct rtattr *rta = (struct rtattr *)((uint8_t *)nlh + aligned);
    rta->rta_type = type;
    rta->rta_len = (unsigned short)rta_len;
    if (dlen > 0 && data) {
        memcpy(RTA_DATA(rta), data, dlen);
    }
    nlh->nlmsg_len = (uint32_t)(aligned + RTA_ALIGN(rta_len));
    return 0;
}

static size_t align4(size_t v) {
    return (v + 3U) & ~((size_t)3U);
}

#define SAFE_NLA_HDRLEN align4(sizeof(struct nlattr))

static int add_nlattr(struct nlmsghdr *nlh, size_t max_len, unsigned short type,
                      const void *data, size_t dlen) {
    size_t nla_len = SAFE_NLA_HDRLEN + dlen;
    size_t aligned = NLMSG_ALIGN(nlh->nlmsg_len);
    if (aligned + align4(nla_len) > max_len) return -1;

    struct nlattr *nla = (struct nlattr *)((uint8_t *)nlh + aligned);
    nla->nla_type = type;
    nla->nla_len = (uint16_t)nla_len;
    if (dlen > 0 && data) {
        memcpy((uint8_t *)nla + SAFE_NLA_HDRLEN, data, dlen);
    }
    nlh->nlmsg_len = (uint32_t)(aligned + align4(nla_len));
    return 0;
}

static int open_nl_req_socket(int protocol) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, protocol);
    if (fd < 0) return -1;

    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }

    struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    return fd;
}

static uint64_t net_mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static int nl_poll_in(int fd, int timeout_ms) {
    for (;;) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        int pr = poll(&pfd, 1, timeout_ms);
        if (pr < 0 && errno == EINTR) continue;
        return pr;
    }
}

static ssize_t nl_recv_retry(int fd, void *buf, size_t len) {
    for (;;) {
        ssize_t n = recv(fd, buf, len, 0);
        if (n < 0 && errno == EINTR) continue;
        return n;
    }
}

static int nl_talk_ack(int fd, struct nlmsghdr *nlh) {
    uint32_t seq = nlh->nlmsg_seq;
    ssize_t sn;
    do {
        sn = send(fd, nlh, nlh->nlmsg_len, 0);
    } while (sn < 0 && errno == EINTR);
    if (sn != (ssize_t)nlh->nlmsg_len) {
        return -1;
    }

    uint8_t buf[4096];
    for (;;) {
        if (nl_poll_in(fd, 1000) <= 0) return -1;

        ssize_t n = nl_recv_retry(fd, buf, sizeof(buf));
        if (n <= 0) return -1;

        size_t rem = (size_t)n;
        const uint8_t *cur = buf;
        while (rem >= sizeof(struct nlmsghdr)) {
            struct nlmsghdr hdr;
            memcpy(&hdr, cur, sizeof(hdr));
            if (hdr.nlmsg_len < sizeof(struct nlmsghdr) || hdr.nlmsg_len > rem) break;

            if (hdr.nlmsg_seq == seq && hdr.nlmsg_type == NLMSG_ERROR) {
                if (hdr.nlmsg_len >= sizeof(struct nlmsghdr) + sizeof(struct nlmsgerr)) {
                    struct nlmsgerr err;
                    memcpy(&err, cur + sizeof(struct nlmsghdr), sizeof(err));
                    if (err.error == 0) return 0;
                    errno = -err.error;
                    return -1;
                }
                return -1;
            }
            size_t step = NLMSG_ALIGN(hdr.nlmsg_len);
            if (step > rem) break;
            cur += step;
            rem -= step;
        }
    }
}

int nl_open_route_monitor(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
    if (fd < 0) return -1;

    int rcvbuf = 262144;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    sa.nl_groups = RTMGRP_LINK | RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_ROUTE;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

int nl_send_dump(int fd, uint16_t rtm_type, unsigned char family) {
    struct {
        struct nlmsghdr nlh;
        struct rtgenmsg rtgen;
    } req;
    memset(&req, 0, sizeof(req));
    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(req.rtgen));
    req.nlh.nlmsg_type = rtm_type;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.nlh.nlmsg_seq = next_nl_seq();
    req.rtgen.rtgen_family = family;

    ssize_t n = send(fd, &req, req.nlh.nlmsg_len, 0);
    return (n == (ssize_t)req.nlh.nlmsg_len) ? 0 : -1;
}

int nl_addr_configure(int ifindex, const struct in6_addr *addr,
                      uint32_t plft, uint32_t vlft, int is_add) {
    if (ifindex <= 0 || !addr || IN6_IS_ADDR_UNSPECIFIED(addr)) return -1;

    int fd = open_nl_req_socket(NETLINK_ROUTE);
    if (fd < 0) return -1;

    uint8_t buf[256];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    struct ifaddrmsg *ifa = (struct ifaddrmsg *)NLMSG_DATA(nlh);

    nlh->nlmsg_len = NLMSG_LENGTH(sizeof(*ifa));
    nlh->nlmsg_seq = next_nl_seq();
    nlh->nlmsg_type = is_add ? RTM_NEWADDR : RTM_DELADDR;
    nlh->nlmsg_flags = is_add
        ? (NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE)
        : (NLM_F_REQUEST | NLM_F_ACK);

    ifa->ifa_family = AF_INET6;
    ifa->ifa_prefixlen = 128;
    ifa->ifa_scope = RT_SCOPE_UNIVERSE;
    ifa->ifa_index = (uint32_t)ifindex;

    if (add_rtattr(nlh, sizeof(buf), IFA_LOCAL, addr, sizeof(*addr)) < 0 ||
        add_rtattr(nlh, sizeof(buf), IFA_ADDRESS, addr, sizeof(*addr)) < 0) {
        close(fd);
        return -1;
    }

    if (is_add) {
        struct ifa_cacheinfo ci;
        memset(&ci, 0, sizeof(ci));
        ci.ifa_prefered = plft;
        ci.ifa_valid = vlft;
        if (add_rtattr(nlh, sizeof(buf), IFA_CACHEINFO, &ci, sizeof(ci)) < 0) {
            close(fd);
            return -1;
        }
    }

    int rc = nl_talk_ack(fd, nlh);
    if (rc < 0 && !is_add && errno == EADDRNOTAVAIL) {
        rc = 0;
    }
    close(fd);
    return rc;
}

static int parse_route_dump_for_table(int fd, uint32_t seq, int ifindex) {
    uint8_t buf[16384];
    int found_table = 0;
    int done = 0;

    while (!done) {
        ssize_t n = nl_recv_retry(fd, buf, sizeof(buf));
        if (n <= 0) break;

        size_t rem = (size_t)n;
        const uint8_t *cur = buf;
        while (rem >= sizeof(struct nlmsghdr)) {
            struct nlmsghdr hdr;
            memcpy(&hdr, cur, sizeof(hdr));
            if (hdr.nlmsg_len < sizeof(struct nlmsghdr) || hdr.nlmsg_len > rem) break;

            if (hdr.nlmsg_seq == seq) {
                if (hdr.nlmsg_type == NLMSG_DONE || hdr.nlmsg_type == NLMSG_ERROR) {
                    done = 1;
                    break;
                }
                if (hdr.nlmsg_type == RTM_NEWROUTE &&
                    hdr.nlmsg_len >= NLMSG_LENGTH(sizeof(struct rtmsg))) {
                    struct rtmsg rtm;
                    memcpy(&rtm, cur + NLMSG_HDRLEN, sizeof(rtm));

                    uint32_t tbl = rtm.rtm_table;
                    int oif = 0;
                    size_t attr_off = NLMSG_ALIGN(NLMSG_HDRLEN + sizeof(struct rtmsg));
                    size_t attr_rem = (hdr.nlmsg_len > attr_off) ? (hdr.nlmsg_len - attr_off) : 0;
                    const uint8_t *aptr = cur + attr_off;

                    while (attr_rem >= sizeof(struct rtattr)) {
                        struct rtattr rta;
                        memcpy(&rta, aptr, sizeof(rta));
                        if (rta.rta_len < sizeof(struct rtattr) || rta.rta_len > attr_rem) break;
                        size_t pay_len = rta.rta_len - RTA_LENGTH(0);
                        const uint8_t *pay = aptr + RTA_LENGTH(0);

                        if (rta.rta_type == RTA_OIF && pay_len >= sizeof(uint32_t)) {
                            uint32_t v = 0;
                            memcpy(&v, pay, sizeof(v));
                            oif = (int)v;
                        } else if (rta.rta_type == RTA_TABLE && pay_len >= sizeof(uint32_t)) {
                            memcpy(&tbl, pay, sizeof(tbl));
                        }

                        size_t astep = RTA_ALIGN(rta.rta_len);
                        if (astep > attr_rem) break;
                        aptr += astep;
                        attr_rem -= astep;
                    }

                    if (found_table == 0 && oif == ifindex && tbl >= 1000U) {
                        found_table = (int)tbl;
                    }
                }
            }
            size_t step = NLMSG_ALIGN(hdr.nlmsg_len);
            if (step > rem) break;
            cur += step;
            rem -= step;
        }
    }
    return found_table;
}

static int parse_rule_dump_for_table(int fd, uint32_t seq, const char *iface) {
    uint8_t buf[8192];
    int found_table = 0;
    int done = 0;

    while (!done) {
        ssize_t n = nl_recv_retry(fd, buf, sizeof(buf));
        if (n <= 0) break;

        size_t rem = (size_t)n;
        const uint8_t *cur = buf;
        while (rem >= sizeof(struct nlmsghdr)) {
            struct nlmsghdr hdr;
            memcpy(&hdr, cur, sizeof(hdr));
            if (hdr.nlmsg_len < sizeof(struct nlmsghdr) || hdr.nlmsg_len > rem) break;

            if (hdr.nlmsg_seq == seq) {
                if (hdr.nlmsg_type == NLMSG_DONE || hdr.nlmsg_type == NLMSG_ERROR) {
                    done = 1;
                    break;
                }
                if (hdr.nlmsg_type == RTM_NEWRULE &&
                    hdr.nlmsg_len >= NLMSG_LENGTH(sizeof(struct fib_rule_hdr))) {
                    struct fib_rule_hdr frh;
                    memcpy(&frh, cur + NLMSG_HDRLEN, sizeof(frh));

                    uint32_t tbl = frh.table;
                    int matched_if = 0;
                    size_t attr_off = NLMSG_ALIGN(NLMSG_HDRLEN + sizeof(struct fib_rule_hdr));
                    size_t attr_rem = (hdr.nlmsg_len > attr_off) ? (hdr.nlmsg_len - attr_off) : 0;
                    const uint8_t *aptr = cur + attr_off;

                    while (attr_rem >= sizeof(struct rtattr)) {
                        struct rtattr rta;
                        memcpy(&rta, aptr, sizeof(rta));
                        if (rta.rta_len < sizeof(struct rtattr) || rta.rta_len > attr_rem) break;
                        size_t pay_len = rta.rta_len - RTA_LENGTH(0);
                        const uint8_t *pay = aptr + RTA_LENGTH(0);

                        if ((rta.rta_type == FRA_OIFNAME || rta.rta_type == FRA_IIFNAME) &&
                            pay_len > 0) {
                            char ifname[IFNAMSIZ];
                            size_t cpy = (pay_len < sizeof(ifname)) ? pay_len : (sizeof(ifname) - 1);
                            memcpy(ifname, pay, cpy);
                            ifname[cpy] = '\0';
                            if (strcmp(ifname, iface) == 0) matched_if = 1;
                        } else if (rta.rta_type == FRA_TABLE && pay_len >= sizeof(uint32_t)) {
                            memcpy(&tbl, pay, sizeof(tbl));
                        }

                        size_t astep = RTA_ALIGN(rta.rta_len);
                        if (astep > attr_rem) break;
                        aptr += astep;
                        attr_rem -= astep;
                    }

                    if (found_table == 0 && matched_if && tbl >= 1000U) {
                        found_table = (int)tbl;
                    }
                }
            }
            size_t step = NLMSG_ALIGN(hdr.nlmsg_len);
            if (step > rem) break;
            cur += step;
            rem -= step;
        }
    }
    return found_table;
}

int nl_find_android_table(const char *iface, int ifindex) {
    if (!iface || !iface[0]) return 0;

    /* 1) Check /data/misc/net/rt_tables first (AOSP RouteController >= 1000) */
    FILE *f = fopen("/data/misc/net/rt_tables", "r");
    if (f) {
        char line[128];
        while (fgets(line, sizeof(line), f)) {
            unsigned int tid = 0;
            char tname[IFNAMSIZ + 16];
            if (sscanf(line, "%u %31s", &tid, tname) == 2) {
                if (tid >= 1000U && strcmp(tname, iface) == 0) {
                    fclose(f);
                    return (int)tid;
                }
            }
        }
        fclose(f);
    }

    int fd = open_nl_req_socket(NETLINK_ROUTE);
    if (fd < 0) return 0;

    int tbl = 0;
    /* 2) Query RTM_GETROUTE dump for routes on ifindex with table >= 1000 */
    if (ifindex > 0) {
        struct {
            struct nlmsghdr nlh;
            struct rtmsg rtm;
        } req;
        memset(&req, 0, sizeof(req));
        req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(req.rtm));
        req.nlh.nlmsg_type = RTM_GETROUTE;
        req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
        req.nlh.nlmsg_seq = next_nl_seq();
        req.rtm.rtm_family = AF_INET6;
        if (send(fd, &req, req.nlh.nlmsg_len, 0) == (ssize_t)req.nlh.nlmsg_len) {
            tbl = parse_route_dump_for_table(fd, req.nlh.nlmsg_seq, ifindex);
        }
    }

    /* 3) Fallback: query RTM_GETRULE dump matching oif/iif */
    if (tbl == 0) {
        struct {
            struct nlmsghdr nlh;
            struct fib_rule_hdr frh;
        } rreq;
        memset(&rreq, 0, sizeof(rreq));
        rreq.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(rreq.frh));
        rreq.nlh.nlmsg_type = RTM_GETRULE;
        rreq.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
        rreq.nlh.nlmsg_seq = next_nl_seq();
        rreq.frh.family = AF_INET6;
        if (send(fd, &rreq, rreq.nlh.nlmsg_len, 0) == (ssize_t)rreq.nlh.nlmsg_len) {
            tbl = parse_rule_dump_for_table(fd, rreq.nlh.nlmsg_seq, iface);
        }
    }

    close(fd);
    return tbl;
}

int nl_check_and_sync_default_route(int ifindex, int table_id,
                                    const struct in6_addr *ra_gw,
                                    int *out_route_ok,
                                    int *out_own_route) {
    if (out_route_ok) *out_route_ok = 0;
    if (ifindex <= 0 || table_id <= 0) return -1;

    int fd = open_nl_req_socket(NETLINK_ROUTE);
    if (fd < 0) return -1;

    struct {
        struct nlmsghdr nlh;
        struct rtmsg rtm;
    } req;
    memset(&req, 0, sizeof(req));
    req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(req.rtm));
    req.nlh.nlmsg_type = RTM_GETROUTE;
    req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.nlh.nlmsg_seq = next_nl_seq();
    req.rtm.rtm_family = AF_INET6;

    if (send(fd, &req, req.nlh.nlmsg_len, 0) != (ssize_t)req.nlh.nlmsg_len) {
        close(fd);
        return -1;
    }

    int has_foreign_default = 0;
    int has_own_default = 0;
    struct in6_addr own_gw;
    memset(&own_gw, 0, sizeof(own_gw));
    int has_main_gw = 0;
    struct in6_addr main_gw;
    memset(&main_gw, 0, sizeof(main_gw));
    int scan_ok = 0;

    uint8_t buf[16384];
    int done = 0;
    while (!done) {
        ssize_t n = nl_recv_retry(fd, buf, sizeof(buf));
        if (n <= 0) break;

        size_t rem = (size_t)n;
        const uint8_t *cur = buf;
        while (rem >= sizeof(struct nlmsghdr)) {
            struct nlmsghdr hdr;
            memcpy(&hdr, cur, sizeof(hdr));
            if (hdr.nlmsg_len < sizeof(struct nlmsghdr) || hdr.nlmsg_len > rem) break;

            if (hdr.nlmsg_seq == req.nlh.nlmsg_seq) {
                if (hdr.nlmsg_type == NLMSG_DONE) {
                    scan_ok = 1;
                    done = 1;
                    break;
                }
                if (hdr.nlmsg_type == NLMSG_ERROR) {
                    done = 1;
                    break;
                }
                if (hdr.nlmsg_type == RTM_NEWROUTE &&
                    hdr.nlmsg_len >= NLMSG_LENGTH(sizeof(struct rtmsg))) {
                    struct rtmsg rtm;
                    memcpy(&rtm, cur + NLMSG_HDRLEN, sizeof(rtm));

                    uint32_t tbl = rtm.rtm_table;
                    int oif = 0;
                    int has_gw = 0;
                    struct in6_addr gw;
                    memset(&gw, 0, sizeof(gw));

                    size_t attr_off = NLMSG_ALIGN(NLMSG_HDRLEN + sizeof(struct rtmsg));
                    size_t attr_rem = (hdr.nlmsg_len > attr_off) ? (hdr.nlmsg_len - attr_off) : 0;
                    const uint8_t *aptr = cur + attr_off;

                    while (attr_rem >= sizeof(struct rtattr)) {
                        struct rtattr rta;
                        memcpy(&rta, aptr, sizeof(rta));
                        if (rta.rta_len < sizeof(struct rtattr) || rta.rta_len > attr_rem) break;
                        size_t pay_len = rta.rta_len - RTA_LENGTH(0);
                        const uint8_t *pay = aptr + RTA_LENGTH(0);

                        if (rta.rta_type == RTA_OIF && pay_len >= sizeof(uint32_t)) {
                            uint32_t v = 0;
                            memcpy(&v, pay, sizeof(v));
                            oif = (int)v;
                        } else if (rta.rta_type == RTA_TABLE && pay_len >= sizeof(uint32_t)) {
                            memcpy(&tbl, pay, sizeof(tbl));
                        } else if (rta.rta_type == RTA_GATEWAY && pay_len >= sizeof(struct in6_addr)) {
                            memcpy(&gw, pay, sizeof(struct in6_addr));
                            has_gw = 1;
                        }

                        size_t astep = RTA_ALIGN(rta.rta_len);
                        if (astep > attr_rem) break;
                        aptr += astep;
                        attr_rem -= astep;
                    }

                    if (rtm.rtm_dst_len == 0 && rtm.rtm_type == RTN_UNICAST && oif == ifindex) {
                        if (tbl == (uint32_t)table_id) {
                            if (rtm.rtm_protocol == RTPROT_DHCP6NA) {
                                has_own_default = 1;
                                if (has_gw) own_gw = gw;
                            } else {
                                has_foreign_default = 1;
                            }
                        } else if (tbl == RT_TABLE_MAIN &&
                                   rtm.rtm_protocol != RTPROT_DHCP6NA &&
                                   has_gw && !has_main_gw) {
                            main_gw = gw;
                            has_main_gw = 1;
                        }
                    }
                }
            }
            size_t step = NLMSG_ALIGN(hdr.nlmsg_len);
            if (step > rem) break;
            cur += step;
            rem -= step;
        }
    }

    const struct in6_addr *use_gw = NULL;
    if (ra_gw && !IN6_IS_ADDR_UNSPECIFIED(ra_gw)) {
        use_gw = ra_gw;
    } else if (has_main_gw && !IN6_IS_ADDR_UNSPECIFIED(&main_gw)) {
        use_gw = &main_gw;
    }

    if (has_foreign_default) {
        if (out_route_ok) *out_route_ok = 1;
        if (out_own_route) *out_own_route = has_own_default;
        close(fd);
        return 0;
    }

    if (has_own_default) {
        if (out_own_route) *out_own_route = 1;
        if (!use_gw || memcmp(&own_gw, use_gw, sizeof(struct in6_addr)) == 0) {
            if (out_route_ok) *out_route_ok = 1;
            close(fd);
            return 0;
        }
        /* Fall through to update our route's gateway with NLM_F_REPLACE */
    } else if (scan_ok && out_own_route) {
        *out_own_route = 0;
    }

    if (!use_gw) {
        close(fd);
        return 0;
    }

    uint8_t rbuf[256];
    memset(rbuf, 0, sizeof(rbuf));
    struct nlmsghdr *nlh = (struct nlmsghdr *)rbuf;
    struct rtmsg *rtm = (struct rtmsg *)NLMSG_DATA(nlh);

    nlh->nlmsg_len = NLMSG_LENGTH(sizeof(*rtm));
    nlh->nlmsg_type = RTM_NEWROUTE;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
    nlh->nlmsg_seq = next_nl_seq();

    rtm->rtm_family = AF_INET6;
    rtm->rtm_table = RT_TABLE_UNSPEC;
    rtm->rtm_protocol = RTPROT_DHCP6NA;
    rtm->rtm_scope = RT_SCOPE_UNIVERSE;
    rtm->rtm_type = RTN_UNICAST;

    uint32_t tbl32 = (uint32_t)table_id;
    uint32_t oif32 = (uint32_t)ifindex;
    if (add_rtattr(nlh, sizeof(rbuf), RTA_TABLE, &tbl32, sizeof(tbl32)) < 0 ||
        add_rtattr(nlh, sizeof(rbuf), RTA_GATEWAY, use_gw, sizeof(*use_gw)) < 0 ||
        add_rtattr(nlh, sizeof(rbuf), RTA_OIF, &oif32, sizeof(oif32)) < 0) {
        close(fd);
        return -1;
    }

    int rc = nl_talk_ack(fd, nlh);
    close(fd);
    if (rc == 0) {
        if (out_route_ok) *out_route_ok = 1;
        if (out_own_route) *out_own_route = 1;
        return 1;
    }
    return -1;
}

int nl_remove_own_default_route(int ifindex, int table_id) {
    if (ifindex <= 0 || table_id <= 0) return -1;

    int fd = open_nl_req_socket(NETLINK_ROUTE);
    if (fd < 0) return -1;

    uint8_t rbuf[256];
    memset(rbuf, 0, sizeof(rbuf));
    struct nlmsghdr *nlh = (struct nlmsghdr *)rbuf;
    struct rtmsg *rtm = (struct rtmsg *)NLMSG_DATA(nlh);

    nlh->nlmsg_len = NLMSG_LENGTH(sizeof(*rtm));
    nlh->nlmsg_type = RTM_DELROUTE;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nlh->nlmsg_seq = next_nl_seq();

    rtm->rtm_family = AF_INET6;
    rtm->rtm_dst_len = 0;
    rtm->rtm_table = RT_TABLE_UNSPEC;
    rtm->rtm_protocol = RTPROT_DHCP6NA;
    rtm->rtm_scope = RT_SCOPE_UNIVERSE;
    rtm->rtm_type = RTN_UNICAST;

    uint32_t tbl32 = (uint32_t)table_id;
    uint32_t oif32 = (uint32_t)ifindex;
    if (add_rtattr(nlh, sizeof(rbuf), RTA_TABLE, &tbl32, sizeof(tbl32)) < 0 ||
        add_rtattr(nlh, sizeof(rbuf), RTA_OIF, &oif32, sizeof(oif32)) < 0) {
        close(fd);
        return -1;
    }

    int rc = nl_talk_ack(fd, nlh);
    if (rc < 0 && errno == ESRCH) {
        rc = 0;
    }
    close(fd);
    return rc;
}

static uint16_t resolve_nl80211_family(int fd) {
    uint8_t buf[256];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    struct genlmsghdr *gnl = (struct genlmsghdr *)NLMSG_DATA(nlh);

    nlh->nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
    nlh->nlmsg_type = GENL_ID_CTRL;
    nlh->nlmsg_flags = NLM_F_REQUEST;
    nlh->nlmsg_seq = next_nl_seq();
    gnl->cmd = CTRL_CMD_GETFAMILY;
    gnl->version = 1;

    static const char fname[] = "nl80211";
    if (add_nlattr(nlh, sizeof(buf), CTRL_ATTR_FAMILY_NAME, fname, sizeof(fname)) < 0) {
        return 0;
    }

    if (send(fd, nlh, nlh->nlmsg_len, 0) != (ssize_t)nlh->nlmsg_len) {
        return 0;
    }

    uint8_t rbuf[2048];
    ssize_t n = nl_recv_retry(fd, rbuf, sizeof(rbuf));
    if (n < (ssize_t)(NLMSG_HDRLEN + GENL_HDRLEN)) return 0;

    struct nlmsghdr hdr;
    memcpy(&hdr, rbuf, sizeof(hdr));
    if (hdr.nlmsg_type == NLMSG_ERROR || hdr.nlmsg_len > (size_t)n) return 0;

    size_t attr_off = NLMSG_HDRLEN + GENL_HDRLEN;
    size_t attr_rem = (hdr.nlmsg_len > attr_off) ? (hdr.nlmsg_len - attr_off) : 0;
    const uint8_t *aptr = rbuf + attr_off;

    while (attr_rem >= SAFE_NLA_HDRLEN) {
        struct nlattr nla;
        memcpy(&nla, aptr, sizeof(nla));
        if (nla.nla_len < SAFE_NLA_HDRLEN || nla.nla_len > attr_rem) break;
        if (nla.nla_type == CTRL_ATTR_FAMILY_ID &&
            nla.nla_len >= SAFE_NLA_HDRLEN + sizeof(uint16_t)) {
            uint16_t fid = 0;
            memcpy(&fid, aptr + SAFE_NLA_HDRLEN, sizeof(fid));
            return fid;
        }
        size_t step = align4(nla.nla_len);
        if (step > attr_rem) break;
        aptr += step;
        attr_rem -= step;
    }
    return 0;
}

int nl80211_query_iface(int ifindex, int *out_iftype, char *out_ssid, size_t ssid_cap) {
    if (out_iftype) *out_iftype = 0;
    if (out_ssid && ssid_cap > 0) out_ssid[0] = '\0';
    if (ifindex <= 0) return -1;

    static uint16_t cached_family = 0;
    static uint64_t last_fail_ms = 0;

    if (cached_family == 0 && last_fail_ms != 0) {
        uint64_t now = net_mono_ms();
        if (now >= last_fail_ms && (now - last_fail_ms) < 30000ULL) {
            return -1;
        }
    }

    int fd = open_nl_req_socket(NETLINK_GENERIC);
    if (fd < 0) return -1;

    if (cached_family == 0) {
        cached_family = resolve_nl80211_family(fd);
        if (cached_family == 0) {
            last_fail_ms = net_mono_ms();
            close(fd);
            return -1;
        }
        last_fail_ms = 0;
    }

    uint8_t buf[256];
    memset(buf, 0, sizeof(buf));
    struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
    struct genlmsghdr *gnl = (struct genlmsghdr *)NLMSG_DATA(nlh);

    nlh->nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
    nlh->nlmsg_type = cached_family;
    nlh->nlmsg_flags = NLM_F_REQUEST;
    nlh->nlmsg_seq = next_nl_seq();
    gnl->cmd = NL80211_CMD_GET_INTERFACE;
    gnl->version = 0;

    uint32_t idx32 = (uint32_t)ifindex;
    if (add_nlattr(nlh, sizeof(buf), NL80211_ATTR_IFINDEX, &idx32, sizeof(idx32)) < 0) {
        close(fd);
        return -1;
    }

    if (send(fd, nlh, nlh->nlmsg_len, 0) != (ssize_t)nlh->nlmsg_len) {
        close(fd);
        return -1;
    }

    uint8_t rbuf[4096];
    ssize_t n = nl_recv_retry(fd, rbuf, sizeof(rbuf));
    close(fd);
    if (n < (ssize_t)(NLMSG_HDRLEN + GENL_HDRLEN)) return -1;

    struct nlmsghdr hdr;
    memcpy(&hdr, rbuf, sizeof(hdr));
    if (hdr.nlmsg_type == NLMSG_ERROR || hdr.nlmsg_len > (size_t)n) return -1;

    size_t attr_off = NLMSG_HDRLEN + GENL_HDRLEN;
    size_t attr_rem = (hdr.nlmsg_len > attr_off) ? (hdr.nlmsg_len - attr_off) : 0;
    const uint8_t *aptr = rbuf + attr_off;
    int got_any = 0;

    while (attr_rem >= SAFE_NLA_HDRLEN) {
        struct nlattr nla;
        memcpy(&nla, aptr, sizeof(nla));
        if (nla.nla_len < SAFE_NLA_HDRLEN || nla.nla_len > attr_rem) break;
        size_t pay_len = (size_t)nla.nla_len - SAFE_NLA_HDRLEN;
        const uint8_t *pay = aptr + SAFE_NLA_HDRLEN;

        if (nla.nla_type == NL80211_ATTR_IFTYPE && pay_len >= sizeof(uint32_t)) {
            uint32_t ift = 0;
            memcpy(&ift, pay, sizeof(ift));
            if (out_iftype) *out_iftype = (int)ift;
            got_any = 1;
        } else if (nla.nla_type == NL80211_ATTR_SSID && out_ssid && ssid_cap > 0) {
            size_t cpy = (pay_len < ssid_cap - 1U) ? pay_len : (ssid_cap - 1U);
            memcpy(out_ssid, pay, cpy);
            out_ssid[cpy] = '\0';
        }

        size_t step = align4(nla.nla_len);
        if (step > attr_rem) break;
        aptr += step;
        attr_rem -= step;
    }

    return got_any ? 0 : -1;
}

int sysfs_read_iface_meta(const char *name, unsigned short *out_arptype, int *out_has_wireless) {
    if (out_has_wireless) *out_has_wireless = 0;
    if (!name || !name[0]) return -1;

    int type_ok = 0;
    char path[160];
    snprintf(path, sizeof(path), "/sys/class/net/%s/type", name);
    FILE *f = fopen(path, "r");
    if (f) {
        unsigned int t = 0;
        if (fscanf(f, "%u", &t) == 1) {
            if (out_arptype) *out_arptype = (unsigned short)t;
            type_ok = 1;
        }
        fclose(f);
    }

    if (out_has_wireless) {
        struct stat st;
        snprintf(path, sizeof(path), "/sys/class/net/%s/wireless", name);
        if (stat(path, &st) == 0) {
            *out_has_wireless = 1;
        } else {
            snprintf(path, sizeof(path), "/sys/class/net/%s/phy80211", name);
            if (stat(path, &st) == 0) {
                *out_has_wireless = 1;
            }
        }
    }
    return type_ok ? 0 : -1;
}

static int find_pid_by_socket_inode(unsigned long inode, char *out_name, size_t cap) {
    if (inode == 0) return -1;

    char target[64];
    snprintf(target, sizeof(target), "socket:[%lu]", inode);

    DIR *proc = opendir("/proc");
    if (!proc) return -1;

    struct dirent *de;
    int found = 0;
    while (!found && (de = readdir(proc)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0]) || strlen(de->d_name) > 20U) continue;
        char fddir_path[64];
        snprintf(fddir_path, sizeof(fddir_path), "/proc/%.20s/fd", de->d_name);
        DIR *fddir = opendir(fddir_path);
        if (!fddir) continue;

        struct dirent *fde;
        while ((fde = readdir(fddir)) != NULL) {
            if (fde->d_name[0] == '.' || strlen(fde->d_name) > 20U) continue;
            char linkpath[96], linkbuf[128];
            snprintf(linkpath, sizeof(linkpath), "%s/%.20s", fddir_path, fde->d_name);
            ssize_t r = readlink(linkpath, linkbuf, sizeof(linkbuf) - 1);
            if (r > 0) {
                linkbuf[r] = '\0';
                if (strcmp(linkbuf, target) == 0) {
                    char comm[64] = "unknown";
                    char cpath[64];
                    snprintf(cpath, sizeof(cpath), "/proc/%.20s/comm", de->d_name);
                    FILE *cf = fopen(cpath, "r");
                    if (cf) {
                        if (fgets(comm, sizeof(comm), cf)) {
                            comm[strcspn(comm, "\r\n")] = '\0';
                        }
                        fclose(cf);
                    }
                    snprintf(out_name, cap, "%s (PID %.20s)", comm, de->d_name);
                    found = 1;
                    break;
                }
            }
        }
        closedir(fddir);
    }
    closedir(proc);
    return found ? 0 : -1;
}

void detect_udp546_holder(char *out_buf, size_t cap) {
    if (!out_buf || cap == 0) return;
    snprintf(out_buf, cap, "free");

    FILE *f = fopen("/proc/net/udp6", "r");
    if (!f) return;

    char line[512];
    /* Skip header line */
    if (!fgets(line, sizeof(line), f)) {
        fclose(f);
        return;
    }

    while (fgets(line, sizeof(line), f)) {
        char local_addr[128], rem_addr[128], st[16], txrx[32], trtm[32];
        unsigned int retrnsmt = 0, uid = 0, timeout = 0;
        unsigned long inode = 0;
        if (sscanf(line, "%*d: %127s %127s %15s %31s %31s %x %u %u %lu",
                   local_addr, rem_addr, st, txrx, trtm, &retrnsmt,
                   &uid, &timeout, &inode) >= 9) {
            char *colon = strrchr(local_addr, ':');
            if (colon && strcasecmp(colon + 1, "0222") == 0) {
                if (find_pid_by_socket_inode(inode, out_buf, cap) != 0) {
                    snprintf(out_buf, cap, "bound (uid %u)", uid);
                }
                break;
            }
        }
    }
    fclose(f);
}

int icmp6_open_ra_socket(void) {
    int fd = socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_ICMPV6);
    if (fd < 0) return -1;

    struct icmp6_filter filt;
    ICMP6_FILTER_SETBLOCKALL(&filt);
    ICMP6_FILTER_SETPASS(ND_ROUTER_ADVERT, &filt);
    if (setsockopt(fd, IPPROTO_ICMPV6, ICMP6_FILTER, &filt, sizeof(filt)) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }

    int on = 1;
    setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, sizeof(on));
    setsockopt(fd, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &on, sizeof(on));
    int hops = 255;
    setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof(hops));
    return fd;
}

int icmp6_send_rs(int ra_fd, int ifindex, const uint8_t mac[6]) {
    if (ra_fd < 0 || ifindex <= 0) return -1;

    struct sockaddr_in6 dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin6_family = AF_INET6;
    inet_pton(AF_INET6, "ff02::2", &dst.sin6_addr);
    dst.sin6_scope_id = (uint32_t)ifindex;

    uint8_t rs[16];
    memset(rs, 0, sizeof(rs));
    rs[0] = ND_ROUTER_SOLICIT;
    rs[1] = 0;
    size_t rs_len = 8;

    if (mac != NULL &&
        (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) != 0) {
        /* RFC 4861 Source Link-Layer Address Option (type=1, length=1*8 bytes) */
        rs[8] = 1;
        rs[9] = 1;
        memcpy(rs + 10, mac, 6);
        rs_len = 16;
    }

    uint8_t ctrl[CMSG_SPACE(sizeof(struct in6_pktinfo)) + CMSG_SPACE(sizeof(int))];
    memset(ctrl, 0, sizeof(ctrl));

    struct iovec iov = { .iov_base = rs, .iov_len = rs_len };
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_name = &dst;
    msg.msg_namelen = sizeof(dst);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl;
    msg.msg_controllen = sizeof(ctrl);

    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    if (!cm) return -1;
    cm->cmsg_level = IPPROTO_IPV6;
    cm->cmsg_type = IPV6_PKTINFO;
    cm->cmsg_len = CMSG_LEN(sizeof(struct in6_pktinfo));
    struct in6_pktinfo pi;
    memset(&pi, 0, sizeof(pi));
    pi.ipi6_ifindex = (unsigned int)ifindex;
    memcpy(CMSG_DATA(cm), &pi, sizeof(pi));

    cm = CMSG_NXTHDR(&msg, cm);
    if (cm) {
        cm->cmsg_level = IPPROTO_IPV6;
        cm->cmsg_type = IPV6_HOPLIMIT;
        cm->cmsg_len = CMSG_LEN(sizeof(int));
        int hops = 255;
        memcpy(CMSG_DATA(cm), &hops, sizeof(hops));
    }

    ssize_t n = sendmsg(ra_fd, &msg, 0);
    return (n == (ssize_t)rs_len) ? 0 : -1;
}

int icmp6_recv_ra(int ra_fd, int *out_ifindex, struct dhcp6_ra_info *out_ra) {
    if (ra_fd < 0 || !out_ifindex || !out_ra) return -1;

    uint8_t pkt[MAX_PKT_SIZE];
    uint8_t ctrl[256];
    struct sockaddr_in6 src;
    struct iovec iov = { .iov_base = pkt, .iov_len = sizeof(pkt) };
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_name = &src;
    msg.msg_namelen = sizeof(src);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl;
    msg.msg_controllen = sizeof(ctrl);

    ssize_t n = recvmsg(ra_fd, &msg, 0);
    if (n <= 0) return -1;

    if (src.sin6_family != AF_INET6 || !IN6_IS_ADDR_LINKLOCAL(&src.sin6_addr)) {
        return 0;
    }

    int ifindex = (int)src.sin6_scope_id;
    int hoplimit = -1;
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL; cm = CMSG_NXTHDR(&msg, cm)) {
        if (cm->cmsg_level == IPPROTO_IPV6 && cm->cmsg_type == IPV6_PKTINFO &&
            cm->cmsg_len >= CMSG_LEN(sizeof(struct in6_pktinfo))) {
            struct in6_pktinfo pi;
            memcpy(&pi, CMSG_DATA(cm), sizeof(pi));
            if (pi.ipi6_ifindex > 0) ifindex = (int)pi.ipi6_ifindex;
        } else if (cm->cmsg_level == IPPROTO_IPV6 && cm->cmsg_type == IPV6_HOPLIMIT &&
                   cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
            memcpy(&hoplimit, CMSG_DATA(cm), sizeof(hoplimit));
        }
    }

    /* RFC 4861: reject RAs whose hop limit != 255 */
    if (hoplimit != 255 || ifindex <= 0) return 0;

    if (dhcp6_parse_ra(pkt, (size_t)n, &src.sin6_addr, out_ra) == 0) {
        *out_ifindex = ifindex;
        return 1;
    }
    return 0;
}

int dhcp6_open_udp_socket(const char *iface, int ifindex, const struct in6_addr *ll_addr) {
    int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, IPPROTO_UDP);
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

int dhcp6_open_packet_socket(int ifindex) {
    int fd = socket(AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, htons(ETH_P_IPV6));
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

int dhcp6_send_packet(int fd, int use_packet, int ifindex,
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

    struct ip6_hdr ip6;
    memset(&ip6, 0, sizeof(ip6));
    ip6.ip6_flow = htonl(0x60000000U);
    ip6.ip6_plen = htons((uint16_t)total_udp);
    ip6.ip6_nxt = IPPROTO_UDP;
    ip6.ip6_hops = 1;
    ip6.ip6_src = *ll_src;
    ip6.ip6_dst = dst_mcast;

    struct udphdr udp;
    memset(&udp, 0, sizeof(udp));
    udp.source = htons(DHCP6_CLIENT_PORT);
    udp.dest = htons(DHCP6_SERVER_PORT);
    udp.len = htons((uint16_t)total_udp);

    memcpy(frame, &ip6, sizeof(ip6));
    memcpy(frame + sizeof(struct ip6_hdr), &udp, sizeof(udp));
    memcpy(frame + sizeof(struct ip6_hdr) + sizeof(struct udphdr), payload, payload_len);

    uint16_t csum = dhcp6_udp_checksum(ll_src, &dst_mcast,
                                       frame + sizeof(struct ip6_hdr), total_udp);
    memcpy(frame + sizeof(struct ip6_hdr) + offsetof(struct udphdr, check),
           &csum, sizeof(csum));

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

ssize_t dhcp6_recv_packet(int fd, int use_packet, const struct in6_addr *ll_addr,
                          uint8_t *out, size_t cap) {
    if (!use_packet) {
        for (;;) {
            ssize_t n = recvfrom(fd, out, cap, 0, NULL, NULL);
            if (n < 0 && errno == EINTR) continue;
            return (n < 0) ? -1 : n;
        }
    }
    uint8_t frame[MAX_PKT_SIZE];
    struct sockaddr_ll sll;
    socklen_t slen = sizeof(sll);
    ssize_t n;
    for (;;) {
        n = recvfrom(fd, frame, sizeof(frame), 0, (struct sockaddr *)&sll, &slen);
        if (n < 0 && errno == EINTR) continue;
        break;
    }
    if (n < 0) return -1;
    if (n == 0 || sll.sll_pkttype == PACKET_OUTGOING) return 0;
    ssize_t plen = dhcp6_extract_udp_payload(frame, (size_t)n, ll_addr, out, cap);
    return (plen > 0) ? plen : 0;
}
