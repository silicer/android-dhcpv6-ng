/*
 * dhcp6_proto.c - Pure RFC 8415 DHCPv6, ICMPv6 RA, interface classification,
 *                 network mode detection, and status JSON serialization.
 *
 * License: MIT
 */

#define _GNU_SOURCE
#include "dhcp6.h"

#include <arpa/inet.h>
#include <net/if_arp.h>
#include <netinet/ip6.h>
#include <netinet/udp.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static int starts_with(const char *s, const char *prefix) {
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

uint16_t dhcp6_elapsed_cs(uint64_t start_ms, uint64_t current_ms) {
    if (current_ms <= start_ms) return 0;
    uint64_t cs = (current_ms - start_ms) / 10ULL;
    return (cs > 0xFFFFULL) ? 0xFFFFU : (uint16_t)cs;
}

/* RFC 8415 Section 18.2.10.1:
 *   - Preserve vlft == 0 (address revocation) and plft == 0 (deprecated address).
 *   - Default T1/T2 are derived from plft when plft > 0, else from vlft.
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
        uint32_t base = (plft > 0) ? plft : vlft;
        t1 = req_t1 ? req_t1 : (base / 2U);
        t2 = req_t2 ? req_t2 : (uint32_t)(((uint64_t)base * 4ULL) / 5ULL);
        if (t1 == 0) t1 = 1;
        if (t1 >= vlft) t1 = (vlft > 1U) ? (vlft / 2U) : 1U;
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

ssize_t dhcp6_extract_udp_payload(const uint8_t *frame, size_t frame_len,
                                  const struct in6_addr *expected_dst,
                                  uint8_t *out, size_t cap) {
    if (frame_len <= sizeof(struct ip6_hdr) + sizeof(struct udphdr)) return -1;

    struct ip6_hdr ip6;
    struct udphdr udp;
    memcpy(&ip6, frame, sizeof(ip6));
    memcpy(&udp, frame + sizeof(struct ip6_hdr), sizeof(udp));

    if ((ip6.ip6_vfc >> 4) != 6 || ip6.ip6_nxt != IPPROTO_UDP) return -1;

    struct in6_addr src_addr = ip6.ip6_src;
    struct in6_addr dst_addr = ip6.ip6_dst;

    if (expected_dst &&
        memcmp(&dst_addr, expected_dst, sizeof(struct in6_addr)) != 0) {
        return -1;
    }

    if (ntohs(udp.dest) != DHCP6_CLIENT_PORT) return -1;

    size_t ulen = ntohs(udp.len);
    size_t ip_plen = ntohs(ip6.ip6_plen);
    if (ulen < sizeof(struct udphdr) || ip_plen < ulen ||
        sizeof(struct ip6_hdr) + ulen > frame_len) {
        return -1;
    }

    /* RFC 8200: IPv6 UDP packets with zero checksum must be discarded */
    if (udp.check == 0 ||
        dhcp6_udp_checksum(&src_addr, &dst_addr,
                           frame + sizeof(struct ip6_hdr), ulen) != 0xFFFFU) {
        return -1;
    }

    size_t plen = ulen - sizeof(struct udphdr);
    if (plen > cap) return -1;
    memcpy(out, frame + sizeof(struct ip6_hdr) + sizeof(struct udphdr), plen);
    return (ssize_t)plen;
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
                           const struct dhcp6_ia_hint *ia_hint, uint16_t elapsed_cs,
                           int want_rapid_commit) {
    if (cap < 4) return 0;
    buf[0] = msg_type;
    buf[1] = xid[0];
    buf[2] = xid[1];
    buf[3] = xid[2];
    size_t off = 4;

    off = append_opt(buf, off, cap, OPT_CLIENTID, client_duid, (uint16_t)client_duid_len);
    if (off == 0) return 0;

    if (server_duid && server_duid_len > 0 &&
        (msg_type == DHCP6_REQUEST || msg_type == DHCP6_RENEW ||
         msg_type == DHCP6_RELEASE || msg_type == DHCP6_DECLINE)) {
        off = append_opt(buf, off, cap, OPT_SERVERID, server_duid, (uint16_t)server_duid_len);
        if (off == 0) return 0;
    }

    if (msg_type == DHCP6_SOLICIT && want_rapid_commit) {
        off = append_opt(buf, off, cap, OPT_RAPID_COMMIT, NULL, 0);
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
    if (ia_hint) {
        ia_buf[4] = (uint8_t)((ia_hint->t1 >> 24) & 0xFFU);
        ia_buf[5] = (uint8_t)((ia_hint->t1 >> 16) & 0xFFU);
        ia_buf[6] = (uint8_t)((ia_hint->t1 >> 8) & 0xFFU);
        ia_buf[7] = (uint8_t)(ia_hint->t1 & 0xFFU);
        ia_buf[8] = (uint8_t)((ia_hint->t2 >> 24) & 0xFFU);
        ia_buf[9] = (uint8_t)((ia_hint->t2 >> 16) & 0xFFU);
        ia_buf[10] = (uint8_t)((ia_hint->t2 >> 8) & 0xFFU);
        ia_buf[11] = (uint8_t)(ia_hint->t2 & 0xFFU);
    }
    uint16_t ia_len = 12;

    if (ia_hint && ia_hint->has_addr && !IN6_IS_ADDR_UNSPECIFIED(&ia_hint->addr)) {
        uint8_t iaaddr[24];
        memset(iaaddr, 0, sizeof(iaaddr));
        memcpy(iaaddr, &ia_hint->addr, 16);
        iaaddr[16] = (uint8_t)((ia_hint->plft >> 24) & 0xFFU);
        iaaddr[17] = (uint8_t)((ia_hint->plft >> 16) & 0xFFU);
        iaaddr[18] = (uint8_t)((ia_hint->plft >> 8) & 0xFFU);
        iaaddr[19] = (uint8_t)(ia_hint->plft & 0xFFU);
        iaaddr[20] = (uint8_t)((ia_hint->vlft >> 24) & 0xFFU);
        iaaddr[21] = (uint8_t)((ia_hint->vlft >> 16) & 0xFFU);
        iaaddr[22] = (uint8_t)((ia_hint->vlft >> 8) & 0xFFU);
        iaaddr[23] = (uint8_t)(ia_hint->vlft & 0xFFU);
        ia_buf[12] = 0; ia_buf[13] = OPT_IAADDR;
        ia_buf[14] = 0; ia_buf[15] = 24;
        memcpy(ia_buf + 16, iaaddr, 24);
        ia_len = 40;
    }
    off = append_opt(buf, off, cap, OPT_IA_NA, ia_buf, ia_len);
    if (off == 0) return 0;

    if (msg_type != DHCP6_RELEASE && msg_type != DHCP6_CONFIRM &&
        msg_type != DHCP6_DECLINE) {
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
            case OPT_RAPID_COMMIT:
                if (olen == 0) lease->rapid_commit = 1;
                break;
            case OPT_STATUS_CODE:
                if (olen >= 2) {
                    uint16_t st = (uint16_t)(((uint16_t)val[0] << 8) | val[1]);
                    lease->has_status_code = 1;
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
                                if (!lease->has_addr) {
                                    lease->has_status_code = 1;
                                    if (lease->status_code == 0) {
                                        lease->status_code = iaaddr_status;
                                    }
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
                            lease->has_status_code = 1;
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

int dhcp6_parse_ra(const uint8_t *buf, size_t len, const struct in6_addr *src_ll,
                   struct dhcp6_ra_info *out) {
    if (!buf || !out || len < 16) return -1;
    /* ICMPv6 type = 134 (ND_ROUTER_ADVERT), code = 0 */
    if (buf[0] != 134 || buf[1] != 0) return -1;

    struct dhcp6_ra_info parsed;
    memset(&parsed, 0, sizeof(parsed));
    parsed.received = 1;
    parsed.m_flag = (buf[5] & 0x80U) ? 1 : 0;
    parsed.o_flag = (buf[5] & 0x40U) ? 1 : 0;
    parsed.router_lifetime = (uint16_t)(((uint16_t)buf[6] << 8) | buf[7]);
    if (src_ll) parsed.router_ll = *src_ll;

    size_t off = 16;
    while (off + 2 <= len) {
        uint8_t opt_type = buf[off];
        uint8_t opt_units = buf[off + 1];
        if (opt_units == 0) return -1;
        size_t opt_bytes = (size_t)opt_units * 8U;
        if (off + opt_bytes > len) return -1;

        if (opt_type == 3 && opt_bytes >= 32) {
            /* Prefix Information Option: byte 3 bit 0x40 = Autonomous (A) flag,
             * bytes 4..7 = Valid Lifetime
             */
            uint32_t valid_lft = ((uint32_t)buf[off + 4] << 24) |
                                 ((uint32_t)buf[off + 5] << 16) |
                                 ((uint32_t)buf[off + 6] << 8) |
                                 (uint32_t)buf[off + 7];
            if ((buf[off + 3] & 0x40U) != 0 && valid_lft > 0) {
                parsed.a_flag = 1;
            }
        } else if (opt_type == 25 && opt_bytes >= 24) {
            /* RDNSS Option: bytes 4..7 = Lifetime */
            uint32_t rdnss_lft = ((uint32_t)buf[off + 4] << 24) |
                                 ((uint32_t)buf[off + 5] << 16) |
                                 ((uint32_t)buf[off + 6] << 8) |
                                 (uint32_t)buf[off + 7];
            if (rdnss_lft > 0) {
                parsed.has_rdnss = 1;
            }
        }
        off += opt_bytes;
    }
    if (off != len) return -1;

    *out = parsed;
    return 0;
}

int dhcp6_update_ra_state(struct dhcp6_iface *ifp, const struct dhcp6_ra_info *new_ra,
                          uint64_t now_ms) {
    if (!ifp || !new_ra) return 0;

    int had_default_router = 0;
    for (int i = 0; i < MAX_RA_ROUTERS; i++) {
        struct dhcp6_ra_router *r = &ifp->ra_routers[i];
        if (r->active && r->expires_ms > 0 && now_ms >= r->expires_ms) {
            r->active = 0;
        }
        if (r->active) {
            had_default_router = 1;
        }
    }

    int match_idx = -1;
    for (int i = 0; i < MAX_RA_ROUTERS; i++) {
        if (ifp->ra_routers[i].active &&
            memcmp(&ifp->ra_routers[i].ll, &new_ra->router_ll, sizeof(struct in6_addr)) == 0) {
            match_idx = i;
            break;
        }
    }

    int trigger_confirm = 0;
    int stepped_down = 0;

    if (new_ra->router_lifetime == 0) {
        /* RFC 4861: non-default router (e.g. Thread BR) or default router step-down */
        if (match_idx >= 0) {
            ifp->ra_routers[match_idx].active = 0;
            stepped_down = 1;
        }
    } else {
        uint64_t exp_ms = now_ms + (uint64_t)new_ra->router_lifetime * 1000ULL;
        if (match_idx >= 0) {
            struct dhcp6_ra_router *r = &ifp->ra_routers[match_idx];
            r->lifetime = new_ra->router_lifetime;
            r->m_flag = new_ra->m_flag;
            r->o_flag = new_ra->o_flag;
            r->a_flag = new_ra->a_flag;
            r->has_rdnss = new_ra->has_rdnss;
            r->expires_ms = exp_ms;
            r->last_seen_epoch = new_ra->last_seen_epoch;
        } else {
            if (had_default_router) {
                trigger_confirm = 1;
            }
            int slot = -1;
            for (int i = 0; i < MAX_RA_ROUTERS; i++) {
                if (!ifp->ra_routers[i].active) {
                    slot = i;
                    break;
                }
            }
            if (slot < 0) {
                slot = 0;
                for (int i = 1; i < MAX_RA_ROUTERS; i++) {
                    if (ifp->ra_routers[i].expires_ms < ifp->ra_routers[slot].expires_ms) {
                        slot = i;
                    }
                }
            }
            struct dhcp6_ra_router *r = &ifp->ra_routers[slot];
            memset(r, 0, sizeof(*r));
            r->active = 1;
            r->ll = new_ra->router_ll;
            r->lifetime = new_ra->router_lifetime;
            r->m_flag = new_ra->m_flag;
            r->o_flag = new_ra->o_flag;
            r->a_flag = new_ra->a_flag;
            r->has_rdnss = new_ra->has_rdnss;
            r->expires_ms = exp_ms;
            r->last_seen_epoch = new_ra->last_seen_epoch;
        }
    }

    struct dhcp6_ra_info agg;
    memset(&agg, 0, sizeof(agg));
    agg.received = 1;
    agg.last_seen_epoch = new_ra->last_seen_epoch;
    agg.last_seen_ms = now_ms;

    int best_idx = -1;
    int keep_idx = -1;
    for (int i = 0; i < MAX_RA_ROUTERS; i++) {
        const struct dhcp6_ra_router *r = &ifp->ra_routers[i];
        if (!r->active) continue;
        agg.m_flag |= r->m_flag;
        agg.o_flag |= r->o_flag;
        agg.a_flag |= r->a_flag;
        agg.has_rdnss |= r->has_rdnss;
        if (best_idx < 0 || r->lifetime > ifp->ra_routers[best_idx].lifetime) {
            best_idx = i;
        }
        if (ifp->ra.received && ifp->ra.router_lifetime > 0 &&
            memcmp(&r->ll, &ifp->ra.router_ll, sizeof(struct in6_addr)) == 0) {
            keep_idx = i;
        }
    }

    if (best_idx >= 0) {
        int pick = (keep_idx >= 0) ? keep_idx : best_idx;
        agg.router_ll = ifp->ra_routers[pick].ll;
        agg.router_lifetime = ifp->ra_routers[pick].lifetime;
    } else if (stepped_down) {
        agg.m_flag = new_ra->m_flag;
        agg.o_flag = new_ra->o_flag;
        agg.a_flag = new_ra->a_flag;
        agg.has_rdnss = new_ra->has_rdnss;
    } else if (new_ra->router_lifetime == 0) {
        agg.m_flag = ifp->ra.m_flag | new_ra->m_flag;
        agg.o_flag = ifp->ra.o_flag | new_ra->o_flag;
        agg.a_flag = ifp->ra.a_flag | new_ra->a_flag;
        agg.has_rdnss = ifp->ra.has_rdnss | new_ra->has_rdnss;
    }

    ifp->ra = agg;
    return trigger_confirm;
}

enum if_role dhcp6_classify_iface_role(const char *name, unsigned short arptype,
                                       unsigned int flags, int has_wireless,
                                       int nl80211_iftype) {
    if (!name || !name[0]) return IF_ROLE_IGNORED;
    if (flags & IFF_LOOPBACK) return IF_ROLE_IGNORED;

    /* Ignored virtual / tunnel / tethering / bridge interfaces */
    if (strcmp(name, "lo") == 0 ||
        starts_with(name, "dummy") ||
        starts_with(name, "tun") ||
        starts_with(name, "tap") ||
        starts_with(name, "wg") ||
        starts_with(name, "ppp") ||
        starts_with(name, "sit") ||
        starts_with(name, "ip6tnl") ||
        starts_with(name, "ip_vti") ||
        starts_with(name, "ip6_vti") ||
        starts_with(name, "v4-") ||
        starts_with(name, "clat") ||
        starts_with(name, "veth") ||
        starts_with(name, "docker") ||
        starts_with(name, "virbr") ||
        starts_with(name, "br-") ||
        starts_with(name, "bond") ||
        starts_with(name, "ifb") ||
        starts_with(name, "gre") ||
        starts_with(name, "ip6gre") ||
        starts_with(name, "erspan") ||
        starts_with(name, "ovnet") ||
        starts_with(name, "rmnet_ipa") ||
        starts_with(name, "r_rmnet") ||
        starts_with(name, "sbt") ||
        starts_with(name, "xfrm") ||
        starts_with(name, "ipsec") ||
        starts_with(name, "rndis") ||
        starts_with(name, "ncm") ||
        starts_with(name, "bt-pan")) {
        return IF_ROLE_IGNORED;
    }

    /* Cellular WWAN / RAWIP interfaces */
    if (starts_with(name, "rmnet") ||
        starts_with(name, "ccmni") ||
        starts_with(name, "wwan") ||
        starts_with(name, "seth_lte") ||
        starts_with(name, "svnet") ||
        starts_with(name, "pdp") ||
        starts_with(name, "qmi") ||
        starts_with(name, "mbim")) {
        return IF_ROLE_CELLULAR;
    }

    /* Wi-Fi P2P / Aware */
    if (starts_with(name, "p2p") ||
        starts_with(name, "wifi-aware") ||
        starts_with(name, "aware") ||
        starts_with(name, "nan")) {
        return IF_ROLE_WLAN_P2P;
    }

    /* SoftAP / Hotspot */
    if (starts_with(name, "swlan") ||
        strcmp(name, "ap0") == 0 ||
        strcmp(name, "ap1") == 0 ||
        starts_with(name, "ap_") ||
        starts_with(name, "softap") ||
        starts_with(name, "sap") ||
        starts_with(name, "wlan_ap")) {
        return IF_ROLE_WLAN_AP;
    }

    /* Authoritative nl80211 interface type when available */
    if (nl80211_iftype > 0) {
        switch (nl80211_iftype) {
            case 2: /* NL80211_IFTYPE_STATION */
                return IF_ROLE_WLAN_STA;
            case 3: /* NL80211_IFTYPE_AP */
            case 4: /* NL80211_IFTYPE_AP_VLAN */
            case 9: /* NL80211_IFTYPE_P2P_GO */
                return IF_ROLE_WLAN_AP;
            case 8: /* NL80211_IFTYPE_P2P_CLIENT */
            case 10: /* NL80211_IFTYPE_P2P_DEVICE */
            case 12: /* NL80211_IFTYPE_NAN */
                return IF_ROLE_WLAN_P2P;
            default:
                return IF_ROLE_IGNORED;
        }
    }

    if (has_wireless || starts_with(name, "wlan")) {
        return IF_ROLE_WLAN_STA;
    }

    if (arptype == ARPHRD_ETHER &&
        (flags & (IFF_NOARP | IFF_POINTOPOINT)) == 0 &&
        (starts_with(name, "eth") ||
         starts_with(name, "en") ||
         starts_with(name, "usb") ||
         starts_with(name, "lan"))) {
        return IF_ROLE_ETHERNET;
    }

    if (arptype != ARPHRD_ETHER && (flags & (IFF_POINTOPOINT | IFF_NOARP)) != 0) {
        return IF_ROLE_CELLULAR;
    }

    return IF_ROLE_IGNORED;
}

enum net_mode dhcp6_detect_network_mode(const struct dhcp6_iface *ifp) {
    if (!ifp) return NET_MODE_DETECTING;

    int has_dhcpv6 = (ifp->state == STATE_BOUND ||
                      ifp->state == STATE_RENEW ||
                      ifp->state == STATE_REBIND ||
                      (ifp->active_lease.has_addr &&
                       !IN6_IS_ADDR_UNSPECIFIED(&ifp->active_lease.addr)));
    int has_slaac = (ifp->slaac_count > 0 || (ifp->ra.received && ifp->ra.a_flag));

    if (has_dhcpv6) {
        return has_slaac ? NET_MODE_SLAAC_DHCP6 : NET_MODE_DHCP6_ONLY;
    }

    if (has_slaac) {
        if (ifp->ra.received && ifp->ra.m_flag &&
            (ifp->state == STATE_SOLICIT || ifp->state == STATE_REQUEST ||
             ifp->state == STATE_CONFIRM)) {
            return NET_MODE_SLAAC_PROBING;
        }
        return NET_MODE_SLAAC_ONLY;
    }

    if (ifp->has_ipv4 && (ifp->state == STATE_DORMANT ||
                          (ifp->ra.received && !ifp->ra.m_flag) ||
                          (ifp->rs_sent && ifp->probe_attempts > 0))) {
        return NET_MODE_IPV4_ONLY;
    }

    return NET_MODE_DETECTING;
}

const char *dhcp6_role_str(enum if_role role) {
    switch (role) {
        case IF_ROLE_WLAN_STA: return "wlan_sta";
        case IF_ROLE_WLAN_AP:  return "wlan_ap";
        case IF_ROLE_WLAN_P2P: return "wlan_p2p";
        case IF_ROLE_CELLULAR: return "cellular";
        case IF_ROLE_ETHERNET: return "ethernet";
        default:               return "ignored";
    }
}

const char *dhcp6_state_str(enum client_state state) {
    switch (state) {
        case STATE_IDLE:    return "IDLE";
        case STATE_DORMANT: return "DORMANT";
        case STATE_SOLICIT: return "SOLICIT";
        case STATE_REQUEST: return "REQUEST";
        case STATE_CONFIRM: return "CONFIRM";
        case STATE_BOUND:   return "BOUND";
        case STATE_RENEW:   return "RENEW";
        case STATE_REBIND:  return "REBIND";
        default:            return "UNKNOWN";
    }
}

const char *dhcp6_net_mode_str(enum net_mode mode) {
    switch (mode) {
        case NET_MODE_IPV4_ONLY:     return "ipv4_only";
        case NET_MODE_SLAAC_ONLY:    return "slaac_only";
        case NET_MODE_SLAAC_PROBING: return "slaac_probing";
        case NET_MODE_DHCP6_ONLY:    return "dhcpv6_only";
        case NET_MODE_SLAAC_DHCP6:   return "slaac_dhcpv6";
        default:                     return "detecting";
    }
}

struct json_writer {
    char *buf;
    size_t cap;
    size_t len;
    int overflow;
};

static void jw_raw(struct json_writer *jw, const char *fmt, ...) {
    if (jw->overflow) return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(jw->buf + jw->len, jw->cap - jw->len, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= jw->cap - jw->len) {
        jw->overflow = 1;
        return;
    }
    jw->len += (size_t)n;
}

static size_t utf8_valid_seq_len(const unsigned char *p) {
    unsigned char c0 = p[0];
    if (c0 >= 0xC2U && c0 <= 0xDFU) {
        if ((p[1] & 0xC0U) == 0x80U) return 2U;
    } else if (c0 >= 0xE0U && c0 <= 0xEFU) {
        unsigned char c1 = p[1];
        if ((c1 & 0xC0U) == 0x80U && (p[2] & 0xC0U) == 0x80U &&
            !(c0 == 0xE0U && c1 < 0xA0U) &&
            !(c0 == 0xEDU && c1 >= 0xA0U)) {
            return 3U;
        }
    } else if (c0 >= 0xF0U && c0 <= 0xF4U) {
        unsigned char c1 = p[1];
        if ((c1 & 0xC0U) == 0x80U && (p[2] & 0xC0U) == 0x80U &&
            (p[3] & 0xC0U) == 0x80U &&
            !(c0 == 0xF0U && c1 < 0x90U) &&
            !(c0 == 0xF4U && c1 >= 0x90U)) {
            return 4U;
        }
    }
    return 0U;
}

static void jw_str(struct json_writer *jw, const char *s) {
    jw_raw(jw, "\"");
    if (s) {
        const unsigned char *p = (const unsigned char *)s;
        while (*p && !jw->overflow) {
            unsigned char c = *p;
            if (c < 0x80U) {
                switch (c) {
                    case '\"': jw_raw(jw, "\\\""); break;
                    case '\\': jw_raw(jw, "\\\\"); break;
                    case '\b': jw_raw(jw, "\\b"); break;
                    case '\f': jw_raw(jw, "\\f"); break;
                    case '\n': jw_raw(jw, "\\n"); break;
                    case '\r': jw_raw(jw, "\\r"); break;
                    case '\t': jw_raw(jw, "\\t"); break;
                    default:
                        if (c < 0x20U) {
                            jw_raw(jw, "\\u%04x", (unsigned int)c);
                        } else {
                            jw_raw(jw, "%c", (char)c);
                        }
                        break;
                }
                p++;
            } else {
                size_t ulen = utf8_valid_seq_len(p);
                if (ulen > 0) {
                    if (jw->cap - jw->len <= ulen) {
                        jw->overflow = 1;
                        return;
                    }
                    memcpy(jw->buf + jw->len, p, ulen);
                    jw->len += ulen;
                    jw->buf[jw->len] = '\0';
                    p += ulen;
                } else {
                    jw_raw(jw, "\\ufffd");
                    p++;
                }
            }
        }
    }
    jw_raw(jw, "\"");
}

static void jw_ip6(struct json_writer *jw, const struct in6_addr *addr) {
    char abuf[INET6_ADDRSTRLEN] = "";
    if (addr && !IN6_IS_ADDR_UNSPECIFIED(addr)) {
        inet_ntop(AF_INET6, addr, abuf, sizeof(abuf));
    }
    jw_str(jw, abuf);
}

static uint64_t rem_sec(uint64_t target_ms, uint64_t now_ms) {
    if (target_ms <= now_ms) return 0;
    return (target_ms - now_ms) / 1000ULL;
}

int dhcp6_format_status_json(char *buf, size_t cap,
                             const struct dhcp6_daemon_meta *meta,
                             const struct dhcp6_daemon_cfg *cfg,
                             const struct dhcp6_iface *ifaces,
                             int iface_count) {
    if (!buf || cap < 64 || !meta || !cfg) return -1;

    struct json_writer jw = { .buf = buf, .cap = cap, .len = 0, .overflow = 0 };

    char duid_hex[MAX_DUID_LEN * 2 + 1];
    duid_hex[0] = '\0';
    for (size_t i = 0; i < meta->client_duid_len && i < MAX_DUID_LEN; i++) {
        snprintf(duid_hex + i * 2, 3, "%02x", (unsigned int)meta->client_duid[i]);
    }

    long uptime = 0;
    if (meta->running && meta->now_epoch > meta->started_epoch && meta->started_epoch > 0) {
        uptime = (long)(meta->now_epoch - meta->started_epoch);
    }

    const char *dns_mode_str = (cfg->dns_mode == DNS_MODE_ALWAYS) ? "always" :
                               (cfg->dns_mode == DNS_MODE_OFF) ? "off" : "auto";

    jw_raw(&jw, "{\n");
    jw_raw(&jw, "  \"version\": "); jw_str(&jw, meta->version); jw_raw(&jw, ",\n");
    jw_raw(&jw, "  \"pid\": %ld,\n", (long)meta->pid);
    jw_raw(&jw, "  \"running\": %s,\n", meta->running ? "true" : "false");
    jw_raw(&jw, "  \"started_epoch\": %lld,\n", (long long)meta->started_epoch);
    jw_raw(&jw, "  \"updated_epoch\": %lld,\n", (long long)meta->now_epoch);
    jw_raw(&jw, "  \"uptime_sec\": %ld,\n", uptime);
    jw_raw(&jw, "  \"wake_alarm_supported\": %s,\n", meta->wake_alarm_supported ? "true" : "false");
    jw_raw(&jw, "  \"udp546_holder\": "); jw_str(&jw, meta->udp546_holder); jw_raw(&jw, ",\n");
    jw_raw(&jw, "  \"active_sockets\": %d,\n", meta->active_sockets);
    jw_raw(&jw, "  \"client_duid\": "); jw_str(&jw, duid_hex); jw_raw(&jw, ",\n");

    char ifaces_joined[MAX_CUSTOM_IFACES * IFNAMSIZ + 16];
    ifaces_joined[0] = '\0';
    size_t jlen = 0;
    for (int i = 0; i < cfg->custom_iface_count; i++) {
        int wn = snprintf(ifaces_joined + jlen, sizeof(ifaces_joined) - jlen,
                          "%s%s", (i > 0) ? " " : "", cfg->custom_ifaces[i]);
        if (wn < 0 || (size_t)wn >= sizeof(ifaces_joined) - jlen) break;
        jlen += (size_t)wn;
    }

    jw_raw(&jw, "  \"config\": {\n");
    jw_raw(&jw, "    \"interface_mode\": ");
    jw_str(&jw, cfg->iface_mode == IFACE_MODE_CUSTOM ? "custom" : "auto");
    jw_raw(&jw, ",\n    \"interfaces\": "); jw_str(&jw, ifaces_joined); jw_raw(&jw, ",\n");
    jw_raw(&jw, "    \"include_ethernet\": %d,\n", cfg->include_ethernet);
    jw_raw(&jw, "    \"mode\": "); jw_str(&jw, cfg->force_raw ? "raw" : "auto"); jw_raw(&jw, ",\n");
    jw_raw(&jw, "    \"probe_when_m0\": "); jw_str(&jw, cfg->probe_m0 == PROBE_M0_STRICT ? "strict" : "once"); jw_raw(&jw, ",\n");
    jw_raw(&jw, "    \"sync_android_route\": %d,\n", cfg->sync_android_route);
    jw_raw(&jw, "    \"dns_mode\": "); jw_str(&jw, dns_mode_str); jw_raw(&jw, ",\n");
    jw_raw(&jw, "    \"disable_captive_portal\": %d,\n", cfg->disable_captive_portal);
    jw_raw(&jw, "    \"verbose\": %d\n", cfg->verbose);
    jw_raw(&jw, "  },\n");

    jw_raw(&jw, "  \"interfaces\": [\n");
    int printed = 0;
    for (int i = 0; i < iface_count; i++) {
        const struct dhcp6_iface *ifp = &ifaces[i];
        if (!ifp->active || (ifp->role == IF_ROLE_IGNORED && !ifp->managed)) continue;

        if (printed > 0) jw_raw(&jw, ",\n");
        printed++;

        char mac_str[20];
        snprintf(mac_str, sizeof(mac_str), "%02x:%02x:%02x:%02x:%02x:%02x",
                 ifp->mac[0], ifp->mac[1], ifp->mac[2],
                 ifp->mac[3], ifp->mac[4], ifp->mac[5]);

        const char *transport = (ifp->sock_fd < 0) ? "none" :
                                (ifp->use_packet ? "AF_PACKET" : "UDP/546");
        enum net_mode nmode = dhcp6_detect_network_mode(ifp);

        jw_raw(&jw, "    {\n");
        jw_raw(&jw, "      \"name\": "); jw_str(&jw, ifp->name); jw_raw(&jw, ",\n");
        jw_raw(&jw, "      \"ifindex\": %d,\n", ifp->ifindex);
        jw_raw(&jw, "      \"role\": "); jw_str(&jw, dhcp6_role_str(ifp->role)); jw_raw(&jw, ",\n");
        jw_raw(&jw, "      \"managed\": %s,\n", ifp->managed ? "true" : "false");
        jw_raw(&jw, "      \"up\": %s,\n", (ifp->flags & IFF_UP) ? "true" : "false");
        jw_raw(&jw, "      \"running\": %s,\n", (ifp->flags & IFF_RUNNING) ? "true" : "false");
        jw_raw(&jw, "      \"lower_up\": %s,\n", (ifp->flags & IFF_LOWER_UP) ? "true" : "false");
        jw_raw(&jw, "      \"mac\": "); jw_str(&jw, mac_str); jw_raw(&jw, ",\n");
        jw_raw(&jw, "      \"ssid\": "); jw_str(&jw, ifp->ssid); jw_raw(&jw, ",\n");
        jw_raw(&jw, "      \"link_local\": ");
        jw_ip6(&jw, ifp->has_ll ? &ifp->ll_addr : NULL);
        jw_raw(&jw, ",\n");
        jw_raw(&jw, "      \"has_ipv4\": %s,\n", ifp->has_ipv4 ? "true" : "false");

        jw_raw(&jw, "      \"slaac_addrs\": [");
        for (int s = 0; s < ifp->slaac_count; s++) {
            if (s > 0) jw_raw(&jw, ", ");
            char abuf[INET6_ADDRSTRLEN] = "";
            char cbuf[INET6_ADDRSTRLEN + 8] = "";
            if (!IN6_IS_ADDR_UNSPECIFIED(&ifp->slaac_addrs[s]) &&
                inet_ntop(AF_INET6, &ifp->slaac_addrs[s], abuf, sizeof(abuf))) {
                if (ifp->slaac_prefixlen[s] > 0) {
                    snprintf(cbuf, sizeof(cbuf), "%s/%u", abuf,
                             (unsigned int)ifp->slaac_prefixlen[s]);
                } else {
                    snprintf(cbuf, sizeof(cbuf), "%s", abuf);
                }
            }
            jw_str(&jw, cbuf);
        }
        jw_raw(&jw, "],\n");

        jw_raw(&jw, "      \"network_mode\": "); jw_str(&jw, dhcp6_net_mode_str(nmode)); jw_raw(&jw, ",\n");
        jw_raw(&jw, "      \"state\": "); jw_str(&jw, dhcp6_state_str(ifp->state)); jw_raw(&jw, ",\n");
        jw_raw(&jw, "      \"transport\": "); jw_str(&jw, transport); jw_raw(&jw, ",\n");
        jw_raw(&jw, "      \"android_table\": %d,\n", ifp->android_table);
        jw_raw(&jw, "      \"default_route_ok\": %s,\n", ifp->default_route_ok ? "true" : "false");
        jw_raw(&jw, "      \"dns_nat_active\": %s,\n", ifp->dns_nat_active ? "true" : "false");

        jw_raw(&jw, "      \"ra\": {\n");
        jw_raw(&jw, "        \"received\": %s,\n", ifp->ra.received ? "true" : "false");
        jw_raw(&jw, "        \"m_flag\": %s,\n", ifp->ra.m_flag ? "true" : "false");
        jw_raw(&jw, "        \"o_flag\": %s,\n", ifp->ra.o_flag ? "true" : "false");
        jw_raw(&jw, "        \"a_flag\": %s,\n", ifp->ra.a_flag ? "true" : "false");
        jw_raw(&jw, "        \"has_rdnss\": %s,\n", ifp->ra.has_rdnss ? "true" : "false");
        jw_raw(&jw, "        \"router_lifetime\": %u,\n", (unsigned int)ifp->ra.router_lifetime);
        jw_raw(&jw, "        \"router_ll\": ");
        jw_ip6(&jw, ifp->ra.received ? &ifp->ra.router_ll : NULL);
        jw_raw(&jw, ",\n");
        jw_raw(&jw, "        \"last_seen_epoch\": %lld\n", (long long)ifp->ra.last_seen_epoch);
        jw_raw(&jw, "      },\n");

        int lease_valid = (ifp->active_lease.has_addr &&
                           !IN6_IS_ADDR_UNSPECIFIED(&ifp->active_lease.addr) &&
                           ifp->active_lease.vlft > 0);
        uint64_t elapsed_sec = 0;
        uint64_t t1_rem = 0, t2_rem = 0, vlft_rem = 0;
        if (lease_valid && ifp->bound_at_ms > 0 && meta->now_boot_ms >= ifp->bound_at_ms) {
            elapsed_sec = (meta->now_boot_ms - ifp->bound_at_ms) / 1000ULL;
        }
        if (lease_valid && !ifp->infinite_lease) {
            t1_rem = rem_sec(ifp->t1_ms, meta->now_boot_ms);
            t2_rem = rem_sec(ifp->t2_ms, meta->now_boot_ms);
            vlft_rem = rem_sec(ifp->expire_ms, meta->now_boot_ms);
        }

        jw_raw(&jw, "      \"lease\": {\n");
        jw_raw(&jw, "        \"has_addr\": %s,\n", lease_valid ? "true" : "false");
        jw_raw(&jw, "        \"addr\": "); jw_ip6(&jw, lease_valid ? &ifp->active_lease.addr : NULL); jw_raw(&jw, ",\n");
        jw_raw(&jw, "        \"plft\": %u,\n", lease_valid ? ifp->active_lease.plft : 0U);
        jw_raw(&jw, "        \"vlft\": %u,\n", lease_valid ? ifp->active_lease.vlft : 0U);
        jw_raw(&jw, "        \"t1\": %u,\n", lease_valid ? ifp->active_lease.t1 : 0U);
        jw_raw(&jw, "        \"t2\": %u,\n", lease_valid ? ifp->active_lease.t2 : 0U);
        jw_raw(&jw, "        \"infinite\": %s,\n", (lease_valid && ifp->infinite_lease) ? "true" : "false");
        jw_raw(&jw, "        \"rapid_commit\": %s,\n", (lease_valid && ifp->active_lease.rapid_commit) ? "true" : "false");
        jw_raw(&jw, "        \"acquired_epoch\": %lld,\n", lease_valid ? (long long)ifp->acquired_epoch : 0LL);
        jw_raw(&jw, "        \"elapsed_sec\": %llu,\n", (unsigned long long)elapsed_sec);
        jw_raw(&jw, "        \"t1_rem_sec\": %llu,\n", (unsigned long long)t1_rem);
        jw_raw(&jw, "        \"t2_rem_sec\": %llu,\n", (unsigned long long)t2_rem);
        jw_raw(&jw, "        \"vlft_rem_sec\": %llu,\n", (unsigned long long)vlft_rem);
        jw_raw(&jw, "        \"dns\": [");
        if (lease_valid) {
            for (int d = 0; d < ifp->active_lease.dns_count; d++) {
                if (d > 0) jw_raw(&jw, ", ");
                jw_ip6(&jw, &ifp->active_lease.dns[d]);
            }
        }
        jw_raw(&jw, "],\n");
        jw_raw(&jw, "        \"status_code\": %u\n", (unsigned int)ifp->active_lease.status_code);
        jw_raw(&jw, "      },\n");

        jw_raw(&jw, "      \"stats\": {\n");
        jw_raw(&jw, "        \"tx_solicit\": %u,\n", ifp->stats.tx_solicit);
        jw_raw(&jw, "        \"tx_request\": %u,\n", ifp->stats.tx_request);
        jw_raw(&jw, "        \"tx_confirm\": %u,\n", ifp->stats.tx_confirm);
        jw_raw(&jw, "        \"tx_renew\": %u,\n", ifp->stats.tx_renew);
        jw_raw(&jw, "        \"tx_rebind\": %u,\n", ifp->stats.tx_rebind);
        jw_raw(&jw, "        \"rx_advertise\": %u,\n", ifp->stats.rx_advertise);
        jw_raw(&jw, "        \"rx_reply\": %u,\n", ifp->stats.rx_reply);
        jw_raw(&jw, "        \"ra_received\": %u\n", ifp->stats.ra_received);
        jw_raw(&jw, "      }\n");
        jw_raw(&jw, "    }");
    }
    jw_raw(&jw, "\n  ]\n}\n");

    return jw.overflow ? -1 : (int)jw.len;
}
