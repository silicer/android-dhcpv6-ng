/*
 * test_dhcp6na.c - Unit tests for dhcp6na protocol, RA parser, interface role
 *                  classifier, network mode detector, and JSON serialization.
 */
#include "dhcp6.h"

#include <arpa/inet.h>
#include <assert.h>
#include <net/if_arp.h>
#include <netinet/ip6.h>
#include <netinet/udp.h>
#include <stdio.h>
#include <string.h>

static void write_be32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)((v >> 24) & 0xFFU);
    dst[1] = (uint8_t)((v >> 16) & 0xFFU);
    dst[2] = (uint8_t)((v >> 8) & 0xFFU);
    dst[3] = (uint8_t)(v & 0xFFU);
}

static size_t test_append_opt(uint8_t *buf, size_t off, size_t cap,
                              uint16_t code, const void *data, uint16_t len) {
    assert(off + 4U + (size_t)len <= cap);
    buf[off] = (uint8_t)((code >> 8) & 0xFFU);
    buf[off + 1] = (uint8_t)(code & 0xFFU);
    buf[off + 2] = (uint8_t)((len >> 8) & 0xFFU);
    buf[off + 3] = (uint8_t)(len & 0xFFU);
    if (len > 0 && data) memcpy(buf + off + 4, data, len);
    return off + 4U + (size_t)len;
}

static size_t append_iaaddr(uint8_t *buf, size_t off, size_t cap,
                            const struct in6_addr *addr, uint32_t plft,
                            uint32_t vlft, uint16_t status_code) {
    uint8_t sub[30];
    memcpy(sub, addr, 16);
    write_be32(sub + 16, plft);
    write_be32(sub + 20, vlft);
    uint16_t slen = 24;
    if (status_code != 0) {
        sub[24] = 0; sub[25] = OPT_STATUS_CODE;
        sub[26] = 0; sub[27] = 2;
        sub[28] = (uint8_t)((status_code >> 8) & 0xFFU);
        sub[29] = (uint8_t)(status_code & 0xFFU);
        slen = 30;
    }
    return test_append_opt(buf, off, cap, OPT_IAADDR, sub, slen);
}

static void test_build_and_parse_solicit(void) {
    uint8_t xid[3] = { 0x12, 0x34, 0x56 };
    uint8_t duid[14] = { 0,1, 0,1, 0x11,0x22,0x33,0x44, 0xaa,0xbb,0xcc,0xdd,0xee,0xff };
    uint8_t buf[512];

    size_t n = dhcp6_build_message(buf, sizeof(buf), DHCP6_SOLICIT, xid,
                                   duid, sizeof(duid), NULL, 0, 0x11223344, NULL, 100, 1);
    assert(n > 4);
    assert(buf[0] == DHCP6_SOLICIT);
    assert(buf[1] == 0x12 && buf[2] == 0x34 && buf[3] == 0x56);

    uint8_t mtype = 0;
    uint8_t rxid[3] = {0};
    struct dhcp6_lease lease;
    int rc = dhcp6_parse_message(buf, n, &mtype, rxid, duid, sizeof(duid), 0x11223344, &lease);
    assert(rc == 0);
    assert(mtype == DHCP6_SOLICIT);
    assert(memcmp(rxid, xid, 3) == 0);
    assert(lease.iaid == 0x11223344);
    assert(lease.rapid_commit == 1);
}

static void test_parse_reply_with_iaaddr_and_dns(void) {
    uint8_t duid[14] = { 0,1, 0,1, 0x11,0x22,0x33,0x44, 0xaa,0xbb,0xcc,0xdd,0xee,0xff };
    uint8_t sduid[8] = { 0,3, 0,1, 0xde,0xad,0xbe,0xef };
    uint8_t pkt[512];
    uint8_t xid[3] = { 0xaa, 0xbb, 0xcc };

    pkt[0] = DHCP6_REPLY;
    pkt[1] = xid[0]; pkt[2] = xid[1]; pkt[3] = xid[2];
    size_t off = 4;
    off = test_append_opt(pkt, off, sizeof(pkt), OPT_CLIENTID, duid, sizeof(duid));
    off = test_append_opt(pkt, off, sizeof(pkt), OPT_SERVERID, sduid, sizeof(sduid));
    off = test_append_opt(pkt, off, sizeof(pkt), OPT_RAPID_COMMIT, NULL, 0);

    /* IA_NA with T1=900, T2=1500 and IAADDR 2001:db8::42 plft=1800 vlft=3600 */
    uint8_t ia[40];
    memset(ia, 0, sizeof(ia));
    ia[0] = 0x11; ia[1] = 0x22; ia[2] = 0x33; ia[3] = 0x44;
    ia[4] = 0; ia[5] = 0; ia[6] = 0x03; ia[7] = 0x84; /* T1 = 900 */
    ia[8] = 0; ia[9] = 0; ia[10] = 0x05; ia[11] = 0xdc; /* T2 = 1500 */
    ia[12] = 0; ia[13] = OPT_IAADDR;
    ia[14] = 0; ia[15] = 24;
    struct in6_addr expect_addr;
    inet_pton(AF_INET6, "2001:db8::42", &expect_addr);
    memcpy(ia + 16, &expect_addr, 16);
    ia[32] = 0; ia[33] = 0; ia[34] = 0x07; ia[35] = 0x08; /* plft = 1800 */
    ia[36] = 0; ia[37] = 0; ia[38] = 0x0e; ia[39] = 0x10; /* vlft = 3600 */
    off = test_append_opt(pkt, off, sizeof(pkt), OPT_IA_NA, ia, sizeof(ia));

    struct in6_addr dns1;
    inet_pton(AF_INET6, "2001:4860:4860::8888", &dns1);
    off = test_append_opt(pkt, off, sizeof(pkt), OPT_DNS_SERVERS, &dns1, 16);

    uint8_t mtype = 0;
    uint8_t rxid[3] = {0};
    struct dhcp6_lease lease;
    int rc = dhcp6_parse_message(pkt, off, &mtype, rxid, duid, sizeof(duid), 0x11223344, &lease);
    assert(rc == 0);
    assert(mtype == DHCP6_REPLY);
    assert(lease.rapid_commit == 1);
    assert(lease.has_addr == 1);
    assert(lease.t1 == 900);
    assert(lease.t2 == 1500);
    assert(lease.plft == 1800);
    assert(lease.vlft == 3600);
    assert(memcmp(&lease.addr, &expect_addr, 16) == 0);
    assert(lease.dns_count == 1);
    assert(memcmp(&lease.dns[0], &dns1, 16) == 0);
    assert(lease.server_duid_len == sizeof(sduid));
    assert(lease.has_status_code == 0);

    /* Mismatched client DUID should fail with -3 */
    uint8_t wrong_duid[14] = {0};
    rc = dhcp6_parse_message(pkt, off, &mtype, rxid, wrong_duid, sizeof(wrong_duid), 0x11223344, &lease);
    assert(rc == -3);
}

static void test_malformed_and_nobinding(void) {
    uint8_t mtype = 0, rxid[3] = {0};
    struct dhcp6_lease lease;

    uint8_t tiny[3] = { 1, 2, 3 };
    assert(dhcp6_parse_message(tiny, sizeof(tiny), &mtype, rxid, NULL, 0, 0, &lease) == -1);

    uint8_t bad_opt[8] = { DHCP6_REPLY, 1, 2, 3, 0, OPT_CLIENTID, 0, 20 };
    assert(dhcp6_parse_message(bad_opt, sizeof(bad_opt), &mtype, rxid, NULL, 0, 0, &lease) == -2);

    uint8_t trail[6] = { DHCP6_REPLY, 1, 2, 3, 0xaa, 0xbb };
    assert(dhcp6_parse_message(trail, sizeof(trail), &mtype, rxid, NULL, 0, 0, &lease) == -2);

    uint8_t short_iana[12] = { DHCP6_REPLY, 1, 2, 3, 0, OPT_IA_NA, 0, 4, 0, 0, 0, 1 };
    assert(dhcp6_parse_message(short_iana, sizeof(short_iana), &mtype, rxid, NULL, 0, 0, &lease) == -2);

    uint8_t pkt[64];
    pkt[0] = DHCP6_REPLY; pkt[1] = 1; pkt[2] = 2; pkt[3] = 3;
    uint8_t ia_nb[18];
    memset(ia_nb, 0, sizeof(ia_nb));
    ia_nb[12] = 0; ia_nb[13] = OPT_STATUS_CODE;
    ia_nb[14] = 0; ia_nb[15] = 2;
    ia_nb[16] = 0; ia_nb[17] = STATUS_NO_BINDING;
    size_t off = test_append_opt(pkt, 4, sizeof(pkt), OPT_IA_NA, ia_nb, sizeof(ia_nb));
    assert(dhcp6_parse_message(pkt, off, &mtype, rxid, NULL, 0, 0, &lease) == 0);
    assert(lease.has_status_code == 1);
    assert(lease.status_code == STATUS_NO_BINDING);

    uint8_t st_ok[2] = { 0, STATUS_SUCCESS };
    off = test_append_opt(pkt, 4, sizeof(pkt), OPT_STATUS_CODE, st_ok, sizeof(st_ok));
    assert(dhcp6_parse_message(pkt, off, &mtype, rxid, NULL, 0, 0, &lease) == 0);
    assert(lease.has_status_code == 1);
    assert(lease.status_code == STATUS_SUCCESS);
}

static void test_timers_and_elapsed_saturation(void) {
    assert(dhcp6_elapsed_cs(1000, 1000) == 0);
    assert(dhcp6_elapsed_cs(1000, 2500) == 150);
    assert(dhcp6_elapsed_cs(0, 700000ULL) == 0xFFFFU);

    uint32_t plft, vlft, t1, t2;

    /* RFC 8415: derive T1/T2 from plft when plft > 0 */
    dhcp6_compute_timers(1800, 7200, 0, 0, &plft, &vlft, &t1, &t2);
    assert(plft == 1800 && vlft == 7200 && t1 == 900 && t2 == 1440);

    /* Deprecated address (plft == 0, vlft > 0) falls back to vlft and preserves plft == 0 */
    dhcp6_compute_timers(0, 3600, 0, 0, &plft, &vlft, &t1, &t2);
    assert(plft == 0 && vlft == 3600 && t1 == 1800 && t2 == 2880);

    /* plft > vlft clamped to vlft */
    dhcp6_compute_timers(7200, 3600, 0, 0, &plft, &vlft, &t1, &t2);
    assert(plft == 3600 && vlft == 3600 && t1 == 1800 && t2 == 2880);

    /* 64-bit overflow guard */
    dhcp6_compute_timers(0x40000000U, 0x40000000U, 0, 0, &plft, &vlft, &t1, &t2);
    assert(t1 == 0x20000000U);
    assert(t2 == 0x33333333U);

    /* Revoked address (vlft == 0) must stay 0 */
    dhcp6_compute_timers(0, 0, 0, 0, &plft, &vlft, &t1, &t2);
    assert(plft == 0 && vlft == 0 && t1 == 0 && t2 == 0);
    dhcp6_compute_timers(100, 0, 50, 80, &plft, &vlft, &t1, &t2);
    assert(plft == 0 && vlft == 0 && t1 == 0 && t2 == 0);

    /* Infinite vlft */
    dhcp6_compute_timers(DHCP6_INFINITY, DHCP6_INFINITY, 0, 0, &plft, &vlft, &t1, &t2);
    assert(plft == DHCP6_INFINITY && vlft == DHCP6_INFINITY);
    assert(t1 == DHCP6_INFINITY && t2 == DHCP6_INFINITY);

    dhcp6_compute_timers(DHCP6_INFINITY, DHCP6_INFINITY, 5000, 1000, &plft, &vlft, &t1, &t2);
    assert(t1 == 5000 && t2 == 5000);
}

static void test_iaid_multi_iaaddr_and_nested_status(void) {
    uint8_t duid[8] = { 0,3, 0,1, 1,2,3,4 };
    uint8_t sduid[8] = { 0,3, 0,1, 5,6,7,8 };
    struct in6_addr wrong_addr, valid_addr, revoked_addr, bad_addr;
    inet_pton(AF_INET6, "2001:db8::99", &wrong_addr);
    inet_pton(AF_INET6, "2001:db8::10", &valid_addr);
    inet_pton(AF_INET6, "2001:db8::11", &revoked_addr);
    inet_pton(AF_INET6, "2001:db8::12", &bad_addr);

    uint8_t pkt[512];
    pkt[0] = DHCP6_REPLY; pkt[1] = 1; pkt[2] = 2; pkt[3] = 3;
    size_t off = 4;
    off = test_append_opt(pkt, off, sizeof(pkt), OPT_CLIENTID, duid, sizeof(duid));
    off = test_append_opt(pkt, off, sizeof(pkt), OPT_SERVERID, sduid, sizeof(sduid));

    uint8_t ia1[64];
    write_be32(ia1, 0x99999999U);
    write_be32(ia1 + 4, 100);
    write_be32(ia1 + 8, 200);
    size_t ia1_len = append_iaaddr(ia1, 12, sizeof(ia1), &wrong_addr, 500, 1000, 0);
    off = test_append_opt(pkt, off, sizeof(pkt), OPT_IA_NA, ia1, (uint16_t)ia1_len);

    uint8_t ia2[128];
    write_be32(ia2, 0x11223344U);
    write_be32(ia2 + 4, 900);
    write_be32(ia2 + 8, 1500);
    size_t ia2_len = append_iaaddr(ia2, 12, sizeof(ia2), &valid_addr, 1800, 3600, 0);
    ia2_len = append_iaaddr(ia2, ia2_len, sizeof(ia2), &revoked_addr, 0, 0, 0);
    off = test_append_opt(pkt, off, sizeof(pkt), OPT_IA_NA, ia2, (uint16_t)ia2_len);

    uint8_t mtype = 0, rxid[3] = {0};
    struct dhcp6_lease lease;
    assert(dhcp6_parse_message(pkt, off, &mtype, rxid, duid, sizeof(duid), 0x11223344U, &lease) == 0);
    assert(lease.has_addr == 1);
    assert(memcmp(&lease.addr, &valid_addr, 16) == 0);
    assert(lease.vlft == 3600);
    assert(lease.has_revoked_addr == 1);
    assert(memcmp(&lease.revoked_addr, &revoked_addr, 16) == 0);

    /* Single revoked IAADDR (vlft == 0) */
    off = 4;
    off = test_append_opt(pkt, off, sizeof(pkt), OPT_CLIENTID, duid, sizeof(duid));
    off = test_append_opt(pkt, off, sizeof(pkt), OPT_SERVERID, sduid, sizeof(sduid));
    ia2_len = append_iaaddr(ia2, 12, sizeof(ia2), &revoked_addr, 0, 0, 0);
    off = test_append_opt(pkt, off, sizeof(pkt), OPT_IA_NA, ia2, (uint16_t)ia2_len);
    assert(dhcp6_parse_message(pkt, off, &mtype, rxid, duid, sizeof(duid), 0x11223344U, &lease) == 0);
    assert(lease.has_addr == 1 && lease.vlft == 0 && lease.has_revoked_addr == 1);
    assert(memcmp(&lease.addr, &revoked_addr, 16) == 0);

    /* IAADDR with nested OPT_STATUS_CODE (4 = NotOnLink) */
    off = 4;
    off = test_append_opt(pkt, off, sizeof(pkt), OPT_CLIENTID, duid, sizeof(duid));
    off = test_append_opt(pkt, off, sizeof(pkt), OPT_SERVERID, sduid, sizeof(sduid));
    ia2_len = append_iaaddr(ia2, 12, sizeof(ia2), &bad_addr, 1800, 3600, STATUS_NOT_ON_LINK);
    off = test_append_opt(pkt, off, sizeof(pkt), OPT_IA_NA, ia2, (uint16_t)ia2_len);
    assert(dhcp6_parse_message(pkt, off, &mtype, rxid, duid, sizeof(duid), 0x11223344U, &lease) == 0);
    assert(lease.has_addr == 0);
    assert(lease.has_status_code == 1);
    assert(lease.status_code == STATUS_NOT_ON_LINK);
}

static void test_build_all_msg_types_and_bounds(void) {
    uint8_t cduid[MAX_DUID_LEN];
    uint8_t sduid[MAX_DUID_LEN];
    memset(cduid, 0xAA, sizeof(cduid));
    memset(sduid, 0xBB, sizeof(sduid));
    uint8_t xid[3] = { 0x01, 0x02, 0x03 };
    struct in6_addr req_addr;
    inet_pton(AF_INET6, "2001:db8::55", &req_addr);

    struct dhcp6_ia_hint hint;
    memset(&hint, 0, sizeof(hint));
    hint.addr = req_addr;
    hint.has_addr = 1;
    hint.t1 = 900;
    hint.t2 = 1440;
    hint.plft = 1800;
    hint.vlft = 3600;

    struct dhcp6_ia_hint zero_hint;
    memset(&zero_hint, 0, sizeof(zero_hint));
    zero_hint.addr = req_addr;
    zero_hint.has_addr = 1;

    uint8_t small[256];
    assert(dhcp6_build_message(small, sizeof(small), DHCP6_RELEASE, xid,
                               cduid, sizeof(cduid), sduid, sizeof(sduid),
                               0x12345678U, &zero_hint, 0, 0) == 0);

    uint8_t types[7] = {
        DHCP6_SOLICIT, DHCP6_REQUEST, DHCP6_CONFIRM,
        DHCP6_RENEW, DHCP6_REBIND, DHCP6_RELEASE, DHCP6_DECLINE
    };
    for (size_t i = 0; i < 7; i++) {
        uint8_t buf[512];
        const uint8_t *sd = (types[i] == DHCP6_REQUEST || types[i] == DHCP6_RENEW ||
                             types[i] == DHCP6_RELEASE || types[i] == DHCP6_DECLINE)
                            ? sduid : NULL;
        size_t sd_len = sd ? sizeof(sduid) : 0;
        int want_hints = (types[i] == DHCP6_REQUEST || types[i] == DHCP6_RENEW ||
                          types[i] == DHCP6_REBIND);
        const struct dhcp6_ia_hint *ih = (types[i] == DHCP6_SOLICIT) ? NULL :
                                         (want_hints ? &hint : &zero_hint);
        int want_rc = (types[i] == DHCP6_SOLICIT) ? 1 : 0;

        size_t n = dhcp6_build_message(buf, sizeof(buf), types[i], xid,
                                       cduid, sizeof(cduid), sd, sd_len,
                                       0x12345678U, ih, 42, want_rc);
        assert(n > 4 && n <= sizeof(buf));

        uint8_t mtype = 0, rxid[3] = {0};
        struct dhcp6_lease parsed;
        assert(dhcp6_parse_message(buf, n, &mtype, rxid, cduid, sizeof(cduid), 0x12345678U, &parsed) == 0);
        assert(mtype == types[i]);
        assert(parsed.server_duid_len == sd_len);
        assert(parsed.rapid_commit == want_rc);
        if (ih) {
            assert(parsed.has_addr == 1);
            assert(memcmp(&parsed.addr, &req_addr, 16) == 0);
            if (want_hints) {
                assert(parsed.t1 == 900);
                assert(parsed.t2 == 1440);
                assert(parsed.plft == 1800);
                assert(parsed.vlft == 3600);
            } else {
                assert(parsed.t1 == 0 && parsed.t2 == 0);
                assert(parsed.plft == 0 && parsed.vlft == 0);
            }
        } else {
            assert(parsed.has_addr == 0);
        }

        int found_oro = 0;
        size_t off = 4;
        while (off + 4 <= n) {
            uint16_t code = (uint16_t)(((uint16_t)buf[off] << 8) | buf[off + 1]);
            uint16_t olen = (uint16_t)(((uint16_t)buf[off + 2] << 8) | buf[off + 3]);
            if (code == OPT_ORO) found_oro = 1;
            off += 4U + (size_t)olen;
        }
        assert(off == n);
        assert(found_oro == (types[i] != DHCP6_RELEASE &&
                             types[i] != DHCP6_CONFIRM &&
                             types[i] != DHCP6_DECLINE));
    }

    /* Fallback REQUEST without IAADDR option */
    uint8_t noia_buf[512];
    size_t noia_len = dhcp6_build_message(noia_buf, sizeof(noia_buf), DHCP6_REQUEST, xid,
                                          cduid, sizeof(cduid), sduid, sizeof(sduid),
                                          0x12345678U, NULL, 10, 0);
    assert(noia_len > 4 && noia_len <= sizeof(noia_buf));
    uint8_t mtype2 = 0, rxid2[3] = {0};
    struct dhcp6_lease parsed2;
    assert(dhcp6_parse_message(noia_buf, noia_len, &mtype2, rxid2,
                               cduid, sizeof(cduid), 0x12345678U, &parsed2) == 0);
    assert(mtype2 == DHCP6_REQUEST);
    assert(parsed2.has_addr == 0);
    assert(parsed2.iaid == 0x12345678U);
}

static void test_udp_checksum(void) {
    struct in6_addr src, dst;
    inet_pton(AF_INET6, "fe80::1", &src);
    inet_pton(AF_INET6, "ff02::1:2", &dst);
    uint8_t udp_pkt[12] = { 0x02, 0x22, 0x02, 0x23, 0x00, 0x0c, 0x00, 0x00, 1, 2, 3, 4 };
    uint16_t csum = dhcp6_udp_checksum(&src, &dst, udp_pkt, sizeof(udp_pkt));
    assert(csum != 0);

    memcpy(udp_pkt + 6, &csum, 2);
    uint16_t verify = dhcp6_udp_checksum(&src, &dst, udp_pkt, sizeof(udp_pkt));
    assert(verify == 0xFFFFU);
}

static void test_extract_udp_payload(void) {
    struct in6_addr src, dst, other_dst;
    inet_pton(AF_INET6, "fe80::2", &src);
    inet_pton(AF_INET6, "fe80::1", &dst);
    inet_pton(AF_INET6, "fe80::99", &other_dst);

    uint8_t payload[6] = { DHCP6_ADVERTISE, 0x11, 0x22, 0x33, 0xaa, 0xbb };
    size_t ulen = sizeof(struct udphdr) + sizeof(payload);
    size_t flen = sizeof(struct ip6_hdr) + ulen;

    uint8_t frame[128];
    memset(frame, 0, sizeof(frame));
    struct ip6_hdr ip6;
    memset(&ip6, 0, sizeof(ip6));
    ip6.ip6_flow = htonl(0x60000000U);
    ip6.ip6_plen = htons((uint16_t)ulen);
    ip6.ip6_nxt = IPPROTO_UDP;
    ip6.ip6_hops = 64;
    ip6.ip6_src = src;
    ip6.ip6_dst = dst;

    struct udphdr udp;
    memset(&udp, 0, sizeof(udp));
    udp.source = htons(DHCP6_SERVER_PORT);
    udp.dest = htons(DHCP6_CLIENT_PORT);
    udp.len = htons((uint16_t)ulen);

    memcpy(frame, &ip6, sizeof(ip6));
    memcpy(frame + sizeof(ip6), &udp, sizeof(udp));
    memcpy(frame + sizeof(ip6) + sizeof(udp), payload, sizeof(payload));
    uint16_t csum = dhcp6_udp_checksum(&src, &dst, frame + sizeof(ip6), ulen);
    memcpy(frame + sizeof(ip6) + offsetof(struct udphdr, check), &csum, sizeof(csum));

    uint8_t out[64];
    assert(dhcp6_extract_udp_payload(frame, flen, &dst, out, sizeof(out)) == (ssize_t)sizeof(payload));
    assert(memcmp(out, payload, sizeof(payload)) == 0);
    assert(dhcp6_extract_udp_payload(frame, flen, &dst, out, 2) == -1);
    assert(dhcp6_extract_udp_payload(frame, flen, &other_dst, out, sizeof(out)) == -1);

    frame[sizeof(ip6) + sizeof(udp)] ^= 0xFFU;
    assert(dhcp6_extract_udp_payload(frame, flen, &dst, out, sizeof(out)) == -1);
    frame[sizeof(ip6) + sizeof(udp)] ^= 0xFFU;

    uint16_t zero = 0;
    memcpy(frame + sizeof(ip6) + offsetof(struct udphdr, check), &zero, sizeof(zero));
    assert(dhcp6_extract_udp_payload(frame, flen, &dst, out, sizeof(out)) == -1);
    memcpy(frame + sizeof(ip6) + offsetof(struct udphdr, check), &csum, sizeof(csum));

    assert(dhcp6_extract_udp_payload(frame, flen - 1, &dst, out, sizeof(out)) == -1);
}

static void test_parse_ra(void) {
    struct in6_addr rll;
    inet_pton(AF_INET6, "fe80::1", &rll);
    struct dhcp6_ra_info ra;

    /* 1) M=1, O=1, router_lifetime=1800, no PIO, no RDNSS */
    uint8_t ra1[16];
    memset(ra1, 0, sizeof(ra1));
    ra1[0] = 134; ra1[1] = 0;
    ra1[4] = 64;
    ra1[5] = 0xC0; /* M=1, O=1 */
    ra1[6] = 0x07; ra1[7] = 0x08; /* 1800 */
    assert(dhcp6_parse_ra(ra1, sizeof(ra1), &rll, &ra) == 0);
    assert(ra.received == 1 && ra.m_flag == 1 && ra.o_flag == 1);
    assert(ra.a_flag == 0 && ra.has_rdnss == 0);
    assert(ra.router_lifetime == 1800);
    assert(memcmp(&ra.router_ll, &rll, 16) == 0);

    /* 2) M=0, A=1 (PIO type 3, len 4*8=32), RDNSS (type 25, len 3*8=24) */
    uint8_t ra2[16 + 32 + 24];
    memset(ra2, 0, sizeof(ra2));
    ra2[0] = 134; ra2[1] = 0;
    ra2[5] = 0x00;
    ra2[6] = 0x07; ra2[7] = 0x08;
    /* PIO */
    ra2[16] = 3; ra2[17] = 4; ra2[18] = 64; ra2[19] = 0xC0; /* L=1, A=1 */
    write_be32(ra2 + 20, 86400);
    /* RDNSS */
    ra2[48] = 25; ra2[49] = 3;
    write_be32(ra2 + 52, 600);
    assert(dhcp6_parse_ra(ra2, sizeof(ra2), &rll, &ra) == 0);
    assert(ra.m_flag == 0 && ra.a_flag == 1 && ra.has_rdnss == 1);

    /* 3) M=1, A=1, RDNSS */
    ra2[5] = 0x80;
    assert(dhcp6_parse_ra(ra2, sizeof(ra2), &rll, &ra) == 0);
    assert(ra.m_flag == 1 && ra.a_flag == 1 && ra.has_rdnss == 1);

    /* 4) Malformed RAs */
    assert(dhcp6_parse_ra(ra1, 12, &rll, &ra) == -1);
    ra1[0] = 133;
    assert(dhcp6_parse_ra(ra1, sizeof(ra1), &rll, &ra) == -1);

    /* Zero-length option must fail instead of looping infinitely */
    uint8_t ra_zero[24];
    memset(ra_zero, 0, sizeof(ra_zero));
    ra_zero[0] = 134;
    ra_zero[16] = 3; ra_zero[17] = 0;
    assert(dhcp6_parse_ra(ra_zero, sizeof(ra_zero), &rll, &ra) == -1);

    /* Truncated option */
    ra_zero[17] = 4; /* claims 32 bytes, only 8 remaining */
    assert(dhcp6_parse_ra(ra_zero, sizeof(ra_zero), &rll, &ra) == -1);
}

static void test_classify_iface_role(void) {
    assert(dhcp6_classify_iface_role("wlan0", ARPHRD_ETHER, IFF_UP | IFF_RUNNING, 1, 2) == IF_ROLE_WLAN_STA);
    assert(dhcp6_classify_iface_role("wlan1", ARPHRD_ETHER, IFF_UP | IFF_RUNNING, 1, 2) == IF_ROLE_WLAN_STA);
    assert(dhcp6_classify_iface_role("wlan1", ARPHRD_ETHER, IFF_UP | IFF_RUNNING, 1, 3) == IF_ROLE_WLAN_AP);
    assert(dhcp6_classify_iface_role("swlan0", ARPHRD_ETHER, IFF_UP, 1, 0) == IF_ROLE_WLAN_AP);
    assert(dhcp6_classify_iface_role("p2p-wlan0-0", ARPHRD_ETHER, IFF_UP, 1, 8) == IF_ROLE_WLAN_P2P);
    assert(dhcp6_classify_iface_role("rmnet_data0", 512, IFF_UP | IFF_POINTOPOINT | IFF_NOARP, 0, 0) == IF_ROLE_CELLULAR);
    assert(dhcp6_classify_iface_role("ccmni0", ARPHRD_NONE, IFF_UP | IFF_POINTOPOINT, 0, 0) == IF_ROLE_CELLULAR);
    assert(dhcp6_classify_iface_role("eth0", ARPHRD_ETHER, IFF_UP | IFF_RUNNING, 0, 0) == IF_ROLE_ETHERNET);
    assert(dhcp6_classify_iface_role("lo", ARPHRD_LOOPBACK, IFF_UP | IFF_LOOPBACK, 0, 0) == IF_ROLE_IGNORED);
    assert(dhcp6_classify_iface_role("tun0", ARPHRD_NONE, IFF_UP | IFF_POINTOPOINT | IFF_NOARP, 0, 0) == IF_ROLE_IGNORED);
    assert(dhcp6_classify_iface_role("wg0", ARPHRD_NONE, IFF_UP | IFF_NOARP, 0, 0) == IF_ROLE_IGNORED);
    assert(dhcp6_classify_iface_role("dummy0", ARPHRD_ETHER, IFF_UP, 0, 0) == IF_ROLE_IGNORED);
    assert(dhcp6_classify_iface_role("rndis0", ARPHRD_ETHER, IFF_UP, 0, 0) == IF_ROLE_IGNORED);
    assert(dhcp6_classify_iface_role("ip6gre0", 823, IFF_NOARP, 0, 0) == IF_ROLE_IGNORED);
    assert(dhcp6_classify_iface_role("ovnet0", ARPHRD_ETHER, IFF_BROADCAST | IFF_POINTOPOINT | IFF_MULTICAST | IFF_NOARP, 0, 0) == IF_ROLE_IGNORED);
    assert(dhcp6_classify_iface_role("ifb0", ARPHRD_ETHER, IFF_BROADCAST | IFF_NOARP | IFF_UP, 0, 0) == IF_ROLE_IGNORED);
    assert(dhcp6_classify_iface_role("rmnet_ipa0", 519, IFF_UP, 0, 0) == IF_ROLE_IGNORED);
    assert(dhcp6_classify_iface_role("rmnet_data1", 519, IFF_UP, 0, 0) == IF_ROLE_CELLULAR);
    assert(dhcp6_classify_iface_role("r_rmnet_data0", 519, IFF_UP, 0, 0) == IF_ROLE_IGNORED);
    assert(dhcp6_classify_iface_role("wifi-aware0", ARPHRD_ETHER, IFF_BROADCAST | IFF_MULTICAST, 1, 0) == IF_ROLE_WLAN_P2P);
    assert(dhcp6_classify_iface_role("sbt1faa0002", ARPHRD_ETHER, IFF_BROADCAST | IFF_MULTICAST | IFF_UP, 0, 0) == IF_ROLE_IGNORED);
    assert(dhcp6_classify_iface_role("enx001122334455", ARPHRD_ETHER, IFF_UP | IFF_RUNNING, 0, 0) == IF_ROLE_ETHERNET);
    assert(dhcp6_classify_iface_role("usb0", ARPHRD_ETHER, IFF_UP | IFF_RUNNING, 0, 0) == IF_ROLE_ETHERNET);
}

static void test_detect_network_mode(void) {
    struct dhcp6_iface ifp;
    memset(&ifp, 0, sizeof(ifp));
    assert(dhcp6_detect_network_mode(&ifp) == NET_MODE_DETECTING);

    ifp.has_ipv4 = 1;
    ifp.state = STATE_DORMANT;
    assert(dhcp6_detect_network_mode(&ifp) == NET_MODE_IPV4_ONLY);

    /* M=0, A=1 => SLAAC only */
    ifp.ra.received = 1;
    ifp.ra.a_flag = 1;
    assert(dhcp6_detect_network_mode(&ifp) == NET_MODE_SLAAC_ONLY);

    /* M=1, A=1 while actively probing without a bound lease => SLAAC_PROBING */
    ifp.ra.m_flag = 1;
    ifp.state = STATE_SOLICIT;
    assert(dhcp6_detect_network_mode(&ifp) == NET_MODE_SLAAC_PROBING);

    /* M=1, A=1 after entering DORMANT with no DHCPv6 server => SLAAC_ONLY */
    ifp.state = STATE_DORMANT;
    assert(dhcp6_detect_network_mode(&ifp) == NET_MODE_SLAAC_ONLY);

    /* M=1, A=0 while still detecting/soliciting without lease => not yet DHCP6_ONLY */
    ifp.ra.a_flag = 0;
    ifp.state = STATE_SOLICIT;
    assert(dhcp6_detect_network_mode(&ifp) == NET_MODE_DETECTING);

    /* Bound valid /128 lease without SLAAC => DHCP6_ONLY */
    ifp.state = STATE_BOUND;
    ifp.active_lease.has_addr = 1;
    inet_pton(AF_INET6, "2001:db8::42", &ifp.active_lease.addr);
    assert(dhcp6_detect_network_mode(&ifp) == NET_MODE_DHCP6_ONLY);

    /* Bound valid /128 lease with SLAAC => SLAAC_DHCP6 */
    ifp.slaac_count = 1;
    assert(dhcp6_detect_network_mode(&ifp) == NET_MODE_SLAAC_DHCP6);
}

static void test_update_ra_state(void) {
    struct dhcp6_iface ifp;
    memset(&ifp, 0, sizeof(ifp));

    struct in6_addr r1, r2, thread_br;
    inet_pton(AF_INET6, "fe80::1", &r1);
    inet_pton(AF_INET6, "fe80::2", &r2);
    inet_pton(AF_INET6, "fe80::99", &thread_br);

    /* 1) Primary default router fe80::1 */
    struct dhcp6_ra_info ra1;
    memset(&ra1, 0, sizeof(ra1));
    ra1.received = 1;
    ra1.m_flag = 1;
    ra1.a_flag = 1;
    ra1.has_rdnss = 1;
    ra1.router_lifetime = 1800;
    ra1.router_ll = r1;
    ra1.last_seen_epoch = 1000;
    assert(dhcp6_update_ra_state(&ifp, &ra1, 1000ULL) == 0);
    assert(ifp.ra.received == 1);
    assert(memcmp(&ifp.ra.router_ll, &r1, 16) == 0);
    assert(ifp.ra.router_lifetime == 1800);
    assert(ifp.ra.m_flag == 1 && ifp.ra.a_flag == 1 && ifp.ra.has_rdnss == 1);

    /* 2) Non-default router (Thread BR, lifetime=0) must not hijack gw or clear flags */
    struct dhcp6_ra_info ra_br;
    memset(&ra_br, 0, sizeof(ra_br));
    ra_br.received = 1;
    ra_br.router_lifetime = 0;
    ra_br.router_ll = thread_br;
    ra_br.last_seen_epoch = 1010;
    assert(dhcp6_update_ra_state(&ifp, &ra_br, 11000ULL) == 0);
    assert(memcmp(&ifp.ra.router_ll, &r1, 16) == 0);
    assert(ifp.ra.router_lifetime == 1800);
    assert(ifp.ra.m_flag == 1 && ifp.ra.a_flag == 1 && ifp.ra.has_rdnss == 1);

    /* 3) Second active VRRP router triggers CONFIRM once, then alternates stably */
    struct dhcp6_ra_info ra2;
    memset(&ra2, 0, sizeof(ra2));
    ra2.received = 1;
    ra2.m_flag = 1;
    ra2.a_flag = 1;
    ra2.has_rdnss = 1;
    ra2.router_lifetime = 1800;
    ra2.router_ll = r2;
    ra2.last_seen_epoch = 1020;
    assert(dhcp6_update_ra_state(&ifp, &ra2, 21000ULL) == 1);
    assert(memcmp(&ifp.ra.router_ll, &r1, 16) == 0);

    assert(dhcp6_update_ra_state(&ifp, &ra1, 31000ULL) == 0);
    assert(memcmp(&ifp.ra.router_ll, &r1, 16) == 0);
    assert(dhcp6_update_ra_state(&ifp, &ra2, 41000ULL) == 0);
    assert(memcmp(&ifp.ra.router_ll, &r1, 16) == 0);

    /* 4) Primary router steps down (lifetime=0) => failover to fe80::2 */
    struct dhcp6_ra_info ra1_down = ra1;
    ra1_down.router_lifetime = 0;
    ra1_down.last_seen_epoch = 1050;
    assert(dhcp6_update_ra_state(&ifp, &ra1_down, 51000ULL) == 0);
    assert(memcmp(&ifp.ra.router_ll, &r2, 16) == 0);
    assert(ifp.ra.router_lifetime == 1800);
    assert(ifp.ra.m_flag == 1 && ifp.ra.a_flag == 1 && ifp.ra.has_rdnss == 1);

    /* 5) Last remaining default router steps down (lifetime=0) => no default gw */
    struct dhcp6_ra_info ra2_down = ra2;
    ra2_down.router_lifetime = 0;
    ra2_down.m_flag = 0;
    ra2_down.a_flag = 0;
    ra2_down.has_rdnss = 0;
    ra2_down.last_seen_epoch = 1060;
    assert(dhcp6_update_ra_state(&ifp, &ra2_down, 61000ULL) == 0);
    assert(ifp.ra.router_lifetime == 0);
    assert(IN6_IS_ADDR_UNSPECIFIED(&ifp.ra.router_ll));
    assert(ifp.ra.m_flag == 0 && ifp.ra.a_flag == 0 && ifp.ra.has_rdnss == 0);
}

static void test_format_status_json(void) {
    struct dhcp6_daemon_meta meta;
    struct dhcp6_daemon_cfg cfg;
    struct dhcp6_iface ifaces[4];
    memset(&meta, 0, sizeof(meta));
    memset(&cfg, 0, sizeof(cfg));
    memset(ifaces, 0, sizeof(ifaces));

    meta.pid = 4321;
    meta.running = 1;
    snprintf(meta.version, sizeof(meta.version), "%s", DHCP6NA_VERSION);
    meta.started_epoch = 1000;
    meta.now_epoch = 1060;
    meta.now_boot_ms = 60000ULL;
    meta.wake_alarm_supported = 1;
    snprintf(meta.udp546_holder, sizeof(meta.udp546_holder), "NetworkStack (PID 999)");
    meta.client_duid_len = 4;
    meta.client_duid[0] = 0; meta.client_duid[1] = 1; meta.client_duid[2] = 0xab; meta.client_duid[3] = 0xcd;

    cfg.iface_mode = IFACE_MODE_AUTO;
    cfg.force_raw = 1;
    cfg.sync_android_route = 1;

    ifaces[0].active = 1;
    ifaces[0].ifindex = 12;
    snprintf(ifaces[0].name, IFNAMSIZ, "wlan0");
    ifaces[0].role = IF_ROLE_WLAN_STA;
    ifaces[0].managed = 1;
    ifaces[0].flags = IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
    snprintf(ifaces[0].ssid, MAX_SSID_LEN, "Campus\"Wi\\Fi\x01");
    ifaces[0].sock_fd = -1;
    ifaces[0].state = STATE_BOUND;
    ifaces[0].bound_at_ms = 50000ULL;
    ifaces[0].t1_ms = 950000ULL;
    ifaces[0].t2_ms = 1490000ULL;
    ifaces[0].expire_ms = 3650000ULL;
    ifaces[0].active_lease.has_addr = 1;
    ifaces[0].active_lease.vlft = 3600;
    ifaces[0].active_lease.plft = 1800;
    ifaces[0].active_lease.t1 = 900;
    ifaces[0].active_lease.t2 = 1440;
    inet_pton(AF_INET6, "2001:db8::42", &ifaces[0].active_lease.addr);
    ifaces[0].slaac_count = 2;
    inet_pton(AF_INET6, "2001:db8:1::1", &ifaces[0].slaac_addrs[0]);
    ifaces[0].slaac_prefixlen[0] = 56;
    inet_pton(AF_INET6, "2001:db8:2::1", &ifaces[0].slaac_addrs[1]);
    ifaces[0].slaac_prefixlen[1] = 64;

    ifaces[1].active = 1;
    ifaces[1].ifindex = 4;
    snprintf(ifaces[1].name, IFNAMSIZ, "rmnet_data0");
    ifaces[1].role = IF_ROLE_CELLULAR;
    ifaces[1].managed = 0;
    ifaces[1].sock_fd = -1;

    ifaces[2].active = 1;
    ifaces[2].ifindex = 2;
    snprintf(ifaces[2].name, IFNAMSIZ, "dummy0");
    ifaces[2].role = IF_ROLE_IGNORED;
    ifaces[2].managed = 0;
    ifaces[2].sock_fd = -1;

    ifaces[3].active = 1;
    ifaces[3].ifindex = 15;
    snprintf(ifaces[3].name, IFNAMSIZ, "custom0");
    ifaces[3].role = IF_ROLE_IGNORED;
    ifaces[3].managed = 1;
    ifaces[3].sock_fd = -1;
    snprintf(ifaces[3].ssid, MAX_SSID_LEN, "\xe6\xa0\xa1\xe5\x9b\xad\xe7\xbd\x91WiFi");

    ifaces[1].role = IF_ROLE_CELLULAR;
    snprintf(ifaces[1].ssid, MAX_SSID_LEN, "Bad\xff\xe4\xb8");

    char buf[8192];
    int len = dhcp6_format_status_json(buf, sizeof(buf), &meta, &cfg, ifaces, 4);
    assert(len > 0);
    assert(strstr(buf, "\"version\": \"" DHCP6NA_VERSION "\"") != NULL);
    assert(strstr(buf, "\"ssid\": \"Campus\\\"Wi\\\\Fi\\u0001\"") != NULL);
    assert(strstr(buf, "\"ssid\": \"\xe6\xa0\xa1\xe5\x9b\xad\xe7\xbd\x91WiFi\"") != NULL);
    assert(strstr(buf, "\"ssid\": \"Bad\\ufffd\\ufffd\\ufffd\"") != NULL);
    assert(strstr(buf, "\"role\": \"cellular\"") != NULL);
    assert(strstr(buf, "\"addr\": \"2001:db8::42\"") != NULL);
    assert(strstr(buf, "\"2001:db8:1::1/56\"") != NULL);
    assert(strstr(buf, "\"2001:db8:2::1/64\"") != NULL);
    assert(strstr(buf, "\"dummy0\"") == NULL);
    assert(strstr(buf, "\"custom0\"") != NULL);
}

int main(void) {
    test_build_and_parse_solicit();
    test_parse_reply_with_iaaddr_and_dns();
    test_malformed_and_nobinding();
    test_timers_and_elapsed_saturation();
    test_iaid_multi_iaaddr_and_nested_status();
    test_build_all_msg_types_and_bounds();
    test_udp_checksum();
    test_extract_udp_payload();
    test_parse_ra();
    test_classify_iface_role();
    test_detect_network_mode();
    test_update_ra_state();
    test_format_status_json();
    printf("All dhcp6na unit tests passed!\n");
    return 0;
}
