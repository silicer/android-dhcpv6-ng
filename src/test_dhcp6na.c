/*
 * test_dhcp6na.c - Unit tests for dhcp6na packet builder, parser & checksum
 */
#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#define TESTING
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#endif
#include "dhcp6na.c"
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif

static void write_be32(uint8_t *dst, uint32_t v) {
    dst[0] = (uint8_t)((v >> 24) & 0xFFU);
    dst[1] = (uint8_t)((v >> 16) & 0xFFU);
    dst[2] = (uint8_t)((v >> 8) & 0xFFU);
    dst[3] = (uint8_t)(v & 0xFFU);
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
    return append_opt(buf, off, cap, OPT_IAADDR, sub, slen);
}

static void test_build_and_parse_solicit(void) {
    uint8_t xid[3] = { 0x12, 0x34, 0x56 };
    uint8_t duid[14] = { 0,1, 0,1, 0x11,0x22,0x33,0x44, 0xaa,0xbb,0xcc,0xdd,0xee,0xff };
    uint8_t buf[512];

    size_t n = dhcp6_build_message(buf, sizeof(buf), DHCP6_SOLICIT, xid,
                                   duid, sizeof(duid), NULL, 0, 0x11223344, NULL, 100);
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
}

static void test_parse_reply_with_iaaddr_and_dns(void) {
    uint8_t duid[14] = { 0,1, 0,1, 0x11,0x22,0x33,0x44, 0xaa,0xbb,0xcc,0xdd,0xee,0xff };
    uint8_t sduid[8] = { 0,3, 0,1, 0xde,0xad,0xbe,0xef };
    uint8_t pkt[512];
    uint8_t xid[3] = { 0xaa, 0xbb, 0xcc };

    pkt[0] = DHCP6_REPLY;
    pkt[1] = xid[0]; pkt[2] = xid[1]; pkt[3] = xid[2];
    size_t off = 4;
    off = append_opt(pkt, off, sizeof(pkt), OPT_CLIENTID, duid, sizeof(duid));
    off = append_opt(pkt, off, sizeof(pkt), OPT_SERVERID, sduid, sizeof(sduid));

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
    off = append_opt(pkt, off, sizeof(pkt), OPT_IA_NA, ia, sizeof(ia));

    struct in6_addr dns1;
    inet_pton(AF_INET6, "2001:4860:4860::8888", &dns1);
    off = append_opt(pkt, off, sizeof(pkt), OPT_DNS_SERVERS, &dns1, 16);

    uint8_t mtype = 0;
    uint8_t rxid[3] = {0};
    struct dhcp6_lease lease;
    int rc = dhcp6_parse_message(pkt, off, &mtype, rxid, duid, sizeof(duid), 0x11223344, &lease);
    assert(rc == 0);
    assert(mtype == DHCP6_REPLY);
    assert(lease.has_addr == 1);
    assert(lease.t1 == 900);
    assert(lease.t2 == 1500);
    assert(lease.plft == 1800);
    assert(lease.vlft == 3600);
    assert(memcmp(&lease.addr, &expect_addr, 16) == 0);
    assert(lease.dns_count == 1);
    assert(memcmp(&lease.dns[0], &dns1, 16) == 0);
    assert(lease.server_duid_len == sizeof(sduid));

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
    size_t off = append_opt(pkt, 4, sizeof(pkt), OPT_IA_NA, ia_nb, sizeof(ia_nb));
    assert(dhcp6_parse_message(pkt, off, &mtype, rxid, NULL, 0, 0, &lease) == 0);
    assert(lease.status_code == STATUS_NO_BINDING);
}

static void test_timers_and_elapsed_saturation(void) {
    assert(dhcp6_elapsed_cs(1000, 1000) == 0);
    assert(dhcp6_elapsed_cs(1000, 2500) == 150);
    assert(dhcp6_elapsed_cs(0, 700000ULL) == 0xFFFFU);

    uint32_t plft, vlft, t1, t2;
    dhcp6_compute_timers(1800, 3600, 0, 0, &plft, &vlft, &t1, &t2);
    assert(plft == 1800 && vlft == 3600 && t1 == 1800 && t2 == 2880);

    dhcp6_compute_timers(7200, 3600, 0, 0, &plft, &vlft, &t1, &t2);
    assert(plft == 3600 && vlft == 3600);

    dhcp6_compute_timers(1, 0x40000000U, 0, 0, &plft, &vlft, &t1, &t2);
    assert(t1 == 0x20000000U);
    assert(t2 == 0x33333333U);

    dhcp6_compute_timers(DHCP6_INFINITY, DHCP6_INFINITY, 0, 0, &plft, &vlft, &t1, &t2);
    assert(plft == DHCP6_INFINITY && vlft == DHCP6_INFINITY);
    assert(t1 == DHCP6_INFINITY && t2 == DHCP6_INFINITY);
}

static void test_revoked_and_deprecated_timers(void) {
    uint32_t plft, vlft, t1, t2;

    /* Revoked address (vlft == 0) must stay 0 rather than becoming 3600 */
    dhcp6_compute_timers(0, 0, 0, 0, &plft, &vlft, &t1, &t2);
    assert(plft == 0 && vlft == 0 && t1 == 0 && t2 == 0);
    dhcp6_compute_timers(100, 0, 50, 80, &plft, &vlft, &t1, &t2);
    assert(plft == 0 && vlft == 0 && t1 == 0 && t2 == 0);

    /* Deprecated address (plft == 0, vlft > 0) must keep plft == 0 */
    dhcp6_compute_timers(0, 3600, 0, 0, &plft, &vlft, &t1, &t2);
    assert(plft == 0 && vlft == 3600 && t1 == 1800 && t2 == 2880);

    /* Infinite vlft with inconsistent T2 < T1 should clamp T2 >= T1 */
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

    /* 1) Multiple IA_NA: mismatched IAID ignored, matching IAID parsed */
    uint8_t pkt[512];
    pkt[0] = DHCP6_REPLY; pkt[1] = 1; pkt[2] = 2; pkt[3] = 3;
    size_t off = 4;
    off = append_opt(pkt, off, sizeof(pkt), OPT_CLIENTID, duid, sizeof(duid));
    off = append_opt(pkt, off, sizeof(pkt), OPT_SERVERID, sduid, sizeof(sduid));

    uint8_t ia1[64];
    write_be32(ia1, 0x99999999U);
    write_be32(ia1 + 4, 100);
    write_be32(ia1 + 8, 200);
    size_t ia1_len = append_iaaddr(ia1, 12, sizeof(ia1), &wrong_addr, 500, 1000, 0);
    off = append_opt(pkt, off, sizeof(pkt), OPT_IA_NA, ia1, (uint16_t)ia1_len);

    uint8_t ia2[128];
    write_be32(ia2, 0x11223344U);
    write_be32(ia2 + 4, 900);
    write_be32(ia2 + 8, 1500);
    size_t ia2_len = append_iaaddr(ia2, 12, sizeof(ia2), &valid_addr, 1800, 3600, 0);
    ia2_len = append_iaaddr(ia2, ia2_len, sizeof(ia2), &revoked_addr, 0, 0, 0);
    off = append_opt(pkt, off, sizeof(pkt), OPT_IA_NA, ia2, (uint16_t)ia2_len);

    uint8_t mtype = 0, rxid[3] = {0};
    struct dhcp6_lease lease;
    assert(dhcp6_parse_message(pkt, off, &mtype, rxid, duid, sizeof(duid), 0x11223344U, &lease) == 0);
    assert(lease.has_addr == 1);
    assert(memcmp(&lease.addr, &valid_addr, 16) == 0);
    assert(lease.vlft == 3600);
    assert(lease.has_revoked_addr == 1);
    assert(memcmp(&lease.revoked_addr, &revoked_addr, 16) == 0);

    /* 2) Single revoked IAADDR (vlft == 0) */
    pkt[0] = DHCP6_REPLY;
    off = 4;
    off = append_opt(pkt, off, sizeof(pkt), OPT_CLIENTID, duid, sizeof(duid));
    off = append_opt(pkt, off, sizeof(pkt), OPT_SERVERID, sduid, sizeof(sduid));
    ia2_len = append_iaaddr(ia2, 12, sizeof(ia2), &revoked_addr, 0, 0, 0);
    off = append_opt(pkt, off, sizeof(pkt), OPT_IA_NA, ia2, (uint16_t)ia2_len);
    assert(dhcp6_parse_message(pkt, off, &mtype, rxid, duid, sizeof(duid), 0x11223344U, &lease) == 0);
    assert(lease.has_addr == 1 && lease.vlft == 0 && lease.has_revoked_addr == 1);
    assert(memcmp(&lease.addr, &revoked_addr, 16) == 0);

    /* 3) IAADDR with nested OPT_STATUS_CODE (4 = NotOnLink) */
    off = 4;
    off = append_opt(pkt, off, sizeof(pkt), OPT_CLIENTID, duid, sizeof(duid));
    off = append_opt(pkt, off, sizeof(pkt), OPT_SERVERID, sduid, sizeof(sduid));
    ia2_len = append_iaaddr(ia2, 12, sizeof(ia2), &bad_addr, 1800, 3600, 4);
    off = append_opt(pkt, off, sizeof(pkt), OPT_IA_NA, ia2, (uint16_t)ia2_len);
    assert(dhcp6_parse_message(pkt, off, &mtype, rxid, duid, sizeof(duid), 0x11223344U, &lease) == 0);
    assert(lease.has_addr == 0);
    assert(lease.status_code == 4);
}

static void test_build_all_msg_types_and_bounds(void) {
    uint8_t cduid[MAX_DUID_LEN];
    uint8_t sduid[MAX_DUID_LEN];
    memset(cduid, 0xAA, sizeof(cduid));
    memset(sduid, 0xBB, sizeof(sduid));
    uint8_t xid[3] = { 0x01, 0x02, 0x03 };
    struct in6_addr req_addr;
    inet_pton(AF_INET6, "2001:db8::55", &req_addr);

    uint8_t small[256];
    /* 130B client + 130B server + headers exceeds 256B -> must return 0 cleanly */
    assert(dhcp6_build_message(small, sizeof(small), DHCP6_RELEASE, xid,
                               cduid, sizeof(cduid), sduid, sizeof(sduid),
                               0x12345678U, &req_addr, 0) == 0);

    uint8_t types[5] = { DHCP6_SOLICIT, DHCP6_REQUEST, DHCP6_RENEW, DHCP6_REBIND, DHCP6_RELEASE };
    for (size_t i = 0; i < 5; i++) {
        uint8_t buf[512];
        const uint8_t *sd = (types[i] == DHCP6_REQUEST || types[i] == DHCP6_RENEW || types[i] == DHCP6_RELEASE)
                            ? sduid : NULL;
        size_t sd_len = sd ? sizeof(sduid) : 0;
        const struct in6_addr *ra = (types[i] == DHCP6_SOLICIT) ? NULL : &req_addr;

        size_t n = dhcp6_build_message(buf, sizeof(buf), types[i], xid,
                                       cduid, sizeof(cduid), sd, sd_len,
                                       0x12345678U, ra, 42);
        assert(n > 4 && n <= sizeof(buf));

        uint8_t mtype = 0, rxid[3] = {0};
        struct dhcp6_lease parsed;
        assert(dhcp6_parse_message(buf, n, &mtype, rxid, cduid, sizeof(cduid), 0x12345678U, &parsed) == 0);
        assert(mtype == types[i]);
        assert(parsed.server_duid_len == sd_len);
        if (ra) {
            assert(parsed.has_addr == 1);
            assert(memcmp(&parsed.addr, ra, 16) == 0);
        }

        /* Verify OPT_ORO presence for non-RELEASE and absence for RELEASE */
        int found_oro = 0;
        size_t off = 4;
        while (off + 4 <= n) {
            uint16_t code = (uint16_t)(((uint16_t)buf[off] << 8) | buf[off + 1]);
            uint16_t olen = (uint16_t)(((uint16_t)buf[off + 2] << 8) | buf[off + 3]);
            if (code == OPT_ORO) found_oro = 1;
            off += 4U + (size_t)olen;
        }
        assert(off == n);
        assert(found_oro == (types[i] != DHCP6_RELEASE));
    }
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
    struct ip6_hdr *ip6 = (struct ip6_hdr *)frame;
    ip6->ip6_flow = htonl(0x60000000U);
    ip6->ip6_plen = htons((uint16_t)ulen);
    ip6->ip6_nxt = IPPROTO_UDP;
    ip6->ip6_hops = 64;
    ip6->ip6_src = src;
    ip6->ip6_dst = dst;

    struct udphdr *udp = (struct udphdr *)(frame + sizeof(struct ip6_hdr));
    udp->source = htons(DHCP6_SERVER_PORT);
    udp->dest = htons(DHCP6_CLIENT_PORT);
    udp->len = htons((uint16_t)ulen);
    memcpy(frame + sizeof(struct ip6_hdr) + sizeof(struct udphdr), payload, sizeof(payload));
    udp->check = dhcp6_udp_checksum(&src, &dst, (const uint8_t *)udp, ulen);

    uint8_t out[64];
    ssize_t extracted = dhcp6_extract_udp_payload(frame, flen, &dst, out, sizeof(out));
    assert(extracted == (ssize_t)sizeof(payload));
    assert(memcmp(out, payload, sizeof(payload)) == 0);

    /* Undersized output buffer */
    assert(dhcp6_extract_udp_payload(frame, flen, &dst, out, 2) == -1);

    /* Mismatched destination IPv6 */
    assert(dhcp6_extract_udp_payload(frame, flen, &other_dst, out, sizeof(out)) == -1);

    /* Corrupted checksum */
    frame[sizeof(struct ip6_hdr) + sizeof(struct udphdr)] ^= 0xFFU;
    assert(dhcp6_extract_udp_payload(frame, flen, &dst, out, sizeof(out)) == -1);
    frame[sizeof(struct ip6_hdr) + sizeof(struct udphdr)] ^= 0xFFU;

    /* Zero checksum */
    uint16_t saved_check = udp->check;
    udp->check = 0;
    assert(dhcp6_extract_udp_payload(frame, flen, &dst, out, sizeof(out)) == -1);
    udp->check = saved_check;

    /* Wrong destination port */
    udp->dest = htons(9999);
    udp->check = 0;
    udp->check = dhcp6_udp_checksum(&src, &dst, (const uint8_t *)udp, ulen);
    assert(dhcp6_extract_udp_payload(frame, flen, &dst, out, sizeof(out)) == -1);
    udp->dest = htons(DHCP6_CLIENT_PORT);
    udp->check = 0;
    udp->check = dhcp6_udp_checksum(&src, &dst, (const uint8_t *)udp, ulen);

    /* Truncated frame length */
    assert(dhcp6_extract_udp_payload(frame, flen - 1, &dst, out, sizeof(out)) == -1);
}

int main(void) {
    test_build_and_parse_solicit();
    test_parse_reply_with_iaaddr_and_dns();
    test_malformed_and_nobinding();
    test_timers_and_elapsed_saturation();
    test_revoked_and_deprecated_timers();
    test_iaid_multi_iaaddr_and_nested_status();
    test_build_all_msg_types_and_bounds();
    test_udp_checksum();
    test_extract_udp_payload();
    printf("All dhcp6na unit tests passed!\n");
    return 0;
}
