/*
 * dhcp6.h - Shared types, RFC 8415 constants, and module interfaces for dhcp6na
 *
 * License: MIT
 */

#ifndef DHCP6_H
#define DHCP6_H

#include <net/if.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <time.h>

#define DHCP6NA_VERSION "2.0.1"

/* DHCPv6 Message Types (RFC 8415) */
#define DHCP6_SOLICIT     1
#define DHCP6_ADVERTISE   2
#define DHCP6_REQUEST     3
#define DHCP6_CONFIRM     4
#define DHCP6_RENEW       5
#define DHCP6_REBIND      6
#define DHCP6_REPLY       7
#define DHCP6_RELEASE     8
#define DHCP6_DECLINE     9

/* DHCPv6 Options */
#define OPT_CLIENTID      1
#define OPT_SERVERID      2
#define OPT_IA_NA         3
#define OPT_IAADDR        5
#define OPT_ORO           6
#define OPT_PREFERENCE    7
#define OPT_ELAPSED_TIME  8
#define OPT_STATUS_CODE   13
#define OPT_RAPID_COMMIT  14
#define OPT_DNS_SERVERS   23

/* DHCPv6 Status Codes (RFC 8415) */
#define STATUS_SUCCESS       0
#define STATUS_NO_ADDRS      2
#define STATUS_NO_BINDING    3
#define STATUS_NOT_ON_LINK   4

/* Protocol & Daemon Limits */
#define DHCP6_CLIENT_PORT 546
#define DHCP6_SERVER_PORT 547

#define DHCP6_INFINITY    0xFFFFFFFFU
#define MAX_DUID_LEN      130
#define MAX_DNS_SERVERS   8
#define MAX_PKT_SIZE      1500
#define MAX_IFACES        64
#define MAX_SLAAC_ADDRS   8
#define MAX_SSID_LEN      33
#define MAX_CUSTOM_IFACES 8
#define MAX_REQUEST_RETRY      5
#define MAX_CONFIRM_RETRY      2
#define MAX_LOG_BYTES          524288
#define MAX_RA_ROUTERS         4
#define MAX_M1_SOLICIT_TRIES   4
#define MAX_RS_TRIES           3
#define RS_INTERVAL_MS         4000ULL
#define M1_DORMANT_COOLDOWN_MS 300000ULL
#define RTPROT_DHCP6NA         186

#ifndef IFF_LOWER_UP
#define IFF_LOWER_UP (1U << 16)
#endif

enum if_role {
    IF_ROLE_IGNORED = 0,
    IF_ROLE_WLAN_STA,
    IF_ROLE_WLAN_AP,
    IF_ROLE_WLAN_P2P,
    IF_ROLE_CELLULAR,
    IF_ROLE_ETHERNET
};

enum client_state {
    STATE_IDLE = 0,
    STATE_DORMANT,
    STATE_SOLICIT,
    STATE_REQUEST,
    STATE_CONFIRM,
    STATE_BOUND,
    STATE_RENEW,
    STATE_REBIND
};

enum net_mode {
    NET_MODE_DETECTING = 0,
    NET_MODE_IPV4_ONLY,
    NET_MODE_SLAAC_ONLY,
    NET_MODE_SLAAC_PROBING,
    NET_MODE_DHCP6_ONLY,
    NET_MODE_SLAAC_DHCP6
};

enum iface_disc_mode {
    IFACE_MODE_AUTO = 0,
    IFACE_MODE_CUSTOM
};

enum probe_m0_mode {
    PROBE_M0_ONCE = 0,
    PROBE_M0_STRICT
};

enum dns_nat_mode {
    DNS_MODE_AUTO = 0,
    DNS_MODE_ALWAYS,
    DNS_MODE_OFF
};

struct dhcp6_ra_info {
    int received;
    int m_flag;
    int o_flag;
    int a_flag;
    int has_rdnss;
    uint16_t router_lifetime;
    struct in6_addr router_ll;
    time_t last_seen_epoch;
    uint64_t last_seen_ms;
};

struct dhcp6_ra_router {
    int active;
    struct in6_addr ll;
    uint16_t lifetime;
    int m_flag;
    int o_flag;
    int a_flag;
    int has_rdnss;
    uint64_t expires_ms;
    time_t last_seen_epoch;
};

struct dhcp6_lease {
    uint32_t iaid;
    uint8_t server_duid[MAX_DUID_LEN];
    size_t server_duid_len;
    struct in6_addr addr;
    int has_addr;
    int has_revoked_addr;
    struct in6_addr revoked_addr;
    int rapid_commit;
    uint32_t plft;
    uint32_t vlft;
    uint32_t t1;
    uint32_t t2;
    struct in6_addr dns[MAX_DNS_SERVERS];
    int dns_count;
    int preference;
    int has_status_code;
    uint16_t status_code;
};

struct dhcp6_ia_hint {
    struct in6_addr addr;
    int has_addr;
    uint32_t t1;
    uint32_t t2;
    uint32_t plft;
    uint32_t vlft;
};

struct dhcp6_iface_stats {
    uint32_t tx_solicit;
    uint32_t tx_request;
    uint32_t tx_confirm;
    uint32_t tx_renew;
    uint32_t tx_rebind;
    uint32_t rx_advertise;
    uint32_t rx_reply;
    uint32_t ra_received;
};

struct dhcp6_iface {
    int active;
    int ifindex;
    char name[IFNAMSIZ];
    enum if_role role;
    int managed;
    unsigned short arptype;
    unsigned int flags;
    int has_wireless;
    int nl80211_iftype;
    uint8_t mac[6];
    char ssid[MAX_SSID_LEN];

    int has_ll;
    struct in6_addr ll_addr;
    int has_ipv4;
    struct in6_addr slaac_addrs[MAX_SLAAC_ADDRS];
    uint8_t slaac_prefixlen[MAX_SLAAC_ADDRS];
    int slaac_count;

    struct dhcp6_ra_info ra;
    struct dhcp6_ra_router ra_routers[MAX_RA_ROUTERS];

    enum client_state state;
    uint32_t iaid;
    uint8_t xid[3];
    uint64_t state_start_ms;
    uint64_t next_tx_ms;
    uint64_t tx_backoff_ms;
    uint64_t offer_deadline_ms;
    uint64_t probe_deadline_ms;
    uint64_t t1_ms;
    uint64_t t2_ms;
    uint64_t expire_ms;
    uint64_t bound_at_ms;
    time_t acquired_epoch;
    int infinite_lease;

    int sock_fd;
    int use_packet;
    int android_table;
    int default_route_ok;
    int own_default_route;
    int dns_nat_active;
    int dns_nat_failed;
    struct in6_addr active_dns_nat;

    int rs_sent;
    int rs_count;
    uint64_t next_rs_ms;
    int probe_attempts;
    int solicit_tx_count;
    int m1_no_offer;
    uint64_t m1_dormant_until_ms;
    int req_retries;
    int req_fail_count;
    int confirm_retries;
    int have_offer;

    struct dhcp6_lease best_offer;
    struct dhcp6_lease active_lease;
    struct dhcp6_iface_stats stats;
};

struct dhcp6_daemon_cfg {
    char config_file[256];
    char duid_file[256];
    char dns_script[256];
    char pid_file[256];
    char log_file[256];
    char status_file[256];
    char mod_dir[256];
    char single_iface[IFNAMSIZ];

    enum iface_disc_mode iface_mode;
    char custom_ifaces[MAX_CUSTOM_IFACES][IFNAMSIZ];
    int custom_iface_count;
    int include_ethernet;
    int force_raw;
    enum probe_m0_mode probe_m0;
    int sync_android_route;
    enum dns_nat_mode dns_mode;
    int disable_captive_portal;
    int verbose;
    int oneshot;
};

struct dhcp6_daemon_meta {
    pid_t pid;
    int running;
    char version[16];
    time_t started_epoch;
    uint64_t now_boot_ms;
    time_t now_epoch;
    int wake_alarm_supported;
    char udp546_holder[64];
    uint8_t client_duid[MAX_DUID_LEN];
    size_t client_duid_len;
    int active_sockets;
};

/* Protocol & classification functions (dhcp6_proto.c) */
uint16_t dhcp6_elapsed_cs(uint64_t start_ms, uint64_t current_ms);

void dhcp6_compute_timers(uint32_t req_plft, uint32_t req_vlft,
                          uint32_t req_t1, uint32_t req_t2,
                          uint32_t *out_plft, uint32_t *out_vlft,
                          uint32_t *out_t1, uint32_t *out_t2);

uint16_t dhcp6_udp_checksum(const struct in6_addr *src, const struct in6_addr *dst,
                            const uint8_t *udp_pkt, size_t udp_len);

ssize_t dhcp6_extract_udp_payload(const uint8_t *frame, size_t frame_len,
                                  const struct in6_addr *expected_dst,
                                  uint8_t *out, size_t cap);

size_t dhcp6_build_message(uint8_t *buf, size_t cap, uint8_t msg_type,
                           const uint8_t xid[3], const uint8_t *client_duid,
                           size_t client_duid_len, const uint8_t *server_duid,
                           size_t server_duid_len, uint32_t iaid,
                           const struct dhcp6_ia_hint *ia_hint, uint16_t elapsed_cs,
                           int want_rapid_commit);

int dhcp6_parse_message(const uint8_t *buf, size_t len, uint8_t *msg_type,
                        uint8_t xid[3], const uint8_t *expected_client_duid,
                        size_t expected_client_duid_len, uint32_t expected_iaid,
                        struct dhcp6_lease *lease);

int dhcp6_parse_ra(const uint8_t *buf, size_t len, const struct in6_addr *src_ll,
                   struct dhcp6_ra_info *out);

int dhcp6_update_ra_state(struct dhcp6_iface *ifp, const struct dhcp6_ra_info *new_ra,
                          uint64_t now_ms);

enum if_role dhcp6_classify_iface_role(const char *name, unsigned short arptype,
                                       unsigned int flags, int has_wireless,
                                       int nl80211_iftype);

enum net_mode dhcp6_detect_network_mode(const struct dhcp6_iface *ifp);

const char *dhcp6_role_str(enum if_role role);
const char *dhcp6_state_str(enum client_state state);
const char *dhcp6_net_mode_str(enum net_mode mode);

int dhcp6_format_status_json(char *buf, size_t cap,
                             const struct dhcp6_daemon_meta *meta,
                             const struct dhcp6_daemon_cfg *cfg,
                             const struct dhcp6_iface *ifaces,
                             int iface_count);

/* Kernel & networking functions (dhcp6_net.c) */
int nl_open_route_monitor(void);
int nl_send_dump(int fd, uint16_t rtm_type, unsigned char family);
int nl_addr_configure(int ifindex, const struct in6_addr *addr,
                      uint32_t plft, uint32_t vlft, int is_add);
int nl_find_android_table(const char *iface, int ifindex);
int nl_check_and_sync_default_route(int ifindex, int table_id,
                                    const struct in6_addr *ra_gw,
                                    int *out_route_ok,
                                    int *out_own_route);
int nl_remove_own_default_route(int ifindex, int table_id);

int nl80211_query_iface(int ifindex, int *out_iftype, char *out_ssid, size_t ssid_cap);
int sysfs_read_iface_meta(const char *name, unsigned short *out_arptype, int *out_has_wireless);
void detect_udp546_holder(char *out_buf, size_t cap);

int icmp6_open_ra_socket(void);
int icmp6_send_rs(int ra_fd, int ifindex, const uint8_t mac[6]);
int icmp6_recv_ra(int ra_fd, int *out_ifindex, struct dhcp6_ra_info *out_ra);

int dhcp6_open_udp_socket(const char *iface, int ifindex, const struct in6_addr *ll_addr);
int dhcp6_open_packet_socket(int ifindex);
int dhcp6_send_packet(int fd, int use_packet, int ifindex,
                      const struct in6_addr *ll_src,
                      const uint8_t *payload, size_t payload_len);
ssize_t dhcp6_recv_packet(int fd, int use_packet, const struct in6_addr *ll_addr,
                          uint8_t *out, size_t cap);

#endif /* DHCP6_H */
