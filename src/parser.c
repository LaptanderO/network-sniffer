#include "parser.h"

#include <arpa/inet.h>
#include <string.h>

#define ETH_HLEN 14
#define IP_MIN_HLEN 20

int parser_check_length(const packet_t *p, uint32_t need)
{
    return p->caplen >= need;
}

void parser_eth(packet_t *p)
{
    memcpy(&p->eth, p->data, sizeof(eth_hdr));
    p->layers |= LAYER_ETH;
}

int parser_ip(packet_t *p, uint32_t *l4_off)
{
    if (!parser_check_length(p, ETH_HLEN + IP_MIN_HLEN)) return PARSE_ERR_IP;
    uint8_t vihl = p->data[ETH_HLEN];
    uint32_t ihl = (uint32_t)(vihl & 0x0F) * 4;
    if ((vihl >> 4) != 4 || ihl < IP_MIN_HLEN) return PARSE_ERR_IP;
    if (!parser_check_length(p, ETH_HLEN + ihl)) return PARSE_ERR_IP;
    memcpy(&p->ip, p->data + ETH_HLEN, sizeof(ip_hdr));
    if (ntohs(p->ip.total_len) < ihl) return PARSE_ERR_IP;
    p->layers |= LAYER_IP;
    *l4_off = ETH_HLEN + ihl;
    return PARSE_OK;
}

int parser_l4(packet_t *p, uint32_t l4_off)
{
    uint32_t hl4 = 0;
    switch (p->ip.protocol) {
    case IPPROTO_TCP_N: {
        if (!parser_check_length(p, l4_off + sizeof(tcp_hdr))) return PARSE_ERR_L4;
        memcpy(&p->l4.tcp, p->data + l4_off, sizeof(tcp_hdr));
        hl4 = (uint32_t)(p->l4.tcp.data_off >> 4) * 4;       /* с учётом опций TCP */
        if (hl4 < sizeof(tcp_hdr) || !parser_check_length(p, l4_off + hl4)) return PARSE_ERR_L4;
        if (ntohs(p->ip.total_len) < (l4_off - ETH_HLEN) + hl4) return PARSE_ERR_L4;
        p->layers |= LAYER_L4;
        break;
    }
    case IPPROTO_UDP_N:
        if (!parser_check_length(p, l4_off + sizeof(udp_hdr))) return PARSE_ERR_L4;
        memcpy(&p->l4.udp, p->data + l4_off, sizeof(udp_hdr));
        if (ntohs(p->l4.udp.length) < sizeof(udp_hdr)) return PARSE_ERR_L4;
        if (!(p->flags & PKT_FRAG_FIRST) &&
            ntohs(p->l4.udp.length) > ntohs(p->ip.total_len) - (l4_off - ETH_HLEN)) return PARSE_ERR_L4;
        hl4 = sizeof(udp_hdr);
        p->layers |= LAYER_L4;
        break;
    case IPPROTO_ICMP_N:
        packet_set_flag(p, PKT_ICMP);
        break;
    default:
        packet_set_flag(p, PKT_OTHER_L4);
        break;
    }
    p->payload_off = (uint16_t)(l4_off + hl4);
    uint32_t ip_payload = ntohs(p->ip.total_len) - (l4_off - ETH_HLEN) ;
    ip_payload = ip_payload > hl4 ? ip_payload - hl4 : 0;
    uint32_t avail = p->caplen > p->payload_off ? p->caplen - p->payload_off : 0;
    p->payload_len = (uint16_t)(ip_payload < avail ? ip_payload : avail);
    return PARSE_OK;
}

void parser_to_host(packet_t *p)
{
    if (p->layers & LAYER_ETH)
        p->eth.ether_type = ntohs(p->eth.ether_type);
    if (p->layers & LAYER_IP) {
        p->ip.total_len  = ntohs(p->ip.total_len);
        p->ip.id         = ntohs(p->ip.id);
        p->ip.flags_frag = ntohs(p->ip.flags_frag);
        p->ip.checksum   = ntohs(p->ip.checksum);
        p->ip.src_addr   = ntohl(p->ip.src_addr);
        p->ip.dst_addr   = ntohl(p->ip.dst_addr);
    }
    if (p->layers & LAYER_L4) {
        if (p->ip.protocol == IPPROTO_TCP_N) {
            p->l4.tcp.src_port = ntohs(p->l4.tcp.src_port);
            p->l4.tcp.dst_port = ntohs(p->l4.tcp.dst_port);
            p->l4.tcp.seq      = ntohl(p->l4.tcp.seq);
            p->l4.tcp.ack      = ntohl(p->l4.tcp.ack);
            p->l4.tcp.window   = ntohs(p->l4.tcp.window);
            p->l4.tcp.checksum = ntohs(p->l4.tcp.checksum);
            p->l4.tcp.urg_ptr  = ntohs(p->l4.tcp.urg_ptr);
        } else {
            p->l4.udp.src_port = ntohs(p->l4.udp.src_port);
            p->l4.udp.dst_port = ntohs(p->l4.udp.dst_port);
            p->l4.udp.length   = ntohs(p->l4.udp.length);
            p->l4.udp.checksum = ntohs(p->l4.udp.checksum);
        }
    }
}

static uint8_t app_by_port(uint16_t port)
{
    switch (port) {
    case 80: case 8080: return APP_HTTP;
    case 443:           return APP_HTTPS;
    case 53:            return APP_DNS;
    case 22:            return APP_SSH;
    case 21:            return APP_FTP;
    case 25: case 587:  return APP_SMTP;
    case 23:            return APP_TELNET;
    case 123:           return APP_NTP;
    case 67: case 68:   return APP_DHCP;
    default:            return APP_NONE;
    }
}

void parser_detect_app(packet_t *p)
{
    p->app_proto = APP_NONE;
    if (!(p->layers & LAYER_L4)) return;
    uint16_t sp, dp;
    if (p->ip.protocol == IPPROTO_TCP_N) { sp = p->l4.tcp.src_port; dp = p->l4.tcp.dst_port; }
    else                                  { sp = p->l4.udp.src_port; dp = p->l4.udp.dst_port; }
    uint8_t a = app_by_port(dp);
    p->app_proto = a != APP_NONE ? a : app_by_port(sp);
}

int parser_parse(packet_t *p)
{
    p->layers = 0;
    p->flags &= PKT_TRUNCATED;                 /* признак усечения ставит Захватчик */
    p->app_proto = APP_NONE;
    p->payload_off = p->payload_len = 0;
    memset(&p->eth, 0, sizeof(p->eth));
    memset(&p->ip, 0, sizeof(p->ip));
    memset(&p->l4, 0, sizeof(p->l4));

    if (!parser_check_length(p, ETH_HLEN)) return PARSE_ERR_ETH;      /* Е1 */
    parser_eth(p);

    if (ntohs(p->eth.ether_type) != ETHERTYPE_IPV4) {                /* А1: не IPv4 */
        packet_set_flag(p, PKT_NOT_IPV4);
        p->payload_off = ETH_HLEN;
        p->payload_len = (uint16_t)(p->caplen - ETH_HLEN);
        parser_to_host(p);
        return PARSE_OK;
    }

    uint32_t l4_off = 0;
    int rc = parser_ip(p, &l4_off);                                  /* Е2 */
    if (rc != PARSE_OK) return rc;

    uint16_t ff = ntohs(p->ip.flags_frag);
    if (ff & 0x1FFF) {                                               /* А4: непервый фрагмент */
        packet_set_flag(p, PKT_FRAGMENT);
        p->payload_off = (uint16_t)l4_off;
        uint32_t ip_payload = ntohs(p->ip.total_len) - (l4_off - ETH_HLEN);
        uint32_t avail = p->caplen > l4_off ? p->caplen - l4_off : 0;
        p->payload_len = (uint16_t)(ip_payload < avail ? ip_payload : avail);
        parser_to_host(p);
        return PARSE_OK;
    }
    if (ff & 0x2000) packet_set_flag(p, PKT_FRAG_FIRST);            /* первый фрагмент */

    rc = parser_l4(p, l4_off);                                       /* Е3, А2, А3 */
    if (rc != PARSE_OK) return rc;
    parser_to_host(p);
    parser_detect_app(p);
    return PARSE_OK;
}
