#define _GNU_SOURCE

#include "parser.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <netinet/in.h>

/* =========================================================
 *  Вспомогательные функции (строки)
 * ========================================================= */

void mac_to_str(const uint8_t mac[6], char *out, size_t outlen)
{
    snprintf(out, outlen, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void ip_to_str(uint32_t ip, char *out, size_t outlen)
{
    /* ip уже в host order (после ntohl) */
    snprintf(out, outlen, "%u.%u.%u.%u",
             (ip >> 24) & 0xFF,
             (ip >> 16) & 0xFF,
             (ip >>  8) & 0xFF,
             (ip      ) & 0xFF);
}

const char *proto_to_str(uint8_t proto)
{
    switch (proto) {
        case IPPROTO_ICMP_NUM: return "ICMP";
        case IPPROTO_TCP_NUM:  return "TCP";
        case IPPROTO_UDP_NUM:  return "UDP";
        default:               return "OTHER";
    }
}

const char *tcp_flags_to_str(uint8_t flags, char *buf, size_t buflen)
{
    buf[0] = '\0';
    size_t off = 0;

    #define APPEND(name, bit) \
        do { \
            if (flags & (bit)) { \
                int w = snprintf(buf + off, buflen - off, "%s%s", \
                                 (off > 0) ? ", " : "", (name)); \
                if (w > 0) off += (size_t)w; \
            } \
        } while (0)

    APPEND("FIN", TCP_FLAG_FIN);
    APPEND("SYN", TCP_FLAG_SYN);
    APPEND("RST", TCP_FLAG_RST);
    APPEND("PSH", TCP_FLAG_PSH);
    APPEND("ACK", TCP_FLAG_ACK);
    APPEND("URG", TCP_FLAG_URG);
    APPEND("ECE", TCP_FLAG_ECE);
    APPEND("CWR", TCP_FLAG_CWR);

    #undef APPEND

    if (off == 0) {
        snprintf(buf, buflen, "none");
    }
    return buf;
}

/* =========================================================
 *  Основная функция: parse_packet
 * ========================================================= */

int parse_packet(const uint8_t *raw, uint32_t length, struct packet *pkt)
{
    if (raw == NULL || pkt == NULL) {
        return -1;
    }

    /* --- 1. Ethernet (14 байт) --- */
    if (length < sizeof(struct eth_header)) {
        return -1;
    }
    const struct eth_header *eth = (const struct eth_header *)raw;

    memcpy(pkt->src_mac, eth->src_mac, 6);
    memcpy(pkt->dst_mac, eth->dst_mac, 6);
    pkt->ether_type = ntohs(eth->ether_type);
    pkt->length     = length;
    pkt->raw_data   = raw;
    pkt->raw_length = length;

    /* Не IPv4 — не наш случай (для базовой версии) */
    if (pkt->ether_type != ETHERTYPE_IPV4) {
        return -1;
    }

    /* --- 2. IPv4 --- */
    const uint8_t *ip_ptr = raw + sizeof(struct eth_header);
    uint32_t ip_remain    = length - sizeof(struct eth_header);

    if (ip_remain < sizeof(struct ip_header)) {
        return -1;
    }
    const struct ip_header *ip = (const struct ip_header *)ip_ptr;

    /* IHL = длина IP-заголовка в 32-битных словах */
    uint8_t ihl = (ip->version_ihl & 0x0F) * 4;
    if (ihl < 20 || ip_remain < ihl) {
        return -1;
    }

    pkt->src_ip         = ntohl(ip->src_ip);
    pkt->dst_ip         = ntohl(ip->dst_ip);
    pkt->ip_protocol    = ip->protocol;
    pkt->ttl            = ip->ttl;
    pkt->ip_total_length= ntohs(ip->total_length);

    /* Указатель на транспортный уровень (TCP/UDP) */
    const uint8_t *l4_ptr = ip_ptr + ihl;
    uint32_t l4_remain    = ip_remain - ihl;

    /* Значения по умолчанию — если протокол не TCP/UDP */
    pkt->src_port       = 0;
    pkt->dst_port       = 0;
    pkt->tcp_flags      = 0;
    pkt->payload        = l4_ptr;
    pkt->payload_length = l4_remain;

    /* --- 3. TCP --- */
    if (pkt->ip_protocol == IPPROTO_TCP_NUM) {
        if (l4_remain < sizeof(struct tcp_header)) {
            return -1;
        }
        const struct tcp_header *tcp = (const struct tcp_header *)l4_ptr;

        pkt->src_port  = ntohs(tcp->src_port);
        pkt->dst_port  = ntohs(tcp->dst_port);
        pkt->tcp_flags = tcp->flags;

        uint8_t data_offset = (tcp->data_offset & 0xF0) >> 4;
        uint32_t tcp_hdr_len = data_offset * 4;
        if (tcp_hdr_len < 20 || l4_remain < tcp_hdr_len) {
            return -1;
        }

        pkt->payload        = l4_ptr + tcp_hdr_len;
        pkt->payload_length = l4_remain - tcp_hdr_len;
    }
    /* --- 4. UDP --- */
    else if (pkt->ip_protocol == IPPROTO_UDP_NUM) {
        if (l4_remain < sizeof(struct udp_header)) {
            return -1;
        }
        const struct udp_header *udp = (const struct udp_header *)l4_ptr;

        pkt->src_port = ntohs(udp->src_port);
        pkt->dst_port = ntohs(udp->dst_port);

        uint32_t udp_len = ntohs(udp->length);
        uint32_t data_len = (udp_len >= 8) ? (udp_len - 8) : 0;
        if (data_len > l4_remain - 8) {
            data_len = l4_remain - 8;
        }
        pkt->payload        = l4_ptr + 8;
        pkt->payload_length = data_len;
    }
    /* --- 5. ICMP и прочее: payload = всё после IP --- */
    else {
        pkt->payload        = l4_ptr;
        pkt->payload_length = l4_remain;
    }

    return 0;
}
