#include "display.h"
#include "parser.h"

#include <stdio.h>
#include <string.h>
#include <time.h>
#include <ctype.h>

/* =========================================================
 *  ANSI-цвета
 * ========================================================= */
#define C_RESET   "\033[0m"
#define C_RED     "\033[31m"
#define C_GREEN   "\033[32m"
#define C_YELLOW  "\033[33m"
#define C_BLUE    "\033[34m"
#define C_MAGENTA "\033[35m"
#define C_CYAN    "\033[36m"
#define C_GRAY    "\033[90m"
#define C_BOLD    "\033[1m"

static int g_color = 1;

void display_set_color(int enabled)
{
    g_color = enabled ? 1 : 0;
}

/* Макрос для цветного вывода (если цвет выключен — пустая строка) */
#define COL(c) (g_color ? (c) : "")
#define RESET  (g_color ? C_RESET : "")

/* =========================================================
 *  Краткий вывод (одна строка на пакет)
 * ========================================================= */
void display_short(const struct packet *pkt)
{
    char src_ip[16], dst_ip[16];
    char flags_buf[64];

    ip_to_str(pkt->src_ip, src_ip, sizeof(src_ip));
    ip_to_str(pkt->dst_ip, dst_ip, sizeof(dst_ip));

    /* Время: HH:MM:SS.microsecond */
    char timebuf[32];
    struct tm tm;
    localtime_r(&pkt->timestamp.tv_sec, &tm);
    snprintf(timebuf, sizeof(timebuf), "%02d:%02d:%02d.%06ld",
             tm.tm_hour, tm.tm_min, tm.tm_sec,
             (long)pkt->timestamp.tv_usec);

    /* Цвет по протоколу */
    const char *proto_color = COL(C_BOLD);
    const char *proto_name  = proto_to_str(pkt->ip_protocol);

    if (pkt->ip_protocol == IPPROTO_TCP_NUM)       proto_color = COL(C_GREEN);
    else if (pkt->ip_protocol == IPPROTO_UDP_NUM)  proto_color = COL(C_BLUE);
    else if (pkt->ip_protocol == IPPROTO_ICMP_NUM) proto_color = COL(C_YELLOW);

    /* Флаги TCP (если TCP) */
    if (pkt->ip_protocol == IPPROTO_TCP_NUM) {
        tcp_flags_to_str(pkt->tcp_flags, flags_buf, sizeof(flags_buf));
    } else {
        flags_buf[0] = '\0';
    }

    /* Сама строка. Каждому %s/%u соответствует СВОЙ аргумент. */
    printf("%s[#%04u]%s %s%s%s  %s%-4s%s  %s%s:%u%s -> %s%s:%u%s",
           COL(C_GRAY), pkt->id, RESET,                 // [#0001]
           COL(C_GRAY), timebuf, RESET,                 // время
           proto_color, proto_name, RESET,              // протокол
           COL(C_CYAN), src_ip, pkt->src_port, RESET,   // src_ip:port
           COL(C_CYAN), dst_ip, pkt->dst_port, RESET);  // dst_ip:port

    if (flags_buf[0] != '\0') {
        printf("  %s[%s]%s", COL(C_MAGENTA), flags_buf, RESET);
    }

    printf("  %slen=%u%s\n",
           COL(C_GRAY), pkt->ip_total_length, RESET);
}

/* =========================================================
 *  HEX-дамп payload
 * ========================================================= */
static void hexdump(const uint8_t *data, uint32_t len, uint32_t max)
{
    uint32_t limit = (len > max) ? max : len;

    for (uint32_t off = 0; off < limit; off += 16) {
        /* Адрес */
        printf("  %s%04x%s  ", COL(C_GRAY), off, RESET);

        /* 16 байт в HEX */
        for (uint32_t i = 0; i < 16; i++) {
            if (off + i < limit) {
                printf("%02x ", data[off + i]);
            } else {
                printf("   ");
            }
            if (i == 7) printf(" ");
        }

        printf(" ");

        /* 16 байт в ASCII */
        for (uint32_t i = 0; i < 16; i++) {
            if (off + i < limit) {
                uint8_t c = data[off + i];
                if (isprint(c)) {
                    printf("%c", c);
                } else {
                    printf(".");
                }
            }
        }
        printf("\n");
    }

    if (len > max) {
        printf("  %s... (%u more bytes)%s\n",
               COL(C_GRAY), len - max, RESET);
    }
}

/* =========================================================
 *  Полный вывод одного пакета
 * ========================================================= */
void display_full(const struct packet *pkt)
{
    char src_mac[18], dst_mac[18];
    char src_ip[16],  dst_ip[16];
    char flags_buf[64];

    mac_to_str(pkt->src_mac, src_mac, sizeof(src_mac));
    mac_to_str(pkt->dst_mac, dst_mac, sizeof(dst_mac));
    ip_to_str(pkt->src_ip, src_ip, sizeof(src_ip));
    ip_to_str(pkt->dst_ip, dst_ip, sizeof(dst_ip));

    /* Время */
    char timebuf[64];
    struct tm tm;
    localtime_r(&pkt->timestamp.tv_sec, &tm);
    snprintf(timebuf, sizeof(timebuf),
             "%04d-%02d-%02d %02d:%02d:%02d.%06ld",
             tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
             tm.tm_hour, tm.tm_min, tm.tm_sec,
             (long)pkt->timestamp.tv_usec);

    /* Заголовок */
    printf("\n%s==================== Packet #%04u ====================%s\n",
           COL(C_BOLD), pkt->id, RESET);
    printf("%s  Time: %s  Total length: %u bytes%s\n",
           COL(C_GRAY), timebuf, pkt->length, RESET);

    /* Ethernet */
    printf("\n%sEthernet:%s\n", COL(C_BOLD), RESET);
    printf("  Source MAC:       %s%s%s\n", COL(C_CYAN), src_mac, RESET);
    printf("  Destination MAC:  %s%s%s\n", COL(C_CYAN), dst_mac, RESET);
    printf("  EtherType:        %s0x%04x%s (%s)\n",
           COL(C_GRAY), pkt->ether_type, RESET,
           pkt->ether_type == ETHERTYPE_IPV4 ? "IPv4" :
           pkt->ether_type == ETHERTYPE_ARP  ? "ARP"  :
           pkt->ether_type == ETHERTYPE_IPV6 ? "IPv6" : "unknown");

    /* IP */
    printf("\n%sIPv4:%s\n", COL(C_BOLD), RESET);
    printf("  Source IP:        %s%s%s\n", COL(C_CYAN), src_ip, RESET);
    printf("  Destination IP:   %s%s%s\n", COL(C_CYAN), dst_ip, RESET);
    printf("  Protocol:         %s%s (%u)%s\n",
           COL(C_GREEN), proto_to_str(pkt->ip_protocol), pkt->ip_protocol, RESET);
    printf("  TTL:              %u\n", pkt->ttl);
    printf("  Total Length:     %u\n", pkt->ip_total_length);

    /* TCP / UDP */
    if (pkt->ip_protocol == IPPROTO_TCP_NUM) {
        tcp_flags_to_str(pkt->tcp_flags, flags_buf, sizeof(flags_buf));
        printf("\n%sTCP:%s\n", COL(C_BOLD), RESET);
        printf("  Source Port:      %s%u%s\n", COL(C_GREEN), pkt->src_port, RESET);
        printf("  Destination Port: %s%u%s\n", COL(C_GREEN), pkt->dst_port, RESET);
        printf("  Flags:            %s[%s]%s\n",
               COL(C_MAGENTA), flags_buf, RESET);
    } else if (pkt->ip_protocol == IPPROTO_UDP_NUM) {
        printf("\n%sUDP:%s\n", COL(C_BOLD), RESET);
        printf("  Source Port:      %s%u%s\n", COL(C_BLUE), pkt->src_port, RESET);
        printf("  Destination Port: %s%u%s\n", COL(C_BLUE), pkt->dst_port, RESET);
    }

    /* Payload */
    if (pkt->payload != NULL && pkt->payload_length > 0) {
        printf("\n%sPayload (%u bytes):%s\n",
               COL(C_BOLD), pkt->payload_length, RESET);
        hexdump(pkt->payload, pkt->payload_length, MAX_PAYLOAD_PREVIEW);
    } else {
        printf("\n%sNo payload%s\n", COL(C_GRAY), RESET);
    }

    printf("%s======================================================%s\n",
           COL(C_BOLD), RESET);
}
