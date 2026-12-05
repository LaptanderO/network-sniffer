#ifndef PACKET_H
#define PACKET_H

/*
 * Структуры данных пакета.
 * Заголовки хранятся в порядке байт хоста: преобразование выполняет
 * операция Парсера «преобразовать_байты()» (parser_to_host).
 */

#include <stdint.h>
#include <sys/time.h>

#define MAX_PACKET_SIZE 2048          /* размер снимка пакета (snaplen), байт */

/* Признаки пакета (packet_t.flags) */
#define PKT_TRUNCATED   0x0001        /* усечён до MAX_PACKET_SIZE */
#define PKT_FRAGMENT    0x0002        /* непервый фрагмент IP (нет заголовка L4) */
#define PKT_FRAG_FIRST  0x0004        /* первый фрагмент IP (заголовок L4 есть) */
#define PKT_NOT_IPV4    0x0008        /* сетевой протокол не IPv4 (ARP, IPv6, ...) */
#define PKT_ICMP        0x0010        /* протокол ICMP */
#define PKT_OTHER_L4    0x0020        /* транспортный протокол не TCP/UDP/ICMP */

/* Какие заголовки разобраны (packet_t.layers) */
#define LAYER_ETH 0x01
#define LAYER_IP  0x02
#define LAYER_L4  0x04

/* Коды протоколов */
#define ETHERTYPE_IPV4 0x0800
#define IPPROTO_ICMP_N 1
#define IPPROTO_TCP_N  6
#define IPPROTO_UDP_N  17

/* Флаги TCP */
#define TCP_FLAG_FIN 0x01
#define TCP_FLAG_SYN 0x02
#define TCP_FLAG_RST 0x04
#define TCP_FLAG_PSH 0x08
#define TCP_FLAG_ACK 0x10
#define TCP_FLAG_URG 0x20

/* Протоколы прикладного уровня (packet_t.app_proto) */
enum app_proto { APP_NONE = 0, APP_HTTP, APP_HTTPS, APP_DNS, APP_SSH, APP_FTP,
                 APP_SMTP, APP_TELNET, APP_NTP, APP_DHCP, APP_COUNT };

typedef struct __attribute__((packed)) eth_hdr {
    uint8_t  dst_mac[6];
    uint8_t  src_mac[6];
    uint16_t ether_type;
} eth_hdr;                                           /* 14 байт */

typedef struct __attribute__((packed)) ip_hdr {
    uint8_t  version_ihl;
    uint8_t  tos;
    uint16_t total_len;
    uint16_t id;
    uint16_t flags_frag;                             /* флаги и смещение (13 бит) */
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t checksum;
    uint32_t src_addr;
    uint32_t dst_addr;
} ip_hdr;                                            /* 20 байт */

typedef struct __attribute__((packed)) tcp_hdr {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint32_t ack;
    uint8_t  data_off;                               /* старшие 4 бита — смещение данных */
    uint8_t  flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urg_ptr;
} tcp_hdr;                                           /* 20 байт */

typedef struct __attribute__((packed)) udp_hdr {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
    uint16_t checksum;
} udp_hdr;                                           /* 8 байт */

typedef union l4_hdr {
    tcp_hdr tcp;
    udp_hdr udp;
} l4_hdr;

typedef struct packet {
    uint32_t       number;        /* номер; присваивает Консоль (0 — не присвоен) */
    struct timeval timestamp;     /* время захвата */
    uint32_t       caplen;        /* сохранённая длина, 0 < caplen <= MAX_PACKET_SIZE */
    uint32_t       orig_len;      /* исходная длина (>= caplen) */
    uint16_t       flags;         /* признаки PKT_* */
    uint8_t        layers;        /* LAYER_* */
    uint8_t        app_proto;     /* enum app_proto */
    uint16_t       payload_off;   /* смещение полезной нагрузки в data */
    uint16_t       payload_len;   /* длина полезной нагрузки */
    eth_hdr        eth;
    ip_hdr         ip;
    l4_hdr         l4;
    uint8_t        data[MAX_PACKET_SIZE];   /* сырые данные */
} packet_t;

/* Операции класса «Пакет» (ЛР 5) */

/* усечь(): оставить не более max байт, запомнить исходную длину */
static inline void packet_truncate(packet_t *p, uint32_t max)
{
    if (p->orig_len == 0) p->orig_len = p->caplen;
    if (p->caplen > max) {
        p->caplen = max;
        p->flags |= PKT_TRUNCATED;
    }
}

/* установить_признак() */
static inline void packet_set_flag(packet_t *p, uint16_t flag)
{
    p->flags |= flag;
}

#endif /* PACKET_H */
