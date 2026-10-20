#ifndef PACKET_H
#define PACKET_H

#include <stdint.h>
#include <stddef.h>
#include <sys/time.h>

/* =========================================================
 *  Константы
 * ========================================================= */

#define MAX_PACKET_SIZE     65536   /* макс. размер кадра       */
#define MAX_PAYLOAD_PREVIEW 256     /* сколько байт payload     */
                                    /* показывать в дампе       */

/* EtherType — типы протоколов поверх Ethernet */
#define ETHERTYPE_IPV4      0x0800
#define ETHERTYPE_ARP       0x0806
#define ETHERTYPE_IPV6      0x86DD

/* IP-протоколы */
#define IPPROTO_ICMP_NUM    1
#define IPPROTO_TCP_NUM     6
#define IPPROTO_UDP_NUM     17

/* Флаги TCP (битовая маска) */
#define TCP_FLAG_FIN        0x01
#define TCP_FLAG_SYN        0x02
#define TCP_FLAG_RST        0x04
#define TCP_FLAG_PSH        0x08
#define TCP_FLAG_ACK        0x10
#define TCP_FLAG_URG        0x20
#define TCP_FLAG_ECE        0x40
#define TCP_FLAG_CWR        0x80

/* =========================================================
 *  Сырые заголовки (как на проводе)
 *  __attribute__((packed)) — запрет выравнивания полей.
 *  Без него компилятор добавит "padding" и структура
 *  НЕ совпадёт с реальными байтами пакета.
 * ========================================================= */

/* Ethernet II — 14 байт */
struct eth_header {
    uint8_t  dst_mac[6];
    uint8_t  src_mac[6];
    uint16_t ether_type;    /* BIG-ENDIAN (network order) */
} __attribute__((packed));

/* IPv4 — обычно 20 байт (без options) */
struct ip_header {
    uint8_t  version_ihl;   /* 4 бита версии + 4 бита IHL */
    uint8_t  tos;
    uint16_t total_length;  /* BIG-ENDIAN */
    uint16_t id;            /* BIG-ENDIAN */
    uint16_t flags_frag;    /* 3 бита флагов + 13 бит offset */
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t checksum;
    uint32_t src_ip;        /* BIG-ENDIAN */
    uint32_t dst_ip;        /* BIG-ENDIAN */
} __attribute__((packed));

/* TCP — 20 байт (без options) */
struct tcp_header {
    uint16_t src_port;      /* BIG-ENDIAN */
    uint16_t dst_port;      /* BIG-ENDIAN */
    uint32_t seq;           /* BIG-ENDIAN */
    uint32_t ack;           /* BIG-ENDIAN */
    uint8_t  data_offset;   /* 4 бита offset + 4 бита reserved */
    uint8_t  flags;
    uint16_t window;        /* BIG-ENDIAN */
    uint16_t checksum;
    uint16_t urgent;
} __attribute__((packed));

/* UDP — 8 байт */
struct udp_header {
    uint16_t src_port;      /* BIG-ENDIAN */
    uint16_t dst_port;      /* BIG-ENDIAN */
    uint16_t length;        /* BIG-ENDIAN */
    uint16_t checksum;
} __attribute__((packed));

/* =========================================================
 *  Разобранный пакет (host byte order, удобно для вывода)
 * ========================================================= */

struct packet {
    /* --- метаданные --- */
    uint32_t       id;             /* порядковый номер (1, 2, 3, ...) */
    struct timeval timestamp;      /* время захвата */
    uint32_t       length;         /* полная длина кадра */

    /* --- Ethernet --- */
    uint8_t        src_mac[6];
    uint8_t        dst_mac[6];
    uint16_t       ether_type;     /* host byte order */

    /* --- IP (IPv4) --- */
    uint32_t       src_ip;         /* host byte order */
    uint32_t       dst_ip;         /* host byte order */
    uint8_t        ip_protocol;
    uint8_t        ttl;
    uint16_t       ip_total_length;

    /* --- TCP / UDP --- */
    uint16_t       src_port;       /* host byte order */
    uint16_t       dst_port;       /* host byte order */
    uint8_t        tcp_flags;      /* только для TCP */

    /* --- Payload --- */
    const uint8_t *payload;        /* указатель на начало данных */
    uint32_t       payload_length; /* длина данных */

    /* --- Сырые данные (полный дамп) --- */
    const uint8_t *raw_data;       /* указатель на исходный буфер */
    uint32_t       raw_length;
};

/* =========================================================
 *  Вспомогательные функции (реализуются в parser.c)
 * ========================================================= */

/* Преобразовать байты MAC в строку "aa:bb:cc:dd:ee:ff" */
void mac_to_str(const uint8_t mac[6], char *out, size_t outlen);

/* Преобразовать IP (uint32_t, host order) в строку "192.168.1.1" */
void ip_to_str(uint32_t ip, char *out, size_t outlen);

/* Получить имя TCP-флага по битовой маске (для вывода) */
const char *tcp_flags_to_str(uint8_t flags, char *buf, size_t buflen);

/* Получить имя протокола по номеру ("TCP", "UDP", "ICMP") */
const char *proto_to_str(uint8_t proto);

#endif /* PACKET_H */
