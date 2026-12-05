#ifndef PCAP_FORMAT_H
#define PCAP_FORMAT_H


#include <stdint.h>

#define PCAP_MAGIC        0xA1B2C3D4u
#define PCAP_VERSION_MAJOR 2
#define PCAP_VERSION_MINOR 4
#define PCAP_LINKTYPE_ETHERNET 1

typedef struct __attribute__((packed)) pcap_file_header {
    uint32_t magic;
    uint16_t version_major;
    uint16_t version_minor;
    int32_t  thiszone;
    uint32_t sigfigs;
    uint32_t snaplen;
    uint32_t network;
} pcap_file_header;                       /* 24 байта */

typedef struct __attribute__((packed)) pcap_rec_header {
    uint32_t ts_sec;
    uint32_t ts_usec;
    uint32_t incl_len;
    uint32_t orig_len;
} pcap_rec_header;                        /* 16 байт */

#endif /* PCAP_FORMAT_H */
