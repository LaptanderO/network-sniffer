#define _GNU_SOURCE

#include "file.h"
#include <string.h>
#include <arpa/inet.h>

/* Константы формата PCAP */
#define PCAP_MAGIC          0xa1b2c3d4
#define PCAP_VERSION_MAJOR  2
#define PCAP_VERSION_MINOR  4
#define PCAP_SNAPLEN        65535
#define PCAP_NETWORK_ETHERNET 1

/* Структуры для записи в файл (Little-Endian на x86) */
struct pcap_global_header {
    uint32_t magic;
    uint16_t version_major;
    uint16_t version_minor;
    int32_t  thiszone;
    uint32_t sigfigs;
    uint32_t snaplen;
    uint32_t network;
} __attribute__((packed));

struct pcap_packet_header {
    uint32_t ts_sec;
    uint32_t ts_usec;
    uint32_t incl_len;  /* Сколько байт записано */
    uint32_t orig_len;  /* Полная длина пакета */
} __attribute__((packed));

FILE *pcap_open_write(const char *filename)
{
    FILE *fp = fopen(filename, "wb");
    if (!fp) {
        perror("fopen");
        return NULL;
    }

    struct pcap_global_header gh;
    gh.magic         = PCAP_MAGIC;
    gh.version_major = PCAP_VERSION_MAJOR;
    gh.version_minor = PCAP_VERSION_MINOR;
    gh.thiszone      = 0;
    gh.sigfigs       = 0;
    gh.snaplen       = PCAP_SNAPLEN;
    gh.network       = PCAP_NETWORK_ETHERNET;

    if (fwrite(&gh, sizeof(gh), 1, fp) != 1) {
        perror("fwrite global header");
        fclose(fp);
        return NULL;
    }

    return fp;
}

int pcap_write_packet(FILE *fp, const struct packet *pkt)
{
    if (!fp || !pkt || !pkt->raw_data) return -1;

    struct pcap_packet_header ph;
    ph.ts_sec   = (uint32_t)pkt->timestamp.tv_sec;
    ph.ts_usec  = (uint32_t)pkt->timestamp.tv_usec;
    ph.incl_len = pkt->raw_length;
    ph.orig_len = pkt->raw_length;

    if (fwrite(&ph, sizeof(ph), 1, fp) != 1) {
        return -1;
    }
    if (fwrite(pkt->raw_data, pkt->raw_length, 1, fp) != 1) {
        return -1;
    }

    /* Сбрасываем буфер, чтобы при падении программы данные не потерялись */
    fflush(fp);
    return 0;
}

void pcap_close(FILE *fp)
{
    if (fp) fclose(fp);
}
