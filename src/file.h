#ifndef FILE_H
#define FILE_H

#include <stdio.h>
#include <stdint.h>
#include "packet.h"

/* Инициализировать запись в файл (создает заголовок PCAP) */
FILE *pcap_open_write(const char *filename);

/* Записать один пакет в файл */
int pcap_write_packet(FILE *fp, const struct packet *pkt);

/* Закрыть файл */
void pcap_close(FILE *fp);

#endif /* FILE_H */
