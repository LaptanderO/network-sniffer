#ifndef FILE_H
#define FILE_H

/* Файл захвата: формат pcap. */

#include <stdint.h>
#include <stdio.h>
#include "packet.h"
#include "pcap_format.h"

typedef struct file {
    FILE    *fp;               /* дескриптор_файла */
    uint32_t flush_period;     /* период_сброса, записей */
    uint32_t since_flush;
    uint8_t  header_written;
} file_t;

/* открыть(): создать файл с правами 0600. 0 — успех, -1 — ошибка (errno) */
int  file_open(file_t *f, const char *path);
/* записать_заголовок() */
int  file_write_header(file_t *f);
/* сформировать_запись(): заголовок записи по пакету */
void file_make_record(const packet_t *p, pcap_rec_header *rh);
/* записать_запись(): 0 — успех, -1 — ошибка записи */
int  file_write_record(file_t *f, const pcap_rec_header *rh, const uint8_t *data);
/* сбросить_буфер() */
int  file_flush(file_t *f);
/* закрыть() */
int  file_close(file_t *f);

#endif /* FILE_H */
