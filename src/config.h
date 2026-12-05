#ifndef CONFIG_H
#define CONFIG_H

/*
 * Параметры запуска
 * и общие счётчики программы.
 */

#include <stdint.h>

#define IFACE_NAME_MAX   16
#define PATH_MAX_LEN     256
#define MIN_BUFFER_SIZE  1000      /* ТЗ: размер буфера не менее 1000 пакетов */
#define DEFAULT_BUFFER_SIZE 1000
#define POLL_TIMEOUT_MS  100

/* Режим вывода */
#define OUT_SHORT       0
#define OUT_FULL        1
#define OUT_INTERACTIVE 2

typedef struct config {
    char     iface_name[IFACE_NAME_MAX];  /* "" — все интерфейсы (-i) */
    int      packet_limit;                /* -1 — без лимита (-c) */
    uint32_t buffer_size;                 /* размер кольцевого буфера */
    uint8_t  out_mode;                    /* OUT_SHORT / OUT_FULL / OUT_INTERACTIVE */
    char     write_file[PATH_MAX_LEN];    /* "" — запись не задана (-w) */
    char     filter_proto[8];             /* "", "tcp", "udp", "icmp" (-p) */
    uint16_t filter_port;                 /* 0 — условия нет (-P) */
    uint32_t filter_ip;                   /* 0 — условия нет, порядок хоста (--ip) */
    char     log_file[PATH_MAX_LEN];      /* "" — сообщения в stderr (-l) */
} config_t;

/* Счётчики классов Захватчик, Парсер, Фильтр, Консоль, Файл */
typedef struct stats {
    uint64_t captured;       /* Захватчик.захвачено */
    uint64_t lost;           /* Захватчик.потеряно (перезаписаны в Буфере) */
    uint64_t parsed;         /* Парсер.разобрано */
    uint64_t parse_errors;   /* Парсер.ошибок_разбора */
    uint64_t passed;         /* Фильтр.пропущено */
    uint64_t dropped;        /* Фильтр.отброшено */
    uint64_t printed;        /* Консоль.выведено */
    uint64_t written;        /* Файл.записано */
} stats_t;

#endif /* CONFIG_H */
