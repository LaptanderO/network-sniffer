#ifndef FILTER_H
#define FILTER_H

#include "packet.h"

/* Структура настроек фильтра */
struct filter_config {
    const char *protocol; /* "tcp", "udp", "icmp" или NULL (все) */
    int         port;     /* -1 = любой порт, иначе конкретный номер */
};

/*
 * Проверить, проходит ли пакет через фильтр.
 * Возвращает 1, если пакет подходит (показывать),
 *            0, если пакет не подходит (пропустить).
 */
int filter_match(const struct packet *pkt, const struct filter_config *cfg);

#endif /* FILTER_H */
