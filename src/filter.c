#define _GNU_SOURCE

#include "filter.h"
#include <string.h>
#include <ctype.h>
#include <strings.h> /* для strcasecmp */

int filter_match(const struct packet *pkt, const struct filter_config *cfg)
{
    if (pkt == NULL || cfg == NULL) return 1;

    /* --- 1. Фильтр по протоколу --- */
    if (cfg->protocol != NULL) {
        if (strcasecmp(cfg->protocol, "tcp") == 0) {
            if (pkt->ip_protocol != IPPROTO_TCP_NUM) return 0;
        } else if (strcasecmp(cfg->protocol, "udp") == 0) {
            if (pkt->ip_protocol != IPPROTO_UDP_NUM) return 0;
        } else if (strcasecmp(cfg->protocol, "icmp") == 0) {
            if (pkt->ip_protocol != IPPROTO_ICMP_NUM) return 0;
        } else {
            /* Неизвестный протокол в аргументах - игнорируем фильтр */
            /* (или можно возвращать 0 - на ваше усмотрение) */
        }
    }

    /* --- 2. Фильтр по порту --- */
    if (cfg->port >= 0) {
        /* Порты есть только у TCP и UDP. У ICMP их нет. */
        if (pkt->ip_protocol == IPPROTO_TCP_NUM ||
            pkt->ip_protocol == IPPROTO_UDP_NUM)
        {
            if (pkt->src_port != cfg->port && pkt->dst_port != cfg->port) {
                return 0; /* Порт не совпал ни с источником, ни с назначением */
            }
        } else {
            return 0; /* ICMP не имеет портов, отбрасываем */
        }
    }

    /* --- 3. Если дошли сюда - пакет прошел все проверки --- */
    return 1;
}
