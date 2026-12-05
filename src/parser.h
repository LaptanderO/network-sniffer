#ifndef PARSER_H
#define PARSER_H

/*
 * Парсер.
 * Разбирает заголовки Ethernet, IP, TCP/UDP, фиксирует особенности пакета
 * признаками, отбрасывает повреждённые пакеты (Е1–Е3).
 */

#include <stdint.h>
#include "packet.h"

#define PARSE_OK        0
#define PARSE_ERR_ETH  (-1)    /* пакет короче заголовка Ethernet (Е1) */
#define PARSE_ERR_IP   (-2)    /* повреждён заголовок IP (Е2) */
#define PARSE_ERR_L4   (-3)    /* повреждён заголовок TCP/UDP (Е3) */

/* проверить_длину(): 1 — в пакете не менее need байт, иначе 0 */
int  parser_check_length(const packet_t *p, uint32_t need);
/* разобрать_Ethernet() */
void parser_eth(packet_t *p);
/* разобрать_IP(): PARSE_OK или PARSE_ERR_IP; l4_off — смещение заголовка L4 */
int  parser_ip(packet_t *p, uint32_t *l4_off);
/* разобрать_TCP_UDP(): PARSE_OK или PARSE_ERR_L4 */
int  parser_l4(packet_t *p, uint32_t l4_off);
/* преобразовать_байты(): сетевой порядок -> порядок хоста */
void parser_to_host(packet_t *p);
/* определить_приложение(): по номерам портов */
void parser_detect_app(packet_t *p);

/* Полный разбор пакета. PARSE_OK или код ошибки PARSE_ERR_*. */
int  parser_parse(packet_t *p);

#endif /* PARSER_H */
