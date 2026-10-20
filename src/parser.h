#ifndef PARSER_H
#define PARSER_H

#include <stdint.h>
#include "packet.h"

/*
 * Разобрать сырой кадр в struct packet.
 *   raw    — сырые байты кадра
 *   length — длина кадра
 *   pkt    — куда положить результат (поля id, timestamp заполняются снаружи)
 * Возвращает 0 при успехе, -1 если пакет не IPv4 или слишком короткий.
 */
int parse_packet(const uint8_t *raw, uint32_t length, struct packet *pkt);

/* Реализации утилит из packet.h */
void mac_to_str(const uint8_t mac[6], char *out, size_t outlen);
void ip_to_str(uint32_t ip, char *out, size_t outlen);
const char *tcp_flags_to_str(uint8_t flags, char *buf, size_t buflen);
const char *proto_to_str(uint8_t proto);

#endif /* PARSER_H */
