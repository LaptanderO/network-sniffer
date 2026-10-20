#ifndef DISPLAY_H
#define DISPLAY_H

#include "packet.h"

/* Включить / выключить цветной вывод (1 = вкл, 0 = выкл) */
void display_set_color(int enabled);

/*
 * Краткий вывод одной строки (в стиле tcpdump).
 * Пример: [#0004] TCP  192.168.1.10:54321 -> 93.184.216.34:80  [SYN, ACK]  len=60
 */
void display_short(const struct packet *pkt);

/*
 * Полный вывод пакета (детально: Ethernet, IP, TCP/UDP, payload HEX-дамп).
 * Используется в интерактивном режиме (по нажатию клавиши).
 */
void display_full(const struct packet *pkt);

#endif /* DISPLAY_H */
