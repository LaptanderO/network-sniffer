#ifndef DISPLAY_H
#define DISPLAY_H

/*
 * Консоль: вывод информации о пакетах
 * в кратком и полном режимах, пауза и возобновление вывода в интерактивном режиме.
 */

#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include "packet.h"

typedef struct console {
    uint32_t        next_number;        /* следующий_номер */
    atomic_uchar    paused;            /* вывод_приостановлен */
    atomic_uchar    available;          /* вывод_доступен */
    pthread_mutex_t lock;
} console_t;

void console_init(console_t *c);
void console_destroy(console_t *c);
void console_set_color(int on);

/* присвоить_номер(): последовательные уникальные номера, начиная с 1 */
uint32_t console_assign_number(console_t *c);
uint32_t console_last_number(console_t *c);

/* сформировать_строку(): краткий режим; возвращает длину текста */
size_t console_format_line(const packet_t *p, char *buf, size_t n);
/* сформировать_блок_HEX_ASCII(): полный режим */
size_t console_format_block(const packet_t *p, char *buf, size_t n);

/* вывести_текст(): 0 — успех, -1 — ошибка вывода (вывод отключается, поток Е1) */
int console_print(console_t *c, const char *text);

/* приостановить_вывод() / возобновить_вывод() */
void console_pause(console_t *c);
void console_resume(console_t *c);

/* запросить_номер_пакета(): 1 — введён номер (0 — возобновить), -1 — некорректный ввод, 0 — конец ввода.
 * Результат в *number. */
int console_prompt_number(console_t *c, uint32_t *number);

/* Вспомогательные функции форматирования */
const char *mac_to_str(const uint8_t *mac, char *buf, size_t n);
const char *ip_to_str(uint32_t addr_host, char *buf, size_t n);
const char *proto_to_str(uint8_t proto);
const char *app_proto_name(uint8_t app);
const char *tcp_flags_to_str(uint8_t flags, char *buf, size_t n);

#endif /* DISPLAY_H */
