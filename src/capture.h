#ifndef CAPTURE_H
#define CAPTURE_H

/*
 * Захватчик:
 * открытие raw-сокета, привязка к интерфейсу, режим promiscuous,
 * установка правила BPF, чтение пакетов, закрытие.
 */

#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include "filter.h"
#include "packet.h"

typedef struct capture {
    int                   sock_fd;        /* дескриптор_сокета, -1 — не открыт */
    uint8_t               promisc;        /* режим_promiscuous включён */
    atomic_int            interrupted;    /* прервано (Ctrl+C) */
} capture_t;

#define CAP_READ_PACKET   1
#define CAP_READ_TIMEOUT  0
#define CAP_READ_ERROR  (-1)
#define CAP_READ_IFDOWN (-2)

void capture_init(capture_t *c);

/* открыть_сокет(): 0 при успехе; -1 — нет прав (EPERM), прочие ошибки; errno сохраняется */
int  capture_open(capture_t *c);

/* привязать_к_интерфейсу(): iface "" — все интерфейсы. -1 — интерфейс не найден */
int  capture_bind(capture_t *c, const char *iface);

/* включить_promiscuous(): 0 — включён, -1 — отказ (предупреждение выводит вызывающий) */
int  capture_set_promisc(capture_t *c, const char *iface);

/* установить_правило_BPF(): 0 при успехе */
int  capture_attach_filter(capture_t *c, const filter_t *f);

/* считать_пакет(): ждёт до timeout_ms; CAP_READ_* */
int  capture_read(capture_t *c, packet_t *out, int timeout_ms);

/* Число пакетов, отброшенных ядром с прошлого вызова (PACKET_STATISTICS) */
uint32_t capture_kernel_drops(const capture_t *c);

/* закрыть_сокет() */
void capture_close(capture_t *c);

/* Обработчик Ctrl+C / SIGTERM: выставляет c->interrupted */
void capture_install_signals(capture_t *c);

#endif /* CAPTURE_H */
