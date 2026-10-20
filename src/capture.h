#ifndef CAPTURE_H
#define CAPTURE_H

#include <stddef.h>
#include <stdint.h>

/*
 * Максимальный размер кадра (Ethernet Jumbo Frame).
 * 65536 — безопасный верхний предел для любого Ethernet-кадра.
 */
#define CAPTURE_MAX_FRAME 65536

/*
 * Структура описания захваченного кадра.
 * Содержит сырые байты и метаданные (время, длина).
 * Парсинг в этой структуре НЕ производится — только захват.
 */
struct raw_frame {
    uint8_t  data[CAPTURE_MAX_FRAME]; /* сырые байты кадра */
    size_t   length;                  /* реальная длина кадра */
    uint32_t ifindex;                 /* индекс интерфейса (sll_ifindex) */
};

/*
 * Инициализация захвата.
 *   iface — имя интерфейса ("eth0") или NULL (все интерфейсы).
 * Возвращает файловый дескриптор сокета или -1 при ошибке.
 */
int capture_init(const char *iface);

/*
 * Получить один кадр (блокирующий вызов).
 *   sock    — дескриптор из capture_init()
 *   frame   — куда положить кадр
 * Возвращает длину кадра (> 0) или -1 при ошибке/сигнале.
 */
int capture_recv(int sock, struct raw_frame *frame);

/*
 * Закрыть сокет захвата.
 */
void capture_close(int sock);

#endif /* CAPTURE_H */
