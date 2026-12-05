#ifndef BUFFER_H
#define BUFFER_H

/*
 * Кольцевой буфер пакетов.
 * Очередь между потоком захвата (производитель) и потоком обработки
 * (потребитель). Прочитанные пакеты остаются в слотах до перезаписи и
 * служат историей для поиска по номеру в интерактивном режиме.
 */

#include <pthread.h>
#include <stdint.h>
#include "packet.h"

typedef struct ring_buffer {
    packet_t       *slots;       /* массив capacity пакетов */
    uint32_t        capacity;    /* размер, >= 1000 */
    uint32_t        head;        /* индекс_записи */
    uint32_t        tail;        /* индекс_чтения */
    uint32_t        count;       /* число непрочитанных пакетов */
    uint8_t         closed;      /* захват завершён */
    pthread_mutex_t lock;        /* взаимное исключение потоков */
    pthread_cond_t  not_empty;   /* ожидание потребителя при пустом буфере */
} ring_buffer_t;

/* Создать буфер (создаёт Захватчик). NULL при ошибке. */
ring_buffer_t *buffer_create(uint32_t capacity);
void buffer_destroy(ring_buffer_t *rb);

/* добавить_пакет(): 0 — добавлен, 1 — буфер был заполнен, перезаписан самый старый непрочитанный */
int buffer_add(ring_buffer_t *rb, const packet_t *p);

/* извлечь_пакет(): блокируется, пока буфер пуст и не закрыт.
 * 1 — пакет скопирован в out (slot — индекс слота), 0 — буфер закрыт и пуст. */
int buffer_extract(ring_buffer_t *rb, packet_t *out, uint32_t *slot);

/* проверить_заполненность(): 1 — заполнен */
int buffer_is_full(ring_buffer_t *rb);

/* запомнить номер выведенного пакета в слоте (для поиска). 0 — успешно, -1 — слот уже перезаписан */
int buffer_set_number(ring_buffer_t *rb, uint32_t slot, const packet_t *orig, uint32_t number);

/* найти_пакет(): 1 — найден и скопирован в out, 0 — нет (не выводился или вытеснен) */
int buffer_find(ring_buffer_t *rb, uint32_t number, packet_t *out);

/* Захват завершён: разбудить потребителя */
void buffer_close(ring_buffer_t *rb);

#endif /* BUFFER_H */
