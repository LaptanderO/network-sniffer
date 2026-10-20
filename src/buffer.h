#ifndef BUFFER_H
#define BUFFER_H

#include "packet.h"

#define RING_BUFFER_SIZE 1000 /* Сколько последних пакетов хранить */

/* Один слот в кольцевом буфере */
struct buffer_slot {
    struct packet pkt;                 /* Метаданные пакета */
    uint8_t       data[MAX_PACKET_SIZE]; /* Копия сырых байтов */
    int           valid;               /* 1 = слот заполнен, 0 = пуст */
};

/* Кольцевой буфер */
struct ring_buffer {
    struct buffer_slot slots[RING_BUFFER_SIZE];
    int                head;   /* Куда писать следующий */
    int                count;  /* Сколько всего валидных пакетов (до RING_BUFFER_SIZE) */
    uint32_t           next_id;/* Следующий порядковый номер пакета */
};

/* Инициализация */
void buffer_init(struct ring_buffer *rb);

/*
 * Добавить пакет.
 * Копирует данные из pkt->raw_data в слот.
 * Возвращает id добавленного пакета или 0 при ошибке.
 */
uint32_t buffer_add(struct ring_buffer *rb, const struct packet *pkt);

/*
 * Получить пакет по его порядковому номеру (id).
 * Возвращает структуру с корректными указателями или NULL.
 * ВНИМАНИЕ: указатель валиден до следующего вызова buffer_add().
 */
struct packet *buffer_get(struct ring_buffer *rb, uint32_t id);

/* Очистить буфер */
void buffer_free(struct ring_buffer *rb);

#endif /* BUFFER_H */
