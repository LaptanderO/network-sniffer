#define _GNU_SOURCE

#include "buffer.h"
#include <stdio.h>
#include <string.h>

void buffer_init(struct ring_buffer *rb)
{
    if (rb == NULL) return;
    memset(rb, 0, sizeof(struct ring_buffer));
    rb->next_id = 1; /* Пакеты нумеруются с 1 */
}

uint32_t buffer_add(struct ring_buffer *rb, const struct packet *pkt)
{
    if (rb == NULL || pkt == NULL) return 0;

    /* Берем текущий слот (по кругу) */
    struct buffer_slot *slot = &rb->slots[rb->head];

    /* 1. Копируем сырые данные */
    if (pkt->raw_length > MAX_PACKET_SIZE) {
        return 0; /* Слишком большой пакет (не должно случиться) */
    }
    memcpy(slot->data, pkt->raw_data, pkt->raw_length);

    /* 2. Копируем структуру пакета */
    slot->pkt = *pkt;
    slot->pkt.id = rb->next_id++; /* Присваиваем новый ID */

    /* 3. ВАЖНО: Пересчитываем указатели на данные внутри слота */
    /* Вычисляем смещение payload относительно начала raw_data */
    if (pkt->payload != NULL && pkt->raw_data != NULL) {
        ptrdiff_t offset = pkt->payload - pkt->raw_data;
        slot->pkt.payload = slot->data + offset;
    } else {
        slot->pkt.payload = NULL;
    }
    slot->pkt.raw_data = slot->data; /* Теперь raw_data указывает на копию */

    /* 4. Помечаем слот как валидный */
    slot->valid = 1;

    /* 5. Двигаем голову и счетчик */
    rb->head = (rb->head + 1) % RING_BUFFER_SIZE;
    if (rb->count < RING_BUFFER_SIZE) {
        rb->count++;
    }

    return slot->pkt.id;
}

struct packet *buffer_get(struct ring_buffer *rb, uint32_t id)
{
    if (rb == NULL || rb->count == 0) return NULL;

    /* Проверяем, не устарел ли пакет (вышел за пределы кольца) */
    uint32_t oldest_id = rb->next_id - rb->count;
    if (id < oldest_id || id >= rb->next_id) {
        return NULL; /* Такого пакета у нас уже нет */
    }

    /* Вычисляем индекс в массиве */
    /* (id - 1) - это абсолютный порядковый номер, берем остаток */
    int idx = (id - 1) % RING_BUFFER_SIZE;

    if (!rb->slots[idx].valid) return NULL;

    /* Возвращаем указатель на структуру в слоте */
    return &rb->slots[idx].pkt;
}

void buffer_free(struct ring_buffer *rb)
{
    if (rb == NULL) return;
    /*
     * Нам не нужно освобождать память для каждого слота,
     * так как массив фиксированного размера,
     * но полезно обнулить для порядка.
     */
    memset(rb, 0, sizeof(struct ring_buffer));
}
