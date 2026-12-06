#include "buffer.h"

#include <stdlib.h>
#include <string.h>

ring_buffer_t *buffer_create(uint32_t capacity)
{
    if (capacity == 0) return NULL;
    ring_buffer_t *rb = calloc(1, sizeof(*rb));
    if (!rb) return NULL;
    rb->slots = calloc(capacity, sizeof(packet_t));   /* страницы выделяются по мере использования */
    if (!rb->slots) { free(rb); return NULL; }
    rb->capacity = capacity;
    pthread_mutex_init(&rb->lock, NULL);
    pthread_cond_init(&rb->not_empty, NULL);
    return rb;
}

void buffer_destroy(ring_buffer_t *rb)
{
    if (!rb) return;
    pthread_cond_destroy(&rb->not_empty);
    pthread_mutex_destroy(&rb->lock);
    free(rb->slots);
    free(rb);
}

int buffer_add(ring_buffer_t *rb, const packet_t *p)
{
    int overwritten = 0;
    pthread_mutex_lock(&rb->lock);
    rb->slots[rb->head] = *p;
    rb->slots[rb->head].number = 0;                  /* новый пакет ещё не выводился */
    rb->head = (rb->head + 1) % rb->capacity;
    if (rb->count < rb->capacity) {
        rb->count++;
    } else {                                         /* заполнен: потерян самый старый непрочитанный */
        rb->tail = (rb->tail + 1) % rb->capacity;
        overwritten = 1;
    }
    pthread_cond_signal(&rb->not_empty);
    pthread_mutex_unlock(&rb->lock);
    return overwritten;
}

int buffer_extract(ring_buffer_t *rb, packet_t *out, uint32_t *slot)
{
    pthread_mutex_lock(&rb->lock);
    while (rb->count == 0 && !rb->closed)
        pthread_cond_wait(&rb->not_empty, &rb->lock);
    if (rb->count == 0) {                            /* закрыт и пуст */
        pthread_mutex_unlock(&rb->lock);
        return 0;
    }
    uint32_t idx = rb->tail;
    *out = rb->slots[idx];
    if (slot) *slot = idx;
    rb->tail = (rb->tail + 1) % rb->capacity;
    rb->count--;
    pthread_mutex_unlock(&rb->lock);
    return 1;
}

int buffer_is_full(ring_buffer_t *rb)
{
    pthread_mutex_lock(&rb->lock);
    int full = (rb->count == rb->capacity);
    pthread_mutex_unlock(&rb->lock);
    return full;
}

int buffer_set_number(ring_buffer_t *rb, uint32_t slot, const packet_t *orig, uint32_t number)
{
    int rc = -1;
    if (slot >= rb->capacity) return -1;
    pthread_mutex_lock(&rb->lock);
    packet_t *s = &rb->slots[slot];
    if (s->number == 0 && s->caplen == orig->caplen &&
        s->timestamp.tv_sec == orig->timestamp.tv_sec &&
        s->timestamp.tv_usec == orig->timestamp.tv_usec) {
        *s = *orig;                          /* в истории хранится разобранный пакет */
        s->number = number;
        rc = 0;
    }
    pthread_mutex_unlock(&rb->lock);
    return rc;
}

int buffer_find(ring_buffer_t *rb, uint32_t number, packet_t *out)
{
    int found = 0;
    if (number == 0) return 0;
    pthread_mutex_lock(&rb->lock);
    for (uint32_t i = 0; i < rb->capacity; i++) {
        if (rb->slots[i].number == number) {
            *out = rb->slots[i];
            found = 1;
            break;
        }
    }
    pthread_mutex_unlock(&rb->lock);
    return found;
}

void buffer_close(ring_buffer_t *rb)
{
    pthread_mutex_lock(&rb->lock);
    rb->closed = 1;
    pthread_cond_broadcast(&rb->not_empty);
    pthread_mutex_unlock(&rb->lock);
}
