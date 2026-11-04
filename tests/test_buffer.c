#include "test.h"
#include "../src/buffer.h"
#include "../src/packet.h"

static void make_dummy_packet(struct packet *pkt, uint8_t *storage, uint8_t marker) {
    memset(pkt, 0, sizeof(*pkt));
    memset(storage, marker, 100);
    pkt->raw_data = storage;
    pkt->raw_length = 100;
    pkt->payload = storage + 54; /* эмулируем payload после Ethernet+IP */
    pkt->payload_length = 46;
}

int main(void) {
    printf("Running: test_buffer\n");

    struct ring_buffer *rb = malloc(sizeof(struct ring_buffer));
    buffer_init(rb);

    uint8_t storage[100];
    struct packet pkt;

    /* Добавляем 3 пакета */
    for (int i = 0; i < 3; i++) {
        make_dummy_packet(&pkt, storage, (uint8_t)(0xA0 + i));
        uint32_t id = buffer_add(rb, &pkt);
        ASSERT_EQ_INT(id, i + 1, "assigned id");
    }

    /* Проверяем, что данные скопировались (storage перезапишется дальше, но копия в буфере — нет) */
    memset(storage, 0xFF, 100); /* затираем оригинал */

    struct packet *p1 = buffer_get(rb, 1);
    ASSERT_TRUE(p1 != NULL, "packet #1 exists");
    ASSERT_EQ_INT(p1->raw_data[0], 0xA0, "packet #1 data intact");
    ASSERT_EQ_INT(p1->payload[0], 0xA0, "packet #1 payload intact"); /* проверка пересчёта указателя */

    struct packet *p3 = buffer_get(rb, 3);
    ASSERT_TRUE(p3 != NULL, "packet #3 exists");
    ASSERT_EQ_INT(p3->raw_data[0], 0xA2, "packet #3 data intact");

    /* Запрос несуществующего */
    ASSERT_TRUE(buffer_get(rb, 0) == NULL, "id 0 returns NULL");
    ASSERT_TRUE(buffer_get(rb, 100) == NULL, "future id returns NULL");

    /* Переполнение буфера (RING_BUFFER_SIZE = 1000) */
    for (int i = 0; i < RING_BUFFER_SIZE; i++) {
        make_dummy_packet(&pkt, storage, (uint8_t)i);
        buffer_add(rb, &pkt);
    }

    /* Теперь пакеты 1-3 затёрты, минимальный ID = 4 */
    ASSERT_TRUE(buffer_get(rb, 1) == NULL, "packet #1 overwritten");
    ASSERT_TRUE(buffer_get(rb, 4) != NULL, "packet #4 still exists");

    buffer_free(rb);
    free(rb);
    TEST_SUMMARY();
}
