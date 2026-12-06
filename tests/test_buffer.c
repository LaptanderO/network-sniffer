#include "test.h"
#include "../src/buffer.h"

int main(void)
{
    printf("Running: test_buffer\n");
    ring_buffer_t *rb = buffer_create(3);
    ASSERT_TRUE(rb != NULL, "buffer created");
    if (!rb) return 1;

    packet_t p, out;
    uint32_t slot = 0;
    memset(&p, 0, sizeof(p));
    p.caplen = p.orig_len = 1;
    p.data[0] = 0xA1; p.timestamp.tv_sec = 1;
    ASSERT_EQ_INT(buffer_add(rb, &p), 0, "first packet added");
    p.data[0] = 0xA2; p.timestamp.tv_sec = 2;
    ASSERT_EQ_INT(buffer_add(rb, &p), 0, "second packet added");
    ASSERT_TRUE(buffer_is_full(rb) == 0, "buffer not full at two of three");
    ASSERT_EQ_INT(buffer_extract(rb, &out, &slot), 1, "packet extracted");
    ASSERT_EQ_INT(out.data[0], 0xA1, "first packet data preserved");
    out.layers = LAYER_IP;                       /* поля, заполняемые парсером */
    ASSERT_EQ_INT(buffer_set_number(rb, slot, &out, 1), 0, "packet number stored");
    ASSERT_EQ_INT(buffer_find(rb, 1, &out), 1, "packet found by number");
    ASSERT_EQ_INT(out.data[0], 0xA1, "found packet data preserved");
    ASSERT_EQ_INT(out.layers, LAYER_IP, "parsed fields kept in history");

    p.data[0] = 0xA3; p.timestamp.tv_sec = 3; buffer_add(rb, &p);
    p.data[0] = 0xA4; p.timestamp.tv_sec = 4; buffer_add(rb, &p);
    ASSERT_EQ_INT(buffer_add(rb, &p), 1, "full buffer overwrites oldest unread packet");
    ASSERT_TRUE(buffer_is_full(rb), "buffer remains full after overwrite");
    ASSERT_EQ_INT(buffer_find(rb, 1, &out), 0, "history entry disappears when its slot is overwritten");
    buffer_close(rb);
    while (buffer_extract(rb, &out, NULL)) {}
    ASSERT_EQ_INT(buffer_extract(rb, &out, NULL), 0, "closed and empty buffer terminates extraction");
    buffer_destroy(rb);
    TEST_SUMMARY();
}
