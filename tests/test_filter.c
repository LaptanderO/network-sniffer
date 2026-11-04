#include "test.h"
#include "../src/filter.h"
#include "../src/packet.h"

int main(void) {
    printf("Running: test_filter\n");

    struct packet pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.ip_protocol = IPPROTO_TCP_NUM;
    pkt.src_port = 54321;
    pkt.dst_port = 80;

    struct filter_config cfg;

    /* 1. Без фильтров — пропускает */
    cfg.protocol = NULL;
    cfg.port = -1;
    ASSERT_EQ_INT(filter_match(&pkt, &cfg), 1, "no filter passes");

    /* 2. Фильтр TCP — пропускает */
    cfg.protocol = "tcp";
    ASSERT_EQ_INT(filter_match(&pkt, &cfg), 1, "tcp filter passes TCP");

    /* 3. Фильтр UDP — отбрасывает */
    cfg.protocol = "udp";
    ASSERT_EQ_INT(filter_match(&pkt, &cfg), 0, "udp filter rejects TCP");

    /* 4. Фильтр порта 80 — пропускает (dst) */
    cfg.protocol = NULL;
    cfg.port = 80;
    ASSERT_EQ_INT(filter_match(&pkt, &cfg), 1, "port 80 matches dst");

    /* 5. Фильтр порта 54321 — пропускает (src) */
    cfg.port = 54321;
    ASSERT_EQ_INT(filter_match(&pkt, &cfg), 1, "port 54321 matches src");

    /* 6. Фильтр порта 22 — отбрасывает */
    cfg.port = 22;
    ASSERT_EQ_INT(filter_match(&pkt, &cfg), 0, "port 22 rejects");

    /* 7. UDP-пакет с фильтром по порту */
    pkt.ip_protocol = IPPROTO_UDP_NUM;
    pkt.src_port = 53;
    pkt.dst_port = 12345;
    cfg.port = 53;
    ASSERT_EQ_INT(filter_match(&pkt, &cfg), 1, "UDP port 53 matches");

    /* 8. ICMP с фильтром по порту — отбрасывает */
    pkt.ip_protocol = IPPROTO_ICMP_NUM;
    cfg.port = 80;
    ASSERT_EQ_INT(filter_match(&pkt, &cfg), 0, "ICMP rejects port filter");

    TEST_SUMMARY();
}
