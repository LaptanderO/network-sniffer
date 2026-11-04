#include "test.h"
#include "../src/parser.h"
#include "../src/packet.h"

static void test_parse_tcp(void) {
    printf("Running: test_parse_tcp\n");

    /* Сырой пакет: Ethernet (14) + IPv4 (20) + TCP (20) */
    uint8_t raw[54] = {
        /* Ethernet */
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, /* dst mac */
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, /* src mac */
        0x08, 0x00,                         /* ethertype = IPv4 */
        /* IPv4 */
        0x45, 0x00, 0x00, 0x3c,             /* ver=4, ihl=5, len=60 */
        0x00, 0x01, 0x00, 0x00,             /* id=1, flags=0 */
        0x40, 0x06, 0x00, 0x00,             /* ttl=64, proto=6(TCP) */
        0xc0, 0xa8, 0x01, 0x0a,             /* src=192.168.1.10 */
        0x5d, 0xb8, 0xd8, 0x22,             /* dst=93.184.216.34 */
        /* TCP */
        0xd4, 0x31, 0x00, 0x50,             /* src=54321, dst=80 */
        0x00, 0x00, 0x00, 0x00,             /* seq */
        0x00, 0x00, 0x00, 0x00,             /* ack */
        0x50, 0x02, 0xff, 0xff,             /* hdr_len=5, flags=SYN, win=65535 */
        0x00, 0x00, 0x00, 0x00              /* checksum, urgent */
    };

    struct packet pkt;
    memset(&pkt, 0, sizeof(pkt));

    int ret = parse_packet(raw, sizeof(raw), &pkt);

    ASSERT_EQ_INT(ret, 0, "parse_packet returns 0");
    ASSERT_EQ_INT(pkt.src_ip, 0xC0A8010A, "src_ip = 192.168.1.10");
    ASSERT_EQ_INT(pkt.dst_ip, 0x5DB8D822, "dst_ip = 93.184.216.34");
    ASSERT_EQ_INT(pkt.ip_protocol, 6, "proto = TCP");
    ASSERT_EQ_INT(pkt.ttl, 64, "ttl = 64");
    ASSERT_EQ_INT(pkt.src_port, 54321, "src_port = 54321");
    ASSERT_EQ_INT(pkt.dst_port, 80, "dst_port = 80");
    ASSERT_TRUE((pkt.tcp_flags & TCP_FLAG_SYN) != 0, "SYN flag set");
    ASSERT_TRUE((pkt.tcp_flags & TCP_FLAG_ACK) == 0, "ACK flag not set");
    ASSERT_EQ_INT(pkt.payload_length, 0, "no payload");
}

static void test_parse_short(void) {
    printf("Running: test_parse_short\n");
    uint8_t raw[10] = {0}; /* слишком короткий */
    struct packet pkt;
    int ret = parse_packet(raw, sizeof(raw), &pkt);
    ASSERT_EQ_INT(ret, -1, "short packet rejected");
}

int main(void) {
    test_parse_tcp();
    test_parse_short();
    TEST_SUMMARY();
}
