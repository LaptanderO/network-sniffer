#include "test.h"
#include "../src/parser.h"
#include <arpa/inet.h>

static void make_tcp_packet(packet_t *p)
{
    static const uint8_t raw[54] = {
        0x11,0x22,0x33,0x44,0x55,0x66, 0xaa,0xbb,0xcc,0xdd,0xee,0xff, 0x08,0x00,
        0x45,0x00,0x00,0x28, 0x00,0x01,0x00,0x00, 0x40,0x06,0x00,0x00,
        0xc0,0xa8,0x01,0x0a, 0x5d,0xb8,0xd8,0x22,
        0xd4,0x31,0x00,0x50, 0,0,0,0, 0,0,0,0, 0x50,0x02,0xff,0xff, 0,0,0,0
    };
    memset(p, 0, sizeof(*p));
    memcpy(p->data, raw, sizeof(raw));
    p->caplen = p->orig_len = sizeof(raw);
}

static void test_tcp(void)
{
    packet_t p;
    make_tcp_packet(&p);
    ASSERT_EQ_INT(parser_parse(&p), PARSE_OK, "valid TCP packet parses");
    ASSERT_TRUE((p.layers & (LAYER_ETH|LAYER_IP|LAYER_L4)) == (LAYER_ETH|LAYER_IP|LAYER_L4), "Ethernet/IP/TCP layers parsed");
    ASSERT_EQ_INT(p.ip.src_addr, 0xC0A8010A, "source IPv4 address converted to host order");
    ASSERT_EQ_INT(p.ip.dst_addr, 0x5DB8D822, "destination IPv4 address converted to host order");
    ASSERT_EQ_INT(p.ip.protocol, IPPROTO_TCP_N, "TCP protocol identified");
    ASSERT_EQ_INT(p.ip.ttl, 64, "TTL parsed");
    ASSERT_EQ_INT(p.l4.tcp.src_port, 54321, "source port converted");
    ASSERT_EQ_INT(p.l4.tcp.dst_port, 80, "destination port converted");
    ASSERT_TRUE((p.l4.tcp.flags & TCP_FLAG_SYN) != 0, "SYN flag set");
    ASSERT_TRUE((p.l4.tcp.flags & TCP_FLAG_ACK) == 0, "ACK flag not set");
    ASSERT_EQ_INT(p.payload_len, 0, "empty payload");
    ASSERT_EQ_INT(p.app_proto, APP_HTTP, "application protocol inferred from port 80");
}

static void test_short_and_malformed(void)
{
    packet_t p;
    memset(&p, 0, sizeof(p));
    p.caplen = 10;
    ASSERT_EQ_INT(parser_parse(&p), PARSE_ERR_ETH, "short Ethernet frame rejected");
    make_tcp_packet(&p);
    p.data[14] = 0x44; /* IPv4 with invalid IHL (16 bytes) */
    ASSERT_EQ_INT(parser_parse(&p), PARSE_ERR_IP, "invalid IPv4 header rejected");
}

static void test_bad_lengths(void)
{
    packet_t p;
    make_tcp_packet(&p);
    p.data[17] = 30; /* total_len меньше заголовков IP + TCP */
    ASSERT_EQ_INT(parser_parse(&p), PARSE_ERR_L4, "TCP header beyond IP length rejected");
    make_tcp_packet(&p);
    p.data[23] = 17; p.data[38] = 0x00; p.data[39] = 0x40; /* UDP length 64 > 20 */
    ASSERT_EQ_INT(parser_parse(&p), PARSE_ERR_L4, "UDP length beyond IP length rejected");
}

static void test_non_ipv4(void)
{
    packet_t p;
    memset(&p, 0, sizeof(p));
    p.caplen = p.orig_len = 14;
    p.data[12] = 0x08; p.data[13] = 0x06; /* ARP */
    ASSERT_EQ_INT(parser_parse(&p), PARSE_OK, "non-IPv4 frame retained");
    ASSERT_TRUE((p.flags & PKT_NOT_IPV4) != 0, "non-IPv4 flag set");
    ASSERT_TRUE((p.layers & LAYER_ETH) != 0, "Ethernet layer retained");
}

int main(void)
{
    printf("Running: test_parser\n");
    test_tcp();
    test_short_and_malformed();
    test_non_ipv4();
    test_bad_lengths();
    TEST_SUMMARY();
}
