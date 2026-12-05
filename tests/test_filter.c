#include "test.h"
#include "../src/filter.h"

int main(void)
{
    printf("Running: test_filter\n");
    config_t cfg; packet_t p; char err[128];
    memset(&cfg, 0, sizeof(cfg)); memset(&p, 0, sizeof(p));
    p.layers = LAYER_ETH | LAYER_IP | LAYER_L4;
    p.ip.protocol = IPPROTO_TCP_N;
    p.ip.src_addr = 0xC0A8010A; p.ip.dst_addr = 0x5DB8D822;
    p.l4.tcp.src_port = 54321; p.l4.tcp.dst_port = 80;
    ASSERT_EQ_INT(filter_match(&cfg, &p), 1, "no filter passes packet");
    strcpy(cfg.filter_proto, "tcp");
    ASSERT_EQ_INT(filter_match(&cfg, &p), 1, "TCP filter passes TCP");
    strcpy(cfg.filter_proto, "udp");
    ASSERT_EQ_INT(filter_match(&cfg, &p), 0, "UDP filter rejects TCP");
    strcpy(cfg.filter_proto, "tcp"); cfg.filter_port = 80;
    ASSERT_EQ_INT(filter_match(&cfg, &p), 1, "destination port matches");
    cfg.filter_port = 22;
    ASSERT_EQ_INT(filter_match(&cfg, &p), 0, "unmatched port rejected");
    cfg.filter_port = 0; cfg.filter_ip = 0xC0A8010A;
    ASSERT_EQ_INT(filter_match(&cfg, &p), 1, "source IP matches");
    cfg.filter_ip = 0x01010101;
    ASSERT_EQ_INT(filter_match(&cfg, &p), 0, "unmatched IP rejected");
    strcpy(cfg.filter_proto, "icmp"); cfg.filter_port = 80;
    ASSERT_EQ_INT(filter_check_conditions(&cfg, err, sizeof(err)), -1, "ICMP with port filter rejected during validation");
    TEST_SUMMARY();
}
