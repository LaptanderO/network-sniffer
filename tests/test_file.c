#include "test.h"
#include "../src/file.h"
#include "../src/packet.h"
#include <sys/stat.h>

int main(void) {
    printf("Running: test_file\n");

    const char *filename = "/tmp/test_output.pcap";

    /* 1. Открытие файла */
    FILE *fp = pcap_open_write(filename);
    ASSERT_TRUE(fp != NULL, "open for write");

    fflush(fp);

    /* 2. Проверка Global Header (первые 24 байта) */
    struct stat st;
    stat(filename, &st);
    ASSERT_EQ_INT(st.st_size, 24, "file has 24-byte header");

    /* 3. Запись пакета */
    uint8_t data[64] = {0};
    struct packet pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.raw_data = data;
    pkt.raw_length = 64;
    pkt.timestamp.tv_sec = 1700000000;
    pkt.timestamp.tv_usec = 123456;

    int ret = pcap_write_packet(fp, &pkt);
    ASSERT_EQ_INT(ret, 0, "write packet OK");

    pcap_close(fp);

    /* 4. Проверка размера (24 + 16 + 64 = 104) */
    stat(filename, &st);
    ASSERT_EQ_INT(st.st_size, 104, "file size after 1 packet = 104");

    /* 5. Проверка магии через fread */
    fp = fopen(filename, "rb");
    ASSERT_TRUE(fp != NULL, "reopen");
    uint32_t magic = 0;
    size_t n = fread(&magic, 1, 4, fp);
    fclose(fp);
    ASSERT_EQ_INT(n, 4, "read magic");
    ASSERT_EQ_INT(magic, 0xa1b2c3d4, "magic correct");

    remove(filename);
    TEST_SUMMARY();
}
