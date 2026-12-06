#include "test.h"
#include "../src/file.h"
#include <sys/stat.h>

int main(void)
{
    printf("Running: test_file\n");
    const char *path = "/tmp/test_output_sniffer.pcap";
    file_t f; packet_t p; pcap_rec_header rh;
    memset(&p, 0, sizeof(p));
    p.caplen = p.orig_len = 64;
    p.timestamp.tv_sec = 1700000000; p.timestamp.tv_usec = 123456;
    memset(p.data, 0x5A, p.caplen);
    FILE *old = fopen(path, "w");               /* файл уже существует с широкими правами */
    if (old) { fclose(old); chmod(path, 0644); }
    ASSERT_EQ_INT(file_open(&f, path), 0, "file opens");
    ASSERT_EQ_INT(file_write_header(&f), 0, "pcap global header written");
    file_make_record(&p, &rh);
    ASSERT_EQ_INT(file_write_record(&f, &rh, p.data), 0, "packet record written");
    ASSERT_EQ_INT(file_close(&f), 0, "file closes");
    struct stat st;
    ASSERT_EQ_INT(stat(path, &st), 0, "file exists");
    ASSERT_EQ_INT(st.st_size, 24 + 16 + 64, "pcap file has expected size");
    ASSERT_EQ_INT(st.st_mode & 0777, 0600, "file permissions are restricted to owner");
    FILE *fp = fopen(path, "rb");
    ASSERT_TRUE(fp != NULL, "file can be reopened");
    if (fp) {
        uint32_t magic = 0;
        ASSERT_EQ_INT(fread(&magic, 1, sizeof(magic), fp), sizeof(magic), "magic read");
        ASSERT_EQ_INT(magic, PCAP_MAGIC, "pcap magic matches host-endian format");
        fclose(fp);
    }
    remove(path);
    TEST_SUMMARY();
}
