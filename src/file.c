#include "file.h"

#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int file_open(file_t *f, const char *path)
{
    memset(f, 0, sizeof(*f));
    f->flush_period = 100;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    struct stat info;                       /* права уже существующего файла open() не меняет */
    if (fstat(fd, &info) != 0 || (S_ISREG(info.st_mode) && fchmod(fd, 0600) != 0)) { close(fd); return -1; }
    f->fp = fdopen(fd, "wb");
    if (!f->fp) { close(fd); return -1; }
    return 0;
}

int file_write_header(file_t *f)
{
    pcap_file_header h = { PCAP_MAGIC, PCAP_VERSION_MAJOR, PCAP_VERSION_MINOR, 0, 0,
                           MAX_PACKET_SIZE, PCAP_LINKTYPE_ETHERNET };
    if (fwrite(&h, sizeof(h), 1, f->fp) != 1) return -1;
    f->header_written = 1;
    return fflush(f->fp) == 0 ? 0 : -1;
}

void file_make_record(const packet_t *p, pcap_rec_header *rh)
{
    rh->ts_sec = (uint32_t)p->timestamp.tv_sec;
    rh->ts_usec = (uint32_t)p->timestamp.tv_usec;
    rh->incl_len = p->caplen;
    rh->orig_len = p->orig_len ? p->orig_len : p->caplen;
}

int file_write_record(file_t *f, const pcap_rec_header *rh, const uint8_t *data)
{
    if (fwrite(rh, sizeof(*rh), 1, f->fp) != 1) return -1;
    if (rh->incl_len && fwrite(data, 1, rh->incl_len, f->fp) != rh->incl_len) return -1;
    if (++f->since_flush >= f->flush_period) {
        f->since_flush = 0;
        if (fflush(f->fp) != 0) return -1;
    }
    return 0;
}

int file_flush(file_t *f)
{
    return f->fp ? fflush(f->fp) : 0;
}

int file_close(file_t *f)
{
    int rc = 0;
    if (f->fp) {
        if (fflush(f->fp) != 0) rc = -1;
        if (fclose(f->fp) != 0) rc = -1;
        f->fp = NULL;
    }
    return rc;
}
