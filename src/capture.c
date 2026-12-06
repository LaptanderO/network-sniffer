#include "capture.h"

#include <arpa/inet.h>
#include <errno.h>
#include <net/if_arp.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static capture_t *g_cap_for_signal;

static void on_signal(int sig)
{
    (void)sig;
    if (g_cap_for_signal) atomic_store_explicit(&g_cap_for_signal->interrupted, 1, memory_order_relaxed);
}

void capture_install_signals(capture_t *c)
{
    g_cap_for_signal = c;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
}

void capture_init(capture_t *c)
{
    c->sock_fd = -1;
    c->promisc = 0;
    atomic_init(&c->interrupted, 0);
}

int capture_open(capture_t *c)
{
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) return -1;
    c->sock_fd = fd;
    return 0;
}

int capture_bind(capture_t *c, const char *iface)
{
    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    if (iface && iface[0]) {
        sll.sll_ifindex = (int)if_nametoindex(iface);
        if (sll.sll_ifindex == 0) { errno = ENODEV; return -1; }
    }
    return bind(c->sock_fd, (struct sockaddr *)&sll, sizeof(sll));
}

int capture_set_promisc(capture_t *c, const char *iface)
{
    if (!iface || !iface[0]) { errno = ENOTSUP; return -1; }   /* для всех интерфейсов не задаётся */
    struct packet_mreq mr;
    memset(&mr, 0, sizeof(mr));
    mr.mr_ifindex = (int)if_nametoindex(iface);
    mr.mr_type = PACKET_MR_PROMISC;
    if (mr.mr_ifindex == 0) { errno = ENODEV; return -1; }
    if (setsockopt(c->sock_fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr, sizeof(mr)) < 0) return -1;
    c->promisc = 1;
    return 0;
}

int capture_attach_filter(capture_t *c, const filter_t *f)
{
    if (!f->active) return 0;
    return setsockopt(c->sock_fd, SOL_SOCKET, SO_ATTACH_FILTER, &f->bpf_prog, sizeof(f->bpf_prog));
}

int capture_read(capture_t *c, packet_t *out, int timeout_ms)
{
    struct pollfd pfd = { .fd = c->sock_fd, .events = POLLIN };
    int pr = poll(&pfd, 1, timeout_ms);
    if (pr == 0) return CAP_READ_TIMEOUT;
    if (pr < 0) return errno == EINTR ? CAP_READ_TIMEOUT : CAP_READ_ERROR;
    if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) return CAP_READ_IFDOWN;

    static __thread uint8_t frame[65536];
    struct sockaddr_ll from;
    socklen_t from_len = sizeof(from);
    memset(&from, 0, sizeof(from));
    ssize_t n = recvfrom(c->sock_fd, frame, sizeof(frame), 0, (struct sockaddr *)&from, &from_len);
    if (n < 0) {
        if (errno == EINTR || errno == EAGAIN) return CAP_READ_TIMEOUT;
        if (errno == ENETDOWN || errno == ENXIO || errno == ENODEV) return CAP_READ_IFDOWN;
        return CAP_READ_ERROR;
    }
    /* на петлевом интерфейсе кадр приходит дважды: при отправке и при приёме */
    if (from.sll_hatype == ARPHRD_LOOPBACK && from.sll_pkttype == PACKET_OUTGOING)
        return CAP_READ_TIMEOUT;
    memset(out, 0, offsetof(packet_t, data));
    gettimeofday(&out->timestamp, NULL);
    out->orig_len = (uint32_t)n;
    out->caplen = (uint32_t)n;
    packet_truncate(out, MAX_PACKET_SIZE);                     /* А3: усечение с признаком */
    memcpy(out->data, frame, out->caplen);
    return CAP_READ_PACKET;
}

uint32_t capture_kernel_drops(const capture_t *c)
{
    struct tpacket_stats st;
    socklen_t len = sizeof(st);
    if (getsockopt(c->sock_fd, SOL_PACKET, PACKET_STATISTICS, &st, &len) < 0) return 0;
    return st.tp_drops;
}

void capture_close(capture_t *c)
{
    if (c->sock_fd >= 0) close(c->sock_fd);
    c->sock_fd = -1;
}
