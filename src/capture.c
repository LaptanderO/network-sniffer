#define _GNU_SOURCE

#include "capture.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>

#include <sys/socket.h>
#include <sys/ioctl.h>

#include <net/if.h>
#include <net/ethernet.h>
#include <linux/if_packet.h>
#include <arpa/inet.h>

/* ---------------------------------------------------------------
 * Внутренняя функция: привязать сокет к конкретному интерфейсу.
 * --------------------------------------------------------------- */
static int bind_to_interface(int sock, const char *iface)
{
    unsigned int ifindex = if_nametoindex(iface);
    if (ifindex == 0) {
        fprintf(stderr, "capture: unknown interface '%s'\n", iface);
        return -1;
    }

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family   = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex  = (int)ifindex;

    if (bind(sock, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        fprintf(stderr, "capture: bind(%s): %s\n", iface, strerror(errno));
        return -1;
    }
    return 0;
}

/* ---------------------------------------------------------------
 * capture_init: открыть raw-сокет и (опционально) привязать к iface.
 * --------------------------------------------------------------- */
int capture_init(const char *iface)
{
    /* AF_PACKET + SOCK_RAW + ETH_P_ALL — ловим ВСЁ, что приходит. */
    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sock < 0) {
        fprintf(stderr, "capture: socket(AF_PACKET): %s\n", strerror(errno));
        return -1;
    }

    /* Увеличиваем буфер приёма, чтобы не терять пакеты при всплесках. */
    int rcvbuf = 4 * 1024 * 1024; /* 4 МиБ */
    if (setsockopt(sock, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)) < 0) {
        /* Не критично — просто предупреждение. */
        fprintf(stderr, "capture: warning: SO_RCVBUF: %s\n", strerror(errno));
    }

    /* Если указан интерфейс — привязываемся к нему. */
    if (iface != NULL) {
        if (bind_to_interface(sock, iface) < 0) {
            close(sock);
            return -1;
        }
    }

    return sock;
}

/* ---------------------------------------------------------------
 * capture_recv: прочитать один кадр.
 * --------------------------------------------------------------- */
int capture_recv(int sock, struct raw_frame *frame)
{
    if (frame == NULL) {
        errno = EINVAL;
        return -1;
    }

    struct sockaddr_ll sll;
    socklen_t sll_len = sizeof(sll);

    ssize_t n = recvfrom(sock,
                         frame->data,
                         CAPTURE_MAX_FRAME,
                         0,
                         (struct sockaddr *)&sll,
                         &sll_len);
    if (n < 0) {
        /* EINTR — прервали сигналом (Ctrl+C). Не ошибка. */
        if (errno == EINTR) {
            return -1;
        }
        fprintf(stderr, "capture: recvfrom: %s\n", strerror(errno));
        return -1;
    }

    frame->length  = (size_t)n;
    frame->ifindex = sll.sll_ifindex;
    return (int)n;
}

/* ---------------------------------------------------------------
 * capture_close: закрыть сокет.
 * --------------------------------------------------------------- */
void capture_close(int sock)
{
    if (sock >= 0) {
        close(sock);
    }
}
