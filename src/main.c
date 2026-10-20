#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <unistd.h>
#include <poll.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <getopt.h>
#include <strings.h>

#include "capture.h"
#include "parser.h"
#include "packet.h"
#include "display.h"
#include "buffer.h"
#include "terminal.h"
#include "filter.h"
#include "file.h"

/* =========================================================
 *  Глобальные переменные
 * ========================================================= */
static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

/* =========================================================
 *  Справка
 * ========================================================= */
static void print_usage(const char *prog)
{
    printf("Usage: %s [OPTIONS]\n", prog);
    printf("Options:\n");
    printf("  -i <iface>   Network interface (default: all)\n");
    printf("  -c <N>       Stop after capturing N matching packets\n");
    printf("  -w <file>    Write captured packets to PCAP file\n");
    printf("  -p <proto>   Filter by protocol (tcp, udp, icmp)\n");
    printf("  -P <port>    Filter by port (source or destination)\n");
    printf("  -h           Show this help\n");
}

/* =========================================================
 *  Интерактивный режим (меню)
 * ========================================================= */
static void interactive_mode(struct ring_buffer *rb)
{
    printf("\n\n=== PAUSED ===\n");
    printf("Enter packet ID (1-%u), or 0 to resume: ", rb->next_id - 1);
    fflush(stdout);

    char line[32];
    if (fgets(line, sizeof(line), stdin) == NULL) {
        return;
    }

    line[strcspn(line, "\r\n")] = '\0';

    if (line[0] == '\0' || strcmp(line, "0") == 0) {
        printf("Resuming...\n\n");
        return;
    }

    char *endptr;
    long id = strtol(line, &endptr, 10);
    if (*endptr != '\0' || id <= 0) {
        printf("Invalid input. Press Enter to resume.\n");
        getchar();
        return;
    }

    struct packet *pkt = buffer_get(rb, (uint32_t)id);
    if (pkt == NULL) {
        printf("Packet #%ld not found (overwritten or out of range).\n", id);
        printf("Press Enter to resume...");
        fflush(stdout);
        getchar();
        return;
    }

    display_full(pkt);

    printf("Press Enter to resume...");
    fflush(stdout);
    getchar();
}

/* =========================================================
 *  Главная функция
 * ========================================================= */
int main(int argc, char **argv)
{
    const char *iface = NULL;
    const char *write_file = NULL;
    int max_packets = 0; /* 0 = бесконечно */
    struct filter_config filter = { NULL, -1 };
    int opt;

    /* --- 1. Парсинг аргументов --- */
    while ((opt = getopt(argc, argv, "i:c:p:P:w:h")) != -1) {
        switch (opt) {
            case 'i': iface = optarg; break;
            case 'c':
                max_packets = atoi(optarg);
                if (max_packets < 0) max_packets = 0;
                break;
            case 'w': write_file = optarg; break;
            case 'p': filter.protocol = optarg; break;
            case 'P': filter.port = atoi(optarg); break;
            case 'h': print_usage(argv[0]); return 0;
            default:  print_usage(argv[0]); return 1;
        }
    }

    /* Проверка протокола */
    if (filter.protocol &&
        strcasecmp(filter.protocol, "tcp") != 0 &&
        strcasecmp(filter.protocol, "udp") != 0 &&
        strcasecmp(filter.protocol, "icmp") != 0)
    {
        fprintf(stderr, "Error: unknown protocol '%s'. Use tcp, udp, or icmp.\n", filter.protocol);
        return 1;
    }

    /* --- 2. Обработка сигналов --- */
    struct sigaction sa;
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT,  &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    /* --- 3. Инициализация захвата --- */
    int sock = capture_init(iface);
    if (sock < 0) return 1;

    /* --- 4. Инициализация буфера (в куче!) --- */
    struct ring_buffer *rb = malloc(sizeof(struct ring_buffer));
    if (!rb) {
        fprintf(stderr, "Failed to allocate ring buffer\n");
        capture_close(sock);
        return 1;
    }
    buffer_init(rb);

    /* --- 5. Открытие файла PCAP --- */
    FILE *pcap_fp = NULL;
    if (write_file) {
        pcap_fp = pcap_open_write(write_file);
        if (!pcap_fp) {
            fprintf(stderr, "Failed to open %s for writing\n", write_file);
            free(rb);
            capture_close(sock);
            return 1;
        }
    }

    /* --- 6. Настройка терминала --- */
    int is_tty = isatty(STDIN_FILENO);
    if (is_tty) {
        term_raw_mode();
    }

    /* --- 7. Информационное сообщение --- */
    printf("sniffer: listening on %s", iface ? iface : "ALL interfaces");
    if (filter.protocol) printf(" [proto=%s]", filter.protocol);
    if (filter.port >= 0) printf(" [port=%d]", filter.port);
    if (max_packets > 0) printf(" [max=%d]", max_packets);
    printf("\n");

    if (is_tty) {
        printf("Press SPACE to pause, ENTER to resume, Ctrl+C to stop.\n\n");
    } else {
        printf("Running in non-interactive mode (stdin is not a TTY).\n\n");
    }

    /* --- 8. Главный цикл --- */
    struct raw_frame frame;
    struct packet    pkt;
    uint32_t         shown_count = 0;

    struct pollfd fds[2];
    fds[0].fd = STDIN_FILENO;
    fds[0].events = POLLIN;
    fds[1].fd = sock;
    fds[1].events = POLLIN;

    while (!g_stop) {
        /* Ждем пакета или клавиши (100 мс) */
        int ret = poll(fds, 2, 100);
        if (ret < 0) {
            if (errno == EINTR) continue;
            perror("poll");
            break;
        }

        /* --- Клавиатура --- */
        if (is_tty && (fds[0].revents & POLLIN)) {
            int ch = term_getch();
            if (ch == ' ') {
                term_restore();
                interactive_mode(rb);
                term_raw_mode();
            } else if (ch == 3) { /* Ctrl+C */
                g_stop = 1;
            }
        }

        /* --- Сеть --- */
        if (fds[1].revents & POLLIN) {
            int n = capture_recv(sock, &frame);
            if (n < 0) continue;

            memset(&pkt, 0, sizeof(pkt));
            gettimeofday(&pkt.timestamp, NULL);

            if (parse_packet(frame.data, frame.length, &pkt) == 0) {
                if (!filter_match(&pkt, &filter)) continue;

                /* Лимит */
                if (max_packets > 0 && shown_count >= (uint32_t)max_packets) {
                    g_stop = 1;
                    break;
                }

                /* Запись в файл */
                if (pcap_fp) pcap_write_packet(pcap_fp, &pkt);

                /* Буфер и вывод */
                uint32_t id = buffer_add(rb, &pkt);
                struct packet *saved = buffer_get(rb, id);
                if (saved) {
                    display_short(saved);
                    shown_count++;
                }
            }
        }
    }

    /* --- 9. Финализация --- */
    if (is_tty) {
        term_restore();
    }

    printf("\nsniffer: stopped. total_captured=%u, displayed=%u\n",
           rb->next_id - 1, shown_count);

    if (pcap_fp) {
        pcap_close(pcap_fp);
        if (write_file) printf("Saved capture to %s\n", write_file);
    }

    buffer_free(rb);
    free(rb);
    capture_close(sock);

    return 0;
}
