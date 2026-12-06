/*
 * Анализатор сетевого трафика.
 *
 * Потоки: поток захвата (Захватчик -> Буфер), поток
 * обработки (Буфер -> Парсер -> Фильтр -> Консоль -> Файл) и главный поток,
 * принимающий команды администратора в интерактивном режиме.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "buffer.h"
#include "capture.h"
#include "config.h"
#include "display.h"
#include "file.h"
#include "filter.h"
#include "log.h"
#include "parser.h"
#include "terminal.h"

typedef struct app {
    config_t       cfg;
    stats_t        st;
    capture_t      cap;
    filter_t       flt;
    ring_buffer_t *rb;
    console_t      con;
    file_t         file;
    int            file_on;
    atomic_int     proc_done;
    atomic_int     fatal;
} app_t;

static app_t g_app;

/* ---------------- Конфигурация: разобрать_аргументы(), проверить_значения() ---------------- */

static void usage(FILE *out, const char *prog)
{
    fprintf(out,
        "Usage: %s [options]\n"
        "  -i IFACE   capture interface (default: all interfaces)\n"
        "  -c N       stop after capturing N packets (default: unlimited)\n"
        "  -w FILE    save captured packets to FILE in pcap format\n"
        "  -p PROTO   filter by protocol: tcp, udp or icmp\n"
        "  -P PORT    filter by TCP/UDP port (source or destination)\n"
        "  --ip ADDR  filter by IPv4 address (source or destination)\n"
        "  -v         full output mode (headers and payload)\n"
        "  -I         interactive mode: SPACE pauses, then enter a packet ID (q quits)\n"
        "  -b N       ring buffer size in packets (default %d, minimum %d)\n"
        "  -l FILE    write error and warning messages to FILE (default: stderr)\n"
        "  -h         show this help\n",
        prog, DEFAULT_BUFFER_SIZE, MIN_BUFFER_SIZE);
}

static int parse_long(const char *s, long lo, long hi, long *out)
{
    char *end;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno || end == s || *end != '\0' || v < lo || v > hi) return -1;
    *out = v;
    return 0;
}

/* 0 — успех, 1 — показана справка, -1 — ошибка в аргументах (сообщение в stderr) */
static int config_parse(config_t *c, int argc, char **argv)
{
    static const struct option longopts[] = {
        { "ip", required_argument, NULL, 1000 }, { "help", no_argument, NULL, 'h' }, { 0, 0, 0, 0 } };
    memset(c, 0, sizeof(*c));
    c->packet_limit = -1;
    c->buffer_size = DEFAULT_BUFFER_SIZE;
    c->out_mode = OUT_SHORT;
    int opt, interactive = 0, full = 0;
    long v;
    while ((opt = getopt_long(argc, argv, "i:c:w:p:P:vIb:l:h", longopts, NULL)) != -1) {
        switch (opt) {
        case 'i':
            if (strlen(optarg) >= IFACE_NAME_MAX) { fprintf(stderr, "-i: interface name is too long (max %d characters)\n", IFACE_NAME_MAX - 1); return -1; }
            snprintf(c->iface_name, sizeof(c->iface_name), "%s", optarg); break;
        case 'c':
            if (parse_long(optarg, 1, 2000000000L, &v)) { fprintf(stderr, "-c: a positive integer is required\n"); return -1; }
            c->packet_limit = (int)v; break;
        case 'w':
            if (strlen(optarg) >= PATH_MAX_LEN) { fprintf(stderr, "-w: path is too long\n"); return -1; }
            snprintf(c->write_file, sizeof(c->write_file), "%s", optarg); break;
        case 'l':
            if (strlen(optarg) >= PATH_MAX_LEN) { fprintf(stderr, "-l: path is too long\n"); return -1; }
            snprintf(c->log_file, sizeof(c->log_file), "%s", optarg); break;
        case 'p':
            if (strlen(optarg) >= sizeof(c->filter_proto)) { fprintf(stderr, "-p: unknown protocol '%s' (use tcp, udp or icmp)\n", optarg); return -1; }
            for (size_t i = 0; optarg[i]; i++) c->filter_proto[i] = (char)((optarg[i] >= 'A' && optarg[i] <= 'Z') ? optarg[i] + 32 : optarg[i]);
            break;
        case 'P':
            if (parse_long(optarg, 1, 65535, &v)) { fprintf(stderr, "-P: port must be an integer in the range 1-65535\n"); return -1; }
            c->filter_port = (uint16_t)v; break;
        case 1000: {
            struct in_addr ia;
            if (inet_pton(AF_INET, optarg, &ia) != 1) { fprintf(stderr, "--ip: '%s' is not a valid IPv4 address\n", optarg); return -1; }
            c->filter_ip = ntohl(ia.s_addr); break;
        }
        case 'v': full = 1; break;
        case 'I': interactive = 1; break;
        case 'b':
            if (parse_long(optarg, MIN_BUFFER_SIZE, 200000, &v)) { fprintf(stderr, "-b: buffer size must be in the range %d-200000 packets\n", MIN_BUFFER_SIZE); return -1; }
            c->buffer_size = (uint32_t)v; break;
        case 'h': return 1;
        default: return -1;
        }
    }
    if (optind < argc) { fprintf(stderr, "unexpected argument: %s\n", argv[optind]); return -1; }
    c->out_mode = interactive ? OUT_INTERACTIVE : (full ? OUT_FULL : OUT_SHORT);
    return 0;
}

static int config_validate(const config_t *c)
{
    char err[160];
    if (filter_check_conditions(c, err, sizeof(err)) != 0) {
        fprintf(stderr, "filter: %s\n", err);
        return -1;
    }
    return 0;
}

/* ---------------- Поток захвата ---------------- */

static void *capture_thread(void *arg)
{
    app_t *a = arg;
    packet_t pkt;
    int warned_full = 0;
    time_t last_check = time(NULL);
    while (!atomic_load_explicit(&a->cap.interrupted, memory_order_relaxed) && (a->cfg.packet_limit <= 0 || a->st.captured < (uint64_t)a->cfg.packet_limit)) {
        int rc = capture_read(&a->cap, &pkt, POLL_TIMEOUT_MS);
        if (rc == CAP_READ_PACKET) {
            a->st.captured++;
            if (buffer_add(a->rb, &pkt)) {                /* А4: Буфер заполнен */
                a->st.lost++;
                if (!warned_full) {
                    log_warning("ring buffer is full: the oldest unread packet was overwritten (use -b to enlarge the buffer)");
                    warned_full = 1;
                }
            }
        } else if (rc == CAP_READ_IFDOWN) {               /* Е5: интерфейс недоступен */
            log_warning("interface is down or unavailable, capture stopped");
            break;
        } else if (rc == CAP_READ_ERROR) {
            log_message("socket read error: %s", strerror(errno));
            break;
        }
        if (time(NULL) != last_check) {                    /* А5: потери в буфере ядра */
            last_check = time(NULL);
            uint32_t d = capture_kernel_drops(&a->cap);
            if (d) log_warning("the kernel dropped %u packets (socket buffer overflow)", d);
        }
    }
    uint32_t rest = capture_kernel_drops(&a->cap);
    if (rest) log_warning("the kernel dropped %u packets (socket buffer overflow)", rest);
    buffer_close(a->rb);                                  /* Парсер дочитает остаток Буфера */
    return NULL;
}

/* ---------------- Поток обработки ---------------- */

static void *process_thread(void *arg)
{
    app_t *a = arg;
    static char text[8192];
    packet_t pkt;
    uint32_t slot;
    while (buffer_extract(a->rb, &pkt, &slot)) {
        if (parser_parse(&pkt) != PARSE_OK) { a->st.parse_errors++; continue; }   /* Е1–Е3 */
        a->st.parsed++;
        if (!filter_match(&a->cfg, &pkt)) { a->st.dropped++; continue; }          /* второй уровень фильтрации */
        a->st.passed++;

        while (atomic_load_explicit(&a->con.paused, memory_order_acquire) && !atomic_load_explicit(&a->cap.interrupted, memory_order_relaxed)) usleep(20000);               /* ожидать возобновления */

        pkt.number = console_assign_number(&a->con);
        buffer_set_number(a->rb, slot, &pkt, pkt.number);

        if (atomic_load_explicit(&a->con.available, memory_order_acquire)) {
            if (a->cfg.out_mode == OUT_FULL) console_format_block(&pkt, text, sizeof(text));
            else                             console_format_line(&pkt, text, sizeof(text));
            if (console_print(&a->con, text) == 0) a->st.printed++;
            else log_warning("console output failed, output disabled");           /* Е1 */
        }
        if (a->file_on) {
            pcap_rec_header rh;
            file_make_record(&pkt, &rh);
            if (file_write_record(&a->file, &rh, pkt.data) == 0) {
                a->st.written++;
            } else {                                                              /* Е2 */
                log_warning("write to '%s' failed: %s; recording stopped", a->cfg.write_file, strerror(errno));
                file_close(&a->file);
                a->file_on = 0;
            }
        }
        if (!atomic_load_explicit(&a->con.available, memory_order_acquire) && !a->file_on) {            /* выводить и писать некуда */
            atomic_store_explicit(&a->fatal, 1, memory_order_relaxed);
            atomic_store_explicit(&a->cap.interrupted, 1, memory_order_relaxed);
            break;
        }
    }
    atomic_store_explicit(&a->proc_done, 1, memory_order_release);
    return NULL;
}

/* ---------------- Интерактивный режим (поток ввода команд) ---------------- */

static void interactive_dialog(app_t *a)
{
    char text[8192];
    console_pause(&a->con);
    term_restore();
    printf("\n=== PAUSED ===\n");
    for (;;) {
        uint32_t n = 0;
        int rc = console_prompt_number(&a->con, &n);
        if (rc == 0) break;                                       /* конец ввода: возобновить */
        if (rc < 0) { printf("Invalid input: enter a number.\n"); continue; }
        if (n == 0) break;
        packet_t found;
        if (buffer_find(a->rb, n, &found)) {
            console_format_block(&found, text, sizeof(text));
            console_print(&a->con, text);
            printf("Press Enter to resume...");
            fflush(stdout);
            int ch;
            while ((ch = getchar()) != '\n' && ch != EOF) {}
            break;
        }
        printf("Packet #%u is not available (not shown or already overwritten).\n", n);   /* Е2 */
    }
    console_resume(&a->con);
    term_raw_mode();
}

static void input_loop(app_t *a)
{
    while (!atomic_load_explicit(&a->proc_done, memory_order_acquire)) {
        int key = term_getkey(POLL_TIMEOUT_MS);
        if (key == ' ') interactive_dialog(a);
        else if (key == 'q' || key == 'Q') atomic_store_explicit(&a->cap.interrupted, 1, memory_order_relaxed);
        else if (key < 0) usleep(POLL_TIMEOUT_MS * 1000);
    }
}

/* ---------------- Запуск и завершение ---------------- */

static void shutdown_all(app_t *a)
{
    term_restore();
    if (a->file_on) {
        file_close(&a->file);
        a->file_on = 0;
        fprintf(stderr, "sniffer: saved %llu packets to %s\n", (unsigned long long)a->st.written, a->cfg.write_file);
    }
    capture_close(&a->cap);
    if (a->rb) buffer_destroy(a->rb);
    filter_free(&a->flt);
    console_destroy(&a->con);
    log_close();
}

int main(int argc, char **argv)
{
    app_t *a = &g_app;
    int rc = config_parse(&a->cfg, argc, argv);
    if (rc == 1) { usage(stdout, argv[0]); return 0; }
    if (rc < 0 || config_validate(&a->cfg) != 0) { usage(stderr, argv[0]); return 2; }

    if (log_init(a->cfg.log_file) != 0) {
        fprintf(stderr, "cannot open log file '%s': %s\n", a->cfg.log_file, strerror(errno));
        return 1;
    }
    console_init(&a->con);
    capture_init(&a->cap);
    signal(SIGPIPE, SIG_IGN);

    /* Подготовка до открытия сокета: правило фильтра и файл записи */
    if (filter_build_rule(&a->flt, &a->cfg) < 0) { log_message("cannot build the filter rule"); log_close(); return 2; }
    if (a->cfg.write_file[0]) {
        if (file_open(&a->file, a->cfg.write_file) != 0 || file_write_header(&a->file) != 0) {
            log_message("cannot create '%s': %s", a->cfg.write_file, strerror(errno));
            shutdown_all(a);
            return 1;
        }
        a->file_on = 1;
    }

    /* Захват: открыть сокет, привязать к интерфейсу, promiscuous, правило BPF, создать Буфер */
    if (capture_open(&a->cap) != 0) {
        if (errno == EPERM || errno == EACCES) log_message("root privileges or the CAP_NET_RAW capability are required");
        else log_message("cannot open the raw socket: %s", strerror(errno));
        shutdown_all(a);
        return 1;
    }
    if (capture_bind(&a->cap, a->cfg.iface_name) != 0) {
        if (errno == ENODEV) log_message("interface '%s' not found", a->cfg.iface_name);
        else log_message("cannot bind the socket: %s", strerror(errno));
        shutdown_all(a);
        return 1;
    }
    if (a->cfg.iface_name[0] && capture_set_promisc(&a->cap, a->cfg.iface_name) != 0)
        log_warning("promiscuous mode is unavailable (%s), only traffic addressed to this host will be captured", strerror(errno));
    if (capture_attach_filter(&a->cap, &a->flt) != 0) {
        log_message("cannot attach the BPF filter: %s", strerror(errno));
        shutdown_all(a);
        return 1;
    }
    a->rb = buffer_create(a->cfg.buffer_size);
    if (!a->rb) { log_message("cannot allocate the ring buffer"); shutdown_all(a); return 1; }

    if (a->cfg.out_mode == OUT_INTERACTIVE && term_raw_mode() != 0) {              /* А3 */
        log_warning("interactive mode requires a terminal; using short output");
        a->cfg.out_mode = OUT_SHORT;
    }
    capture_install_signals(&a->cap);

    fprintf(stderr, "sniffer: listening on %s%s [limit=%d, buffer=%u%s]\n",
            a->cfg.iface_name[0] ? "interface " : "ALL interfaces", a->cfg.iface_name,
            a->cfg.packet_limit, a->cfg.buffer_size, a->flt.active ? ", BPF filter attached" : "");
    if (a->cfg.out_mode == OUT_INTERACTIVE) fprintf(stderr, "sniffer: interactive mode: press SPACE to pause, q to quit\n");

    pthread_t th_cap, th_proc;
    int proc_started = 0, cap_started = 0;
    int thread_error = pthread_create(&th_proc, NULL, process_thread, a);
    if (thread_error == 0) proc_started = 1;
    if (thread_error == 0) {
        thread_error = pthread_create(&th_cap, NULL, capture_thread, a);
        if (thread_error == 0) cap_started = 1;
    }
    if (thread_error != 0) {
        log_message("cannot start worker thread: %s", strerror(thread_error));
        if (cap_started) {
            atomic_store_explicit(&a->cap.interrupted, 1, memory_order_relaxed);
            pthread_join(th_cap, NULL);
        } else {
            buffer_close(a->rb); /* разблокировать Парсер, если он уже запущен */
        }
        if (proc_started) pthread_join(th_proc, NULL);
        shutdown_all(a);
        return 1;
    }
    if (a->cfg.out_mode == OUT_INTERACTIVE) input_loop(a);
    pthread_join(th_cap, NULL);
    pthread_join(th_proc, NULL);                           /* Join: захват остановлен и Буфер обработан */

    stats_t *s = &a->st;
    fprintf(stderr, "sniffer: stopped. captured=%llu lost=%llu parsed=%llu parse_errors=%llu passed=%llu dropped=%llu printed=%llu written=%llu\n",
            (unsigned long long)s->captured, (unsigned long long)s->lost, (unsigned long long)s->parsed,
            (unsigned long long)s->parse_errors, (unsigned long long)s->passed, (unsigned long long)s->dropped,
            (unsigned long long)s->printed, (unsigned long long)s->written);
    int fatal = atomic_load_explicit(&a->fatal, memory_order_relaxed);
    shutdown_all(a);
    return fatal ? 1 : 0;
}
