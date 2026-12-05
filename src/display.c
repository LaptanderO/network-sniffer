#include "display.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define PAYLOAD_PREVIEW 256

static int g_color;

#define C_RESET  (g_color ? "\033[0m"  : "")
#define C_GRAY   (g_color ? "\033[90m" : "")
#define C_GREEN  (g_color ? "\033[32m" : "")
#define C_CYAN   (g_color ? "\033[36m" : "")
#define C_PINK   (g_color ? "\033[35m" : "")
#define C_BOLD   (g_color ? "\033[1m"  : "")

void console_set_color(int on) { g_color = on; }

void console_init(console_t *c)
{
    memset(c, 0, sizeof(*c));
    c->next_number = 1;
    atomic_init(&c->available, 1);
    atomic_init(&c->paused, 0);
    pthread_mutex_init(&c->lock, NULL);
    g_color = isatty(STDOUT_FILENO);
}

void console_destroy(console_t *c) { pthread_mutex_destroy(&c->lock); }

uint32_t console_assign_number(console_t *c)
{
    pthread_mutex_lock(&c->lock);
    uint32_t n = c->next_number++;
    pthread_mutex_unlock(&c->lock);
    return n;
}

uint32_t console_last_number(console_t *c)
{
    pthread_mutex_lock(&c->lock);
    uint32_t n = c->next_number - 1;
    pthread_mutex_unlock(&c->lock);
    return n;
}

const char *mac_to_str(const uint8_t *m, char *buf, size_t n)
{
    snprintf(buf, n, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
    return buf;
}

const char *ip_to_str(uint32_t a, char *buf, size_t n)
{
    snprintf(buf, n, "%u.%u.%u.%u", a >> 24, (a >> 16) & 255, (a >> 8) & 255, a & 255);
    return buf;
}

const char *proto_to_str(uint8_t proto)
{
    switch (proto) {
    case IPPROTO_ICMP_N: return "ICMP";
    case IPPROTO_TCP_N:  return "TCP";
    case IPPROTO_UDP_N:  return "UDP";
    default:             return "IP";
    }
}

const char *app_proto_name(uint8_t app)
{
    static const char *names[APP_COUNT] = { "", "HTTP", "HTTPS", "DNS", "SSH", "FTP", "SMTP", "Telnet", "NTP", "DHCP" };
    return app < APP_COUNT ? names[app] : "";
}

const char *tcp_flags_to_str(uint8_t f, char *buf, size_t n)
{
    static const struct { uint8_t bit; const char *name; } t[] = {
        { TCP_FLAG_SYN, "SYN" }, { TCP_FLAG_FIN, "FIN" }, { TCP_FLAG_RST, "RST" },
        { TCP_FLAG_PSH, "PSH" }, { TCP_FLAG_ACK, "ACK" }, { TCP_FLAG_URG, "URG" } };
    size_t len = 0;
    buf[0] = '\0';
    for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
        if (f & t[i].bit) {
            int w = snprintf(buf + len, n - len, "%s%s", len ? ", " : "", t[i].name);
            if (w < 0 || (size_t)w >= n - len) break;
            len += (size_t)w;
        }
    }
    return buf;
}

static const char *ethertype_name(uint16_t t)
{
    switch (t) {
    case 0x0800: return "IPv4";
    case 0x0806: return "ARP";
    case 0x86DD: return "IPv6";
    case 0x8100: return "VLAN";
    default:     return "ETH";
    }
}

static void fmt_time(const struct timeval *tv, int with_date, char *buf, size_t n)
{
    struct tm tmv;
    time_t s = tv->tv_sec;
    localtime_r(&s, &tmv);
    size_t k = strftime(buf, n, with_date ? "%Y-%m-%d %H:%M:%S" : "%H:%M:%S", &tmv);
    snprintf(buf + k, n - k, ".%06ld", (long)tv->tv_usec);
}

static uint16_t src_port(const packet_t *p)
{ return p->ip.protocol == IPPROTO_TCP_N ? p->l4.tcp.src_port : p->l4.udp.src_port; }
static uint16_t dst_port(const packet_t *p)
{ return p->ip.protocol == IPPROTO_TCP_N ? p->l4.tcp.dst_port : p->l4.udp.dst_port; }

/* Краткая строка: отсутствующие поля заменяются прочерком, особенности отмечаются пометками */
size_t console_format_line(const packet_t *p, char *buf, size_t n)
{
    char ts[40], a[24], b[24], port_a[8], port_b[8], flags[96], marks[96] = "";
    size_t len = 0;
    fmt_time(&p->timestamp, 0, ts, sizeof(ts));
    const char *proto, *col = C_GREEN;
    if (p->layers & LAYER_IP) {
        proto = proto_to_str(p->ip.protocol);
        ip_to_str(p->ip.src_addr, a, sizeof(a));
        ip_to_str(p->ip.dst_addr, b, sizeof(b));
        if (p->layers & LAYER_L4) {
            snprintf(port_a, sizeof(port_a), "%u", src_port(p));
            snprintf(port_b, sizeof(port_b), "%u", dst_port(p));
        } else { strcpy(port_a, "-"); strcpy(port_b, "-"); }
    } else {
        proto = ethertype_name(p->eth.ether_type);
        mac_to_str(p->eth.src_mac, a, sizeof(a));
        mac_to_str(p->eth.dst_mac, b, sizeof(b));
        port_a[0] = port_b[0] = '\0';
    }
    flags[0] = '\0';
    if ((p->layers & LAYER_L4) && p->ip.protocol == IPPROTO_TCP_N) {
        char f[40];
        tcp_flags_to_str(p->l4.tcp.flags, f, sizeof(f));
        snprintf(flags, sizeof(flags), " %s[%s]%s", C_PINK, f, C_RESET);
    }
    if (p->flags & PKT_NOT_IPV4)   strncat(marks, " (not IPv4)", sizeof(marks) - strlen(marks) - 1);
    if (p->flags & PKT_FRAGMENT)   strncat(marks, " (fragment)", sizeof(marks) - strlen(marks) - 1);
    if (p->flags & PKT_FRAG_FIRST) strncat(marks, " (first fragment)", sizeof(marks) - strlen(marks) - 1);
    if (p->flags & PKT_TRUNCATED)  strncat(marks, " (truncated)", sizeof(marks) - strlen(marks) - 1);
    unsigned plen = (p->layers & LAYER_IP) ? p->ip.total_len : p->orig_len;

    if (p->layers & LAYER_IP)
        len = (size_t)snprintf(buf, n, "%s[#%u]%s %s%s%s %s%-5s%s %s%s:%s%s -> %s%s:%s%s%s%s len=%u\n",
                C_GRAY, p->number, C_RESET, C_GRAY, ts, C_RESET, col, proto, C_RESET,
                C_CYAN, a, port_a, C_RESET, C_CYAN, b, port_b, C_RESET, flags, marks, plen);
    else
        len = (size_t)snprintf(buf, n, "%s[#%u]%s %s%s%s %s%-5s%s %s%s -> %s%s%s%s len=%u\n",
                C_GRAY, p->number, C_RESET, C_GRAY, ts, C_RESET, col, proto, C_RESET,
                C_CYAN, a, b, C_RESET, flags, marks, plen);
    return len < n ? len : n - 1;
}

/* Полный блок: заголовки, признаки, шестнадцатеричный дамп и ASCII полезной нагрузки */
size_t console_format_block(const packet_t *p, char *buf, size_t n)
{
    size_t len = 0;
    char ts[48], a[24], b[24];
#define ADD(...) do { if (len < n) { int w_ = snprintf(buf + len, n - len, __VA_ARGS__); \
                      if (w_ > 0) len += (size_t)w_; } } while (0)
    fmt_time(&p->timestamp, 1, ts, sizeof(ts));
    ADD("\n%s==================== Packet #%u ====================%s\n", C_BOLD, p->number, C_RESET);
    ADD("  %sTime: %s  Total length: %u bytes", C_GRAY, ts, p->orig_len);
    if (p->flags & PKT_TRUNCATED) ADD(" (captured %u, truncated)", p->caplen);
    ADD("%s\n\nEthernet:\n", C_RESET);
    ADD("  Source MAC:       %s%s%s\n", C_CYAN, mac_to_str(p->eth.src_mac, a, sizeof(a)), C_RESET);
    ADD("  Destination MAC:  %s%s%s\n", C_CYAN, mac_to_str(p->eth.dst_mac, b, sizeof(b)), C_RESET);
    ADD("  EtherType:        %s0x%04x%s (%s)\n", C_GRAY, p->eth.ether_type, C_RESET, ethertype_name(p->eth.ether_type));
    if (p->flags & PKT_NOT_IPV4) ADD("  Note:             network protocol is not IPv4, higher layers are not parsed\n");

    if (p->layers & LAYER_IP) {
        ADD("\nIPv4:\n");
        ADD("  Source IP:        %s%s%s\n", C_CYAN, ip_to_str(p->ip.src_addr, a, sizeof(a)), C_RESET);
        ADD("  Destination IP:   %s%s%s\n", C_CYAN, ip_to_str(p->ip.dst_addr, b, sizeof(b)), C_RESET);
        ADD("  Protocol:         %s%s%s (%u)\n", C_GREEN, proto_to_str(p->ip.protocol), C_RESET, p->ip.protocol);
        ADD("  TTL:              %u\n", p->ip.ttl);
        ADD("  Total Length:     %u\n", p->ip.total_len);
        if (p->flags & PKT_FRAGMENT)
            ADD("  Fragment:         offset %u (no transport header)\n", (p->ip.flags_frag & 0x1FFF) * 8u);
        else if (p->flags & PKT_FRAG_FIRST)
            ADD("  Fragment:         first fragment, more fragments follow\n");
    }
    if (p->layers & LAYER_L4) {
        ADD("\n%s:\n", proto_to_str(p->ip.protocol));
        ADD("  Source Port:      %s%u%s\n", C_GREEN, src_port(p), C_RESET);
        ADD("  Destination Port: %s%u%s\n", C_GREEN, dst_port(p), C_RESET);
        if (p->ip.protocol == IPPROTO_TCP_N) {
            char f[40];
            ADD("  Flags:            %s[%s]%s\n", C_PINK, tcp_flags_to_str(p->l4.tcp.flags, f, sizeof(f)), C_RESET);
        } else {
            ADD("  Length:           %u\n", p->l4.udp.length);
        }
        if (p->app_proto != APP_NONE) ADD("  Application:      %s\n", app_proto_name(p->app_proto));
    } else if (p->flags & PKT_ICMP) {
        ADD("\nICMP:\n  Ports:            -\n");
    }
    if (p->payload_len > 0 && p->payload_off < p->caplen) {
        unsigned plen = p->payload_len;
        unsigned shown = plen < PAYLOAD_PREVIEW ? plen : PAYLOAD_PREVIEW;
        ADD("\nPayload (%u bytes):\n", plen);
        for (unsigned off = 0; off < shown; off += 16) {
            ADD("  %04x  ", off);
            for (unsigned i = 0; i < 16; i++) {
                if (off + i < shown) ADD("%02x ", p->data[p->payload_off + off + i]);
                else ADD("   ");
                if (i == 7) ADD(" ");
            }
            ADD(" ");
            for (unsigned i = 0; i < 16 && off + i < shown; i++) {
                uint8_t ch = p->data[p->payload_off + off + i];
                ADD("%c", (ch >= 32 && ch < 127) ? ch : '.');
            }
            ADD("\n");
        }
        if (plen > shown) ADD("  ... (%u more bytes)\n", plen - shown);
    }
    ADD("%s====================================================%s\n", C_BOLD, C_RESET);
#undef ADD
    return len < n ? len : n - 1;
}

int console_print(console_t *c, const char *text)
{
    int rc = 0;
    pthread_mutex_lock(&c->lock);
    if (!atomic_load_explicit(&c->available, memory_order_acquire)) {
        rc = -1;
    } else if (fputs(text, stdout) == EOF || fflush(stdout) == EOF) {
        atomic_store_explicit(&c->available, 0, memory_order_release);                           /* Е1: вывод отключается */
        rc = -1;
    }
    pthread_mutex_unlock(&c->lock);
    return rc;
}

void console_pause(console_t *c)  { atomic_store_explicit(&c->paused, 1, memory_order_release); }
void console_resume(console_t *c) { atomic_store_explicit(&c->paused, 0, memory_order_release); }

int console_prompt_number(console_t *c, uint32_t *number)
{
    char line[64];
    uint32_t last = console_last_number(c);
    if (last == 0) printf("Enter packet ID, or 0 to resume: ");
    else           printf("Enter packet ID (1-%u), or 0 to resume: ", last);
    fflush(stdout);
    if (!fgets(line, sizeof(line), stdin)) { *number = 0; return 0; }
    char *end;
    long v = strtol(line, &end, 10);
    while (*end == ' ' || *end == '\t') end++;
    if (end == line || (*end != '\n' && *end != '\0') || v < 0 || v > 0x7FFFFFFFL) return -1;
    *number = (uint32_t)v;
    return 1;
}
