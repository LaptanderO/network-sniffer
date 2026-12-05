#include "filter.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int proto_number(const char *name)
{
    if (!strcmp(name, "tcp"))  return IPPROTO_TCP_N;
    if (!strcmp(name, "udp"))  return IPPROTO_UDP_N;
    if (!strcmp(name, "icmp")) return IPPROTO_ICMP_N;
    return -1;
}

int filter_check_conditions(const config_t *cfg, char *err, size_t errlen)
{
    if (cfg->filter_proto[0] && proto_number(cfg->filter_proto) < 0) {
        snprintf(err, errlen, "недопустимый протокол '%s' (допустимо: tcp, udp, icmp)", cfg->filter_proto);
        return -1;
    }
    if (cfg->filter_port && cfg->filter_proto[0] && !strcmp(cfg->filter_proto, "icmp")) {
        snprintf(err, errlen, "условие по порту неприменимо к протоколу icmp");
        return -1;
    }
    return 0;
}

int filter_match(const config_t *cfg, const packet_t *p)
{
    if (cfg->filter_proto[0]) {
        if (!(p->layers & LAYER_IP)) return 0;
        if (p->ip.protocol != proto_number(cfg->filter_proto)) return 0;
    }
    if (cfg->filter_ip) {
        if (!(p->layers & LAYER_IP)) return 0;
        if (p->ip.src_addr != cfg->filter_ip && p->ip.dst_addr != cfg->filter_ip) return 0;
    }
    if (cfg->filter_port) {
        if (!(p->layers & LAYER_L4)) return 0;     /* нет нужного поля — условие не выполнено (А2) */
        uint16_t sp, dp;
        if (p->ip.protocol == IPPROTO_TCP_N) { sp = p->l4.tcp.src_port; dp = p->l4.tcp.dst_port; }
        else                                  { sp = p->l4.udp.src_port; dp = p->l4.udp.dst_port; }
        if (sp != cfg->filter_port && dp != cfg->filter_port) return 0;
    }
    return 1;
}

/* ---- формирование правила BPF (кадры Ethernet, без libpcap) ---- */

#define REJ 0xFF            /* метка перехода на отклонение, заменяется при завершении */
#define MAX_INS 32

typedef struct { struct sock_filter ins[MAX_INS]; int n; } prog_t;

static void emit(prog_t *g, uint16_t code, uint8_t jt, uint8_t jf, uint32_t k)
{
    g->ins[g->n].code = code; g->ins[g->n].jt = jt; g->ins[g->n].jf = jf; g->ins[g->n].k = k;
    g->n++;
}

int filter_build_rule(filter_t *f, const config_t *cfg)
{
    memset(f, 0, sizeof(*f));
    char err[128];
    if (filter_check_conditions(cfg, err, sizeof(err)) != 0) return -1;
    if (!cfg->filter_proto[0] && !cfg->filter_port && !cfg->filter_ip) return 1;

    prog_t g; g.n = 0;
    emit(&g, BPF_LD | BPF_H | BPF_ABS, 0, 0, 12);                      /* ldh [12]: EtherType */
    emit(&g, BPF_JMP | BPF_JEQ | BPF_K, 0, REJ, ETHERTYPE_IPV4);       /* только IPv4 */
    int pn = cfg->filter_proto[0] ? proto_number(cfg->filter_proto) : -1;
    if (pn >= 0) {
        emit(&g, BPF_LD | BPF_B | BPF_ABS, 0, 0, 23);                  /* ldb [23]: protocol */
        emit(&g, BPF_JMP | BPF_JEQ | BPF_K, 0, REJ, (uint32_t)pn);
    }
    if (cfg->filter_ip) {
        emit(&g, BPF_LD | BPF_W | BPF_ABS, 0, 0, 26);                  /* адрес источника */
        emit(&g, BPF_JMP | BPF_JEQ | BPF_K, 2, 0, cfg->filter_ip);
        emit(&g, BPF_LD | BPF_W | BPF_ABS, 0, 0, 30);                  /* адрес назначения */
        emit(&g, BPF_JMP | BPF_JEQ | BPF_K, 0, REJ, cfg->filter_ip);
    }
    if (cfg->filter_port) {
        if (pn < 0) {                                                  /* только TCP или UDP */
            emit(&g, BPF_LD | BPF_B | BPF_ABS, 0, 0, 23);
            emit(&g, BPF_JMP | BPF_JEQ | BPF_K, 1, 0, IPPROTO_TCP_N);
            emit(&g, BPF_JMP | BPF_JEQ | BPF_K, 0, REJ, IPPROTO_UDP_N);
        }
        emit(&g, BPF_LD | BPF_H | BPF_ABS, 0, 0, 20);                  /* флаги и смещение фрагмента */
        emit(&g, BPF_JMP | BPF_JSET | BPF_K, REJ, 0, 0x1FFF);          /* непервый фрагмент: порта нет */
        emit(&g, BPF_LDX | BPF_B | BPF_MSH, 0, 0, 14);                 /* x = длина заголовка IP */
        emit(&g, BPF_LD | BPF_H | BPF_IND, 0, 0, 14);                  /* порт источника */
        emit(&g, BPF_JMP | BPF_JEQ | BPF_K, 2, 0, cfg->filter_port);
        emit(&g, BPF_LD | BPF_H | BPF_IND, 0, 0, 16);                  /* порт назначения */
        emit(&g, BPF_JMP | BPF_JEQ | BPF_K, 0, REJ, cfg->filter_port);
    }
    emit(&g, BPF_RET | BPF_K, 0, 0, 0xFFFF);                           /* принять */
    int rej = g.n;
    emit(&g, BPF_RET | BPF_K, 0, 0, 0);                                /* отклонить */

    for (int i = 0; i < g.n; i++) {
        if (g.ins[i].jt == REJ) g.ins[i].jt = (uint8_t)(rej - (i + 1));
        if (g.ins[i].jf == REJ) g.ins[i].jf = (uint8_t)(rej - (i + 1));
    }
    struct sock_filter *copy = malloc(sizeof(struct sock_filter) * g.n);
    if (!copy) return -1;
    memcpy(copy, g.ins, sizeof(struct sock_filter) * g.n);
    f->bpf_prog.len = (unsigned short)g.n;
    f->bpf_prog.filter = copy;
    f->active = 1;
    return 0;
}

void filter_free(filter_t *f)
{
    free(f->bpf_prog.filter);
    memset(f, 0, sizeof(*f));
}
