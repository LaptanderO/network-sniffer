#ifndef FILTER_H
#define FILTER_H

/*
 * Фильтр. Двухуровневая фильтрация :
 * правило BPF устанавливается на сокет при захвате, а проверка разобранного
 * пакета (filter_match) повторяет те же условия.
 */

#include <stddef.h>
#include <stdint.h>
#include <linux/filter.h>
#include "config.h"
#include "packet.h"

typedef struct filter {
    struct sock_fprog bpf_prog;   /* правило_BPF */
    uint8_t           active;     /* правило сформировано и должно быть установлено */
} filter_t;

/* проверить_условия(): 0 — условия корректны, -1 — ошибка (текст в err) */
int  filter_check_conditions(const config_t *cfg, char *err, size_t errlen);

/* сформировать_правило(): 0 — правило сформировано, 1 — условий нет (правило не создаётся), -1 — ошибка */
int  filter_build_rule(filter_t *f, const config_t *cfg);

/* проверить_пакет(): 1 — разобранный пакет удовлетворяет условиям, 0 — нет */
int  filter_match(const config_t *cfg, const packet_t *p);

void filter_free(filter_t *f);

#endif /* FILTER_H */
