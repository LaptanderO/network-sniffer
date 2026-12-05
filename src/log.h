#ifndef LOG_H
#define LOG_H

/* Лог-файл: сообщения в файл или stderr. */

#include <stdio.h>

typedef struct log {
    char  path[256];     /* "" — stderr */
    FILE *fp;
} log_t;

/* Открыть приёмник сообщений; path == NULL или "" — stderr. 0 при успехе, -1 при ошибке. */
int  log_init(const char *path);
void log_close(void);

/* записать_сообщение(): сообщение об ошибке */
void log_message(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
/* записать_предупреждение(): предупреждение */
void log_warning(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#endif /* LOG_H */
