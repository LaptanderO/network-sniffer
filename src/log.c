#include "log.h"

#include <pthread.h>
#include <stdarg.h>
#include <string.h>
#include <time.h>

static log_t g_log = { "", NULL };
static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;

int log_init(const char *path)
{
    pthread_mutex_lock(&g_log_lock);
    g_log.fp = stderr;
    g_log.path[0] = '\0';
    if (path && path[0]) {
        FILE *f = fopen(path, "a");
        if (!f) {
            pthread_mutex_unlock(&g_log_lock);
            return -1;
        }
        snprintf(g_log.path, sizeof(g_log.path), "%s", path);
        g_log.fp = f;
    }
    pthread_mutex_unlock(&g_log_lock);
    return 0;
}

void log_close(void)
{
    pthread_mutex_lock(&g_log_lock);
    if (g_log.fp && g_log.fp != stderr) fclose(g_log.fp);
    g_log.fp = stderr;
    g_log.path[0] = '\0';
    pthread_mutex_unlock(&g_log_lock);
}

static void log_write(const char *level, const char *fmt, va_list ap)
{
    char ts[32];
    time_t now = time(NULL);
    struct tm tmv;
    localtime_r(&now, &tmv);
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tmv);

    pthread_mutex_lock(&g_log_lock);
    FILE *out = g_log.fp ? g_log.fp : stderr;
    fprintf(out, "%s [%s] ", ts, level);
    vfprintf(out, fmt, ap);
    fputc('\n', out);
    fflush(out);
    pthread_mutex_unlock(&g_log_lock);
}

void log_message(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    log_write("ERROR", fmt, ap);
    va_end(ap);
}

void log_warning(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    log_write("WARN", fmt, ap);
    va_end(ap);
}
