#include "terminal.h"

#include <poll.h>
#include <termios.h>
#include <unistd.h>

static struct termios g_saved;
static int g_raw;

int term_raw_mode(void)
{
    if (!isatty(STDIN_FILENO)) return -1;
    if (g_raw) return 0;
    if (tcgetattr(STDIN_FILENO, &g_saved) < 0) return -1;
    struct termios t = g_saved;
    t.c_lflag &= ~(tcflag_t)(ICANON | ECHO);     /* ISIG сохраняется: Ctrl+C работает */
    t.c_cc[VMIN] = 1;
    t.c_cc[VTIME] = 0;
    if (tcsetattr(STDIN_FILENO, TCSANOW, &t) < 0) return -1;
    g_raw = 1;
    return 0;
}

void term_restore(void)
{
    if (g_raw) {
        tcsetattr(STDIN_FILENO, TCSANOW, &g_saved);
        g_raw = 0;
    }
}

int term_getkey(int timeout_ms)
{
    struct pollfd pfd = { .fd = STDIN_FILENO, .events = POLLIN };
    int pr = poll(&pfd, 1, timeout_ms);
    if (pr <= 0) return 0;
    unsigned char ch;
    ssize_t n = read(STDIN_FILENO, &ch, 1);
    if (n == 1) return ch;
    return n == 0 ? -1 : 0;
}
