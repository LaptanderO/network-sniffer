#define _GNU_SOURCE

#include "terminal.h"
#include <termios.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdio.h>

static struct termios g_old_termios;

void term_raw_mode(void)
{
    struct termios newt;
    tcgetattr(STDIN_FILENO, &g_old_termios);
    newt = g_old_termios;

    /* Отключаем канонический режим (ждем Enter) и эхо */
    newt.c_lflag &= ~(ICANON | ECHO);
    newt.c_cc[VMIN]  = 1; /* Ждать хотя бы 1 символ */
    newt.c_cc[VTIME] = 0; /* Без таймаута */

    tcsetattr(STDIN_FILENO, TCSANOW, &newt);
}

void term_restore(void)
{
    tcsetattr(STDIN_FILENO, TCSANOW, &g_old_termios);
}

int term_kbhit(void)
{
    int oldf = fcntl(STDIN_FILENO, F_GETFL, 0);
    fcntl(STDIN_FILENO, F_SETFL, oldf | O_NONBLOCK);

    int ch = getchar();
    if (ch != EOF) {
        ungetc(ch, stdin);
    }

    fcntl(STDIN_FILENO, F_SETFL, oldf);
    return (ch != EOF);
}

int term_getch(void)
{
    return getchar();
}
