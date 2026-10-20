#ifndef TERMINAL_H
#define TERMINAL_H

/* Включить неканонический режим (без Enter, без эха) */
void term_raw_mode(void);

/* Вернуть всё как было */
void term_restore(void);

/* Проверить, нажата ли клавиша (неблокирующий) */
int term_kbhit(void);

/* Прочитать один символ (если нажат) */
int term_getch(void);

#endif
