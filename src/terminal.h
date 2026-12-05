#ifndef TERMINAL_H
#define TERMINAL_H

/* Ввод с терминала для интерактивного режима (нажатие клавиш без Enter). */

/* Включить посимвольный ввод. 0 — успех, -1 — stdin не терминал или ошибка. */
int  term_raw_mode(void);
/* Вернуть обычный режим (вызывается и при выходе). */
void term_restore(void);
/* Ждать нажатия клавиши до timeout_ms: код символа, 0 — не нажата, -1 — конец ввода. */
int  term_getkey(int timeout_ms);

#endif /* TERMINAL_H */
