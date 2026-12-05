# ============================================================
#  Makefile для проекта sniffer
# ============================================================

CC       = gcc
CFLAGS   = -Wall -Wextra -Wpedantic -std=c11 -D_GNU_SOURCE
LDFLAGS  += -pthread

DEBUG_CFLAGS = -g -O0 -DDEBUG

RELEASE_CFLAGS = -O2 -DNDEBUG

SRCDIR   = src
BUILDDIR = build
TARGET   = sniffer

SRCS     = $(wildcard $(SRCDIR)/*.c)
OBJS     = $(patsubst $(SRCDIR)/%.c, $(BUILDDIR)/%.o, $(SRCS))
DEPS     = $(OBJS:.o=.d)

BIN      = $(BUILDDIR)/$(TARGET)

# ============================================================
#  Цели
# ============================================================

.PHONY: all debug release clean run run-debug install-cap uninstall-cap help

all: CFLAGS += $(RELEASE_CFLAGS)
all: $(BIN)

debug: CFLAGS += $(DEBUG_CFLAGS)
debug: $(BIN)

release: CFLAGS += $(RELEASE_CFLAGS)
release: $(BIN)

$(BIN): $(OBJS)
	@mkdir -p $(BUILDDIR)
	$(CC) $(OBJS) -o $@ $(LDFLAGS)
	@echo "✓ Собрано: $@"

$(BUILDDIR)/%.o: $(SRCDIR)/%.c | $(BUILDDIR)
	$(CC) $(CFLAGS) -MMD -MP -c $< -o $@

$(BUILDDIR):
	@mkdir -p $(BUILDDIR)

-include $(DEPS)

run: all
	sudo $(BIN)

run-debug: debug
	sudo $(BIN)

install-cap: $(BIN)
	sudo setcap cap_net_raw,cap_net_admin=eip $(BIN)
	@echo "✓ Capability установлены на $(BIN)"
	@echo "  Теперь можно запускать без sudo: ./$(BIN)"

uninstall-cap:
	sudo setcap -r $(BIN) 2>/dev/null || true
	@echo "✓ Capability сняты с $(BIN)"

clean:
	rm -rf $(BUILDDIR)
	@echo "✓ Очищено"

help:
	@echo "Доступные цели:"
	@echo "  make              — релизная сборка"
	@echo "  make debug        — отладочная сборка (-g -O0 -DDEBUG)"
	@echo "  make release      — явная релизная сборка (-O2)"
	@echo "  make clean        — удалить build/"
	@echo "  make run          — собрать и запустить с sudo"
	@echo "  make run-debug    — отладочная сборка и запуск с sudo"
	@echo "  make install-cap  — выдать бинарнику cap_net_raw (запуск без sudo)"
	@echo "  make uninstall-cap— снять capability"
	@echo "  make help         — эта справка"

# ============================================================
#  ТЕСТЫ
# ============================================================

TESTDIR   = tests
TEST_BINS = $(BUILDDIR)/test_parser $(BUILDDIR)/test_filter \
            $(BUILDDIR)/test_buffer $(BUILDDIR)/test_file

# Объектники для тестов (без main.o!)
TEST_DEPS = $(filter-out $(BUILDDIR)/main.o, $(OBJS))

$(BUILDDIR)/test_%: $(TESTDIR)/test_%.c $(TEST_DEPS) | $(BUILDDIR)
	$(CC) $(CFLAGS) -I$(TESTDIR) $< $(TEST_DEPS) -o $@ $(LDFLAGS)

test: $(TEST_BINS)
	@echo "=== Running tests ==="
	@failed=0; \
	for t in $(TEST_BINS); do \
		echo ""; \
		./$$t || failed=1; \
	done; \
	if [ $$failed -eq 1 ]; then echo "❌ SOME TESTS FAILED"; exit 1; \
	else echo "✅ ALL TESTS PASSED"; fi
