#ifndef TEST_H
#define TEST_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int test_passed = 0;
static int test_failed = 0;

#define ASSERT_TRUE(cond, msg) do { \
    if (cond) { \
        test_passed++; \
    } else { \
        fprintf(stderr, "  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, msg); \
        test_failed++; \
    } \
} while (0)

#define ASSERT_EQ_INT(a, b, msg) do { \
    long _a = (long)(a); \
    long _b = (long)(b); \
    if (_a == _b) { \
        test_passed++; \
    } else { \
        fprintf(stderr, "  [FAIL] %s:%d: %s (expected %ld, got %ld)\n", __FILE__, __LINE__, msg, _b, _a); \
        test_failed++; \
    } \
} while (0)

#define ASSERT_EQ_STR(a, b, msg) do { \
    const char *_a = (a); \
    const char *_b = (b); \
    if (_a && _b && strcmp(_a, _b) == 0) { \
        test_passed++; \
    } else { \
        fprintf(stderr, "  [FAIL] %s:%d: %s (expected '%s', got '%s')\n", __FILE__, __LINE__, msg, _b ? _b : "NULL", _a ? _a : "NULL"); \
        test_failed++; \
    } \
} while (0)

#define TEST_SUMMARY() do { \
    printf("\n=== TEST SUMMARY ===\n"); \
    printf("Passed: %d\n", test_passed); \
    printf("Failed: %d\n", test_failed); \
    return test_failed == 0 ? 0 : 1; \
} while (0)

#endif /* TEST_H */
