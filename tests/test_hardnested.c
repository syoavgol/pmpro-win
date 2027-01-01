/* test_hardnested.c — self-test for the vendored multithreaded SIMD
 * hardnested brute-force benchmark (verifies CPUID SIMD dispatch, winpthreads,
 * and AVX/AVX2/AVX512 stack alignment on Windows and Linux). */
#include <stdio.h>
#include "hardnested/hardnested/hardnested_bruteforce.h"

int main(void)
{
    float rate = brute_force_benchmark();
    printf("hardnested SIMD brute-force rate: %.0f states/s\n", (double)rate);
    if (!(rate > 1000.0f)) {
        printf("FAIL - invalid brute-force benchmark rate\n");
        return 1;
    }
    printf("*** HARDNESTED BENCHMARK SELF-TEST PASS ***\n");
    return 0;
}
