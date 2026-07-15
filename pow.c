#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <pthread.h>
#include <openssl/sha.h>
#include <time.h>
#include <unistd.h>

// prefix = commit hash 后8位, 固定
// 格式: 8985c961-xxxx-4xxx-yxxx-xxxx92919a7e
static const char hexchars[] = "0123456789abcdef";
static const char variantchars[] = "89ab";

// 目标：SHA512(ascii uuid string) 前 ZEROBITS 位全0
#ifndef ZEROBITS
#define ZEROBITS 33
#endif

volatile int found = 0;
char result_buf[64];
pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
uint64_t total_tries = 0;
pthread_mutex_t counter_lock = PTHREAD_MUTEX_INITIALIZER;

typedef struct { int id; uint64_t job_seed; } targ;

static inline uint64_t xorshift64(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

static inline int check_zero_bits(unsigned char *digest, int zerobits) {
    int fullbytes = zerobits / 8;
    int rembits = zerobits % 8;
    for (int i = 0; i < fullbytes; i++) {
        if (digest[i] != 0) return 0;
    }
    if (rembits > 0) {
        unsigned char mask = 0xFF << (8 - rembits);
        if (digest[fullbytes] & mask) return 0;
    }
    return 1;
}

void *worker(void *arg) {
    targ *t = (targ*)arg;
    uint64_t seed = ((uint64_t)time(NULL) ^ ((uint64_t)t->id * 0x9E3779B97F4A7C15ULL)
                      ^ (uint64_t)(intptr_t)pthread_self() ^ (t->job_seed * 0xBF58476D1CE4E5B9ULL)) | 1;
    char buf[37];
    memcpy(buf, "8985c961-0000-4000-8000-000092919a7e", 37);
    unsigned char digest[64];
    uint64_t local_tries = 0;

    while (!found) {
        uint64_t r1 = xorshift64(&seed);
        uint64_t r2 = xorshift64(&seed);

        buf[9]  = hexchars[(r1>>0)&0xf];
        buf[10] = hexchars[(r1>>4)&0xf];
        buf[11] = hexchars[(r1>>8)&0xf];
        buf[12] = hexchars[(r1>>12)&0xf];

        buf[15] = hexchars[(r1>>16)&0xf];
        buf[16] = hexchars[(r1>>20)&0xf];
        buf[17] = hexchars[(r1>>24)&0xf];

        buf[19] = variantchars[(r1>>28)&0x3];

        buf[20] = hexchars[(r1>>30)&0xf];
        buf[21] = hexchars[(r1>>34)&0xf];
        buf[22] = hexchars[(r1>>38)&0xf];

        buf[24] = hexchars[(r2>>0)&0xf];
        buf[25] = hexchars[(r2>>4)&0xf];
        buf[26] = hexchars[(r2>>8)&0xf];
        buf[27] = hexchars[(r2>>12)&0xf];

        SHA512((unsigned char*)buf, 36, digest);
        local_tries++;

        if (check_zero_bits(digest, ZEROBITS)) {
            pthread_mutex_lock(&lock);
            if (!found) {
                found = 1;
                memcpy(result_buf, buf, 37);
            }
            pthread_mutex_unlock(&lock);
            break;
        }

        if ((local_tries & 0xFFFFF) == 0) {
            pthread_mutex_lock(&counter_lock);
            total_tries += local_tries;
            pthread_mutex_unlock(&counter_lock);
            local_tries = 0;
        }
    }
    pthread_mutex_lock(&counter_lock);
    total_tries += local_tries;
    pthread_mutex_unlock(&counter_lock);
    return NULL;
}

void *monitor(void *arg) {
    (void)arg;
    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    while (!found) {
        sleep(15);
        clock_gettime(CLOCK_MONOTONIC, &now);
        double dt = (now.tv_sec - start.tv_sec);
        pthread_mutex_lock(&counter_lock);
        uint64_t tt = total_tries;
        pthread_mutex_unlock(&counter_lock);
        fprintf(stderr, "[progress] t=%.0fs tries=%llu rate=%.0f/s\n",
                dt, (unsigned long long)tt, dt > 0 ? tt/dt : 0);
        fflush(stderr);
    }
    return NULL;
}

int main(int argc, char **argv) {
    int nthreads = argc > 1 ? atoi(argv[1]) : 1;
    uint64_t job_seed = argc > 2 ? (uint64_t)strtoull(argv[2], NULL, 10) : 0;
    pthread_t threads[256];
    targ targs[256];
    pthread_t mon;
    pthread_create(&mon, NULL, monitor, NULL);
    for (int i = 0; i < nthreads && i < 256; i++) {
        targs[i].id = i;
        targs[i].job_seed = job_seed;
        pthread_create(&threads[i], NULL, worker, &targs[i]);
    }
    for (int i = 0; i < nthreads && i < 256; i++) pthread_join(threads[i], NULL);
    pthread_join(mon, NULL);
    if (found) {
        printf("FOUND: %s\n", result_buf);
    } else {
        printf("NOT FOUND\n");
    }
    return 0;
}
