#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <pthread.h>
#include <unistd.h>
#endif

#define MAX_PARENTS 16
#define MAX_OBJ_BUF 2048
#define TAG_NONCE_LEN 32

static inline uint32_t rotl32(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}

static void sha1_compress(uint32_t state[5], const uint8_t block[64]) {
    uint32_t w[80];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)block[i * 4] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8) |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 80; ++i) {
        w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }

    uint32_t a = state[0];
    uint32_t b = state[1];
    uint32_t c = state[2];
    uint32_t d = state[3];
    uint32_t e = state[4];

    for (int i = 0; i < 80; ++i) {
        uint32_t f, k;
        if (i < 20) {
            f = (b & c) | ((~b) & d);
            k = 0x5A827999u;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1u;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCu;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6u;
        }
        uint32_t temp = rotl32(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = rotl32(b, 30);
        b = a;
        a = temp;
    }

    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
}

static void sha1_full(const uint8_t *data, size_t len, uint8_t out[20]) {
    uint32_t state[5] = {
        0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u
    };
    size_t i = 0;
    while (i + 64 <= len) {
        sha1_compress(state, data + i);
        i += 64;
    }
    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    size_t rem = len - i;
    if (rem > 0) {
        memcpy(tail, data + i, rem);
    }
    tail[rem] = 0x80;
    size_t tail_blocks = (rem + 1 + 8 <= 64) ? 1 : 2;
    uint64_t bits = (uint64_t)len * 8u;
    size_t len_off = tail_blocks * 64 - 8;
    for (int b = 0; b < 8; ++b) {
        tail[len_off + b] = (uint8_t)(bits >> (56 - b * 8));
    }
    for (size_t blk = 0; blk < tail_blocks; ++blk) {
        sha1_compress(state, tail + blk * 64);
    }
    for (int j = 0; j < 5; ++j) {
        out[j * 4] = (uint8_t)(state[j] >> 24);
        out[j * 4 + 1] = (uint8_t)(state[j] >> 16);
        out[j * 4 + 2] = (uint8_t)(state[j] >> 8);
        out[j * 4 + 3] = (uint8_t)(state[j]);
    }
}

static void write_10_digits(uint8_t *dst, int64_t val) {
    for (int i = 9; i >= 0; --i) {
        dst[i] = (uint8_t)('0' + (val % 10));
        val /= 10;
    }
}

static void write_nonce_32(uint8_t *dst, uint32_t val) {
    for (int i = 0; i < TAG_NONCE_LEN; ++i) {
        dst[i] = ((val >> i) & 1u) ? (uint8_t)'\t' : (uint8_t)' ';
    }
}

static int64_t july7_ist_midnight(int year) {
    /* Howard Hinnant civil-from-days for YYYY-07-07 (m > 2), adjusted for +0530 */
    int64_t y = year;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    int64_t yoe = y - era * 400;
    int64_t doy = (153 * (7 - 3) + 2) / 5 + 7 - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    int64_t days = era * 146097 + doe - 719468;
    return days * 86400 - 19800;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int is_hex40(const char *s) {
    if (!s || strlen(s) != 40) return 0;
    for (int i = 0; i < 40; ++i) {
        if (hex_nibble(s[i]) < 0) return 0;
    }
    return 1;
}

static int parse_prefix(const char *prefix_hex, uint32_t *target_h0, uint32_t *mask_h0) {
    size_t len = strlen(prefix_hex);
    if (len == 0 || len > 40) return 0;
    uint32_t t = 0, m = 0;
    size_t h0_nibbles = len > 8 ? 8 : len;
    for (size_t i = 0; i < len; ++i) {
        int v = hex_nibble(prefix_hex[i]);
        if (v < 0) return 0;
        if (i < h0_nibbles) {
            uint32_t shift = (uint32_t)(28 - i * 4);
            t |= ((uint32_t)v << shift);
            m |= (0xFu << shift);
        }
    }
    *target_h0 = t;
    *mask_h0 = m;
    return 1;
}

static int digest_matches(const uint8_t digest[20], const char *prefix_hex, size_t prefix_len) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < prefix_len; ++i) {
        uint8_t b = digest[i / 2];
        char ch = (i % 2 == 0) ? hex[b >> 4] : hex[b & 0x0F];
        char p = prefix_hex[i];
        if (p >= 'A' && p <= 'F') p = (char)(p - 'A' + 'a');
        if (ch != p) return 0;
    }
    return 1;
}

typedef enum {
    MODE_COMMIT = 0,
    MODE_TAG = 1
} mine_mode_t;

typedef struct {
    int thread_id;
    int num_threads;
    mine_mode_t mode;
    const uint8_t *template_buf;
    size_t total_len;
    size_t header_len;
    size_t primary_ts_pos;   /* author_ts for commit, tagger_ts for tag */
    size_t secondary_pos;    /* committer_ts for commit, 32B nonce for tag */
    size_t prefix_blocks;
    size_t tail_blocks;
    uint32_t target_h0;
    uint32_t mask_h0;
    const char *prefix_hex;
    size_t prefix_len;
    int64_t day_start;
    int64_t day_end;
    int64_t start_off;
    int64_t win_lo;
    int64_t win_hi;
    int64_t max_commit_delta;
    int64_t fixed_tag_ts;
    atomic_int *found_flag;
#ifdef _WIN32
    CRITICAL_SECTION *lock;
#else
    pthread_mutex_t *lock;
#endif
    int64_t found_ts1;
    int64_t found_ts2;
    uint32_t found_nonce;
    uint8_t found_digest[20];
} worker_ctx_t;

static void init_tail_buf(const worker_ctx_t *ctx, const uint8_t *work_buf, uint8_t tail_buf[256]) {
    memset(tail_buf, 0, 256);
    size_t prefix_bytes = ctx->prefix_blocks * 64;
    size_t tail_data_len = ctx->total_len - prefix_bytes;
    memcpy(tail_buf, work_buf + prefix_bytes, tail_data_len);
    tail_buf[tail_data_len] = 0x80;
    uint64_t total_bits = (uint64_t)ctx->total_len * 8u;
    size_t len_off = ctx->tail_blocks * 64 - 8;
    for (int b = 0; b < 8; ++b) {
        tail_buf[len_off + b] = (uint8_t)(total_bits >> (56 - b * 8));
    }
}

static void search_commit_range(worker_ctx_t *ctx, int64_t off_lo, int64_t off_hi,
                                int64_t anchor_off, int64_t max_delta) {
    if (off_lo > off_hi || atomic_load_explicit(ctx->found_flag, memory_order_relaxed)) return;
    int64_t span = off_hi - off_lo + 1;
    int64_t anchor_rel = (anchor_off >= off_lo && anchor_off <= off_hi) ? (anchor_off - off_lo) : 0;

    uint8_t work_buf[MAX_OBJ_BUF];
    memcpy(work_buf, ctx->template_buf, ctx->total_len);

    uint8_t tail_buf[256];
    init_tail_buf(ctx, work_buf, tail_buf);

    size_t prefix_bytes = ctx->prefix_blocks * 64;
    size_t committer_tail_off = ctx->secondary_pos - prefix_bytes;
    int author_in_tail = (ctx->primary_ts_pos >= prefix_bytes);
    size_t author_tail_off = author_in_tail ? (ctx->primary_ts_pos - prefix_bytes) : 0;

    for (int64_t idx = ctx->thread_id; idx < span; idx += ctx->num_threads) {
        if (atomic_load_explicit(ctx->found_flag, memory_order_relaxed)) return;
        int64_t a_off = off_lo + ((anchor_rel + idx) % span);
        int64_t a_ts = ctx->day_start + a_off;
        write_10_digits(work_buf + ctx->primary_ts_pos, a_ts);
        if (author_in_tail) {
            write_10_digits(tail_buf + author_tail_off, a_ts);
        }

        uint32_t mid_state[5] = {
            0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u
        };
        for (size_t blk = 0; blk < ctx->prefix_blocks; ++blk) {
            sha1_compress(mid_state, work_buf + blk * 64);
        }

        int64_t c_end = a_ts + max_delta;
        if (c_end > ctx->day_end) c_end = ctx->day_end;

        for (int64_t c_ts = a_ts; c_ts <= c_end; ++c_ts) {
            if ((c_ts & 0x3FF) == 0 && atomic_load_explicit(ctx->found_flag, memory_order_relaxed)) {
                return;
            }
            write_10_digits(tail_buf + committer_tail_off, c_ts);

            uint32_t st[5] = {
                mid_state[0], mid_state[1], mid_state[2], mid_state[3], mid_state[4]
            };
            for (size_t blk = 0; blk < ctx->tail_blocks; ++blk) {
                sha1_compress(st, tail_buf + blk * 64);
            }

            if ((st[0] & ctx->mask_h0) == ctx->target_h0) {
                write_10_digits(work_buf + ctx->secondary_pos, c_ts);
                uint8_t full_digest[20];
                sha1_full(work_buf, ctx->total_len, full_digest);
                if (digest_matches(full_digest, ctx->prefix_hex, ctx->prefix_len)) {
#ifdef _WIN32
                    EnterCriticalSection(ctx->lock);
#else
                    pthread_mutex_lock(ctx->lock);
#endif
                    if (!atomic_load_explicit(ctx->found_flag, memory_order_relaxed)) {
                        atomic_store_explicit(ctx->found_flag, 1, memory_order_relaxed);
                        ctx->found_ts1 = a_ts;
                        ctx->found_ts2 = c_ts;
                        memcpy(ctx->found_digest, full_digest, 20);
                    }
#ifdef _WIN32
                    LeaveCriticalSection(ctx->lock);
#else
                    pthread_mutex_unlock(ctx->lock);
#endif
                    return;
                }
            }
        }
    }
}

static void search_tag(worker_ctx_t *ctx) {
    uint8_t work_buf[MAX_OBJ_BUF];
    memcpy(work_buf, ctx->template_buf, ctx->total_len);

    uint8_t tail_buf[256];
    init_tail_buf(ctx, work_buf, tail_buf);

    size_t prefix_bytes = ctx->prefix_blocks * 64;
    size_t nonce_tail_off = ctx->secondary_pos - prefix_bytes;
    int ts_in_tail = (ctx->primary_ts_pos >= prefix_bytes);
    size_t ts_tail_off = ts_in_tail ? (ctx->primary_ts_pos - prefix_bytes) : 0;

    int64_t ts_anchor = (ctx->fixed_tag_ts > 0) ? ctx->fixed_tag_ts : (ctx->day_start + ctx->start_off);
    if (ts_anchor < ctx->day_start || ts_anchor > ctx->day_end) {
        ts_anchor = ctx->day_start + ctx->start_off;
    }
    int64_t anchor_off = ts_anchor - ctx->day_start;

    for (int64_t day_step = 0; day_step < 86400; ++day_step) {
        if (atomic_load_explicit(ctx->found_flag, memory_order_relaxed)) return;
        int64_t t_ts = ctx->day_start + ((anchor_off + day_step) % 86400);
        write_10_digits(work_buf + ctx->primary_ts_pos, t_ts);
        if (ts_in_tail) {
            write_10_digits(tail_buf + ts_tail_off, t_ts);
        }

        uint32_t mid_state[5] = {
            0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u
        };
        for (size_t blk = 0; blk < ctx->prefix_blocks; ++blk) {
            sha1_compress(mid_state, work_buf + blk * 64);
        }

        /* 2^32 space/tab nonce patterns split across worker threads */
        for (uint64_t nonce = (uint64_t)ctx->thread_id; nonce <= 0xFFFFFFFFull; nonce += (uint64_t)ctx->num_threads) {
            if ((nonce & 0xFFFFu) < (uint64_t)ctx->num_threads &&
                atomic_load_explicit(ctx->found_flag, memory_order_relaxed)) {
                return;
            }
            write_nonce_32(tail_buf + nonce_tail_off, (uint32_t)nonce);

            uint32_t st[5] = {
                mid_state[0], mid_state[1], mid_state[2], mid_state[3], mid_state[4]
            };
            for (size_t blk = 0; blk < ctx->tail_blocks; ++blk) {
                sha1_compress(st, tail_buf + blk * 64);
            }

            if ((st[0] & ctx->mask_h0) == ctx->target_h0) {
                write_nonce_32(work_buf + ctx->secondary_pos, (uint32_t)nonce);
                uint8_t full_digest[20];
                sha1_full(work_buf, ctx->total_len, full_digest);
                if (digest_matches(full_digest, ctx->prefix_hex, ctx->prefix_len)) {
#ifdef _WIN32
                    EnterCriticalSection(ctx->lock);
#else
                    pthread_mutex_lock(ctx->lock);
#endif
                    if (!atomic_load_explicit(ctx->found_flag, memory_order_relaxed)) {
                        atomic_store_explicit(ctx->found_flag, 1, memory_order_relaxed);
                        ctx->found_ts1 = t_ts;
                        ctx->found_nonce = (uint32_t)nonce;
                        memcpy(ctx->found_digest, full_digest, 20);
                    }
#ifdef _WIN32
                    LeaveCriticalSection(ctx->lock);
#else
                    pthread_mutex_unlock(ctx->lock);
#endif
                    return;
                }
            }
        }
    }
}

#ifdef _WIN32
static DWORD WINAPI worker_main(LPVOID arg) {
#else
static void *worker_main(void *arg) {
#endif
    worker_ctx_t *ctx = (worker_ctx_t *)arg;
    if (ctx->mode == MODE_TAG) {
        search_tag(ctx);
    } else {
        /* Pass 1: afternoon/evening IST window with <=1h committer lag */
        search_commit_range(ctx, ctx->win_lo, ctx->win_hi, ctx->start_off, ctx->max_commit_delta);
        /* Pass 2: full July 7 (+0530) day fallback */
        if (!atomic_load_explicit(ctx->found_flag, memory_order_relaxed)) {
            search_commit_range(ctx, 0, 86399, ctx->start_off, 86399);
        }
    }
#ifdef _WIN32
    return 0;
#else
    return NULL;
#endif
}

static int detect_cpus(void) {
#ifdef _WIN32
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    int n = (int)si.dwNumberOfProcessors;
#else
    long n_long = sysconf(_SC_NPROCESSORS_ONLN);
    int n = (n_long > 0) ? (int)n_long : 4;
#endif
    if (n < 1) n = 1;
    if (n > 16) n = 16;
    return n;
}

static void print_usage(const char *prog) {
    fprintf(stderr,
            "Usage:\n"
            "  %s commit --tree <sha> [--parent <sha>]... [--author <name>] [--email <email>] --year <YYYY> [--prefix <hex>] [--prefer-offset <sec>] --out <file>\n"
            "  %s tag --target <sha> --tag <name> [--author <name>] [--email <email>] --year <YYYY> [--ts <unix_ts>] [--prefix <hex>] --out <file>\n",
            prog, prog);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        print_usage(argv[0]);
        return 2;
    }

    mine_mode_t mode;
    if (strcmp(argv[1], "commit") == 0) {
        mode = MODE_COMMIT;
    } else if (strcmp(argv[1], "tag") == 0) {
        mode = MODE_TAG;
    } else {
        print_usage(argv[0]);
        return 2;
    }

    const char *tree_sha = NULL;
    const char *target_sha = NULL;
    const char *tag_name = NULL;
    const char *parents[MAX_PARENTS];
    int parent_count = 0;
    const char *author_name = "Sabareesh G";
    const char *author_email = "sabareeshgm47@gmail.com";
    const char *prefix_override = NULL;
    const char *out_path = NULL;
    int year = 0;
    int64_t prefer_off = 17 * 3600 + 12 * 60;
    int64_t fixed_tag_ts = 0;

    for (int i = 2; i < argc; ++i) {
        if (strcmp(argv[i], "--tree") == 0 && i + 1 < argc) {
            tree_sha = argv[++i];
        } else if (strcmp(argv[i], "--parent") == 0 && i + 1 < argc) {
            const char *p = argv[++i];
            if (strcmp(p, "none") != 0 && p[0] != '\0') {
                if (parent_count >= MAX_PARENTS) {
                    fprintf(stderr, "Too many parents (max %d)\n", MAX_PARENTS);
                    return 2;
                }
                parents[parent_count++] = p;
            }
        } else if (strcmp(argv[i], "--target") == 0 && i + 1 < argc) {
            target_sha = argv[++i];
        } else if (strcmp(argv[i], "--tag") == 0 && i + 1 < argc) {
            tag_name = argv[++i];
        } else if (strcmp(argv[i], "--author") == 0 && i + 1 < argc) {
            author_name = argv[++i];
        } else if (strcmp(argv[i], "--email") == 0 && i + 1 < argc) {
            author_email = argv[++i];
        } else if (strcmp(argv[i], "--year") == 0 && i + 1 < argc) {
            year = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--prefix") == 0 && i + 1 < argc) {
            prefix_override = argv[++i];
        } else if (strcmp(argv[i], "--prefer-offset") == 0 && i + 1 < argc) {
            prefer_off = atoll(argv[++i]);
        } else if (strcmp(argv[i], "--ts") == 0 && i + 1 < argc) {
            fixed_tag_ts = atoll(argv[++i]);
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else {
            fprintf(stderr, "Unknown or incomplete option: %s\n", argv[i]);
            print_usage(argv[0]);
            return 2;
        }
    }

    if (!out_path || year < 2001 || year > 2285) {
        print_usage(argv[0]);
        return 2;
    }
    if (prefer_off < 0 || prefer_off > 86399) {
        prefer_off = 17 * 3600;
    }

    char prefix_hex[64];
    if (prefix_override) {
        snprintf(prefix_hex, sizeof(prefix_hex), "%s", prefix_override);
    } else {
        snprintf(prefix_hex, sizeof(prefix_hex), "77%04d7", year);
    }
    size_t prefix_len = strlen(prefix_hex);
    uint32_t target_h0 = 0, mask_h0 = 0;
    if (!parse_prefix(prefix_hex, &target_h0, &mask_h0)) {
        fprintf(stderr, "Invalid vanity prefix: %s\n", prefix_hex);
        return 2;
    }

    char body_template[MAX_OBJ_BUF - 32];
    int pos = 0;
    size_t body_primary_pos = 0;
    size_t body_secondary_pos = 0;

    if (mode == MODE_COMMIT) {
        if (!is_hex40(tree_sha)) {
            fprintf(stderr, "Invalid or missing --tree\n");
            return 2;
        }
        pos += snprintf(body_template + pos, sizeof(body_template) - (size_t)pos,
                        "tree %s\n", tree_sha);
        for (int i = 0; i < parent_count; ++i) {
            if (!is_hex40(parents[i])) {
                fprintf(stderr, "Invalid parent SHA: %s\n", parents[i]);
                return 2;
            }
            pos += snprintf(body_template + pos, sizeof(body_template) - (size_t)pos,
                            "parent %s\n", parents[i]);
        }
        pos += snprintf(body_template + pos, sizeof(body_template) - (size_t)pos,
                        "author %s <%s> ", author_name, author_email);
        body_primary_pos = (size_t)pos;
        pos += snprintf(body_template + pos, sizeof(body_template) - (size_t)pos,
                        "0000000000 +0530\ncommitter %s <%s> ", author_name, author_email);
        body_secondary_pos = (size_t)pos;
        pos += snprintf(body_template + pos, sizeof(body_template) - (size_t)pos,
                        "0000000000 +0530\n\n.\n");
    } else {
        if (!is_hex40(target_sha) || !tag_name || !tag_name[0]) {
            fprintf(stderr, "Invalid or missing --target / --tag\n");
            return 2;
        }
        pos += snprintf(body_template + pos, sizeof(body_template) - (size_t)pos,
                        "object %s\ntype commit\ntag %s\ntagger %s <%s> ",
                        target_sha, tag_name, author_name, author_email);
        body_primary_pos = (size_t)pos;
        pos += snprintf(body_template + pos, sizeof(body_template) - (size_t)pos,
                        "0000000000 +0530\n\n.\n");
        body_secondary_pos = (size_t)pos;
        if (pos + TAG_NONCE_LEN + 2 >= (int)sizeof(body_template)) {
            fprintf(stderr, "Tag object too large\n");
            return 2;
        }
        memset(body_template + pos, ' ', TAG_NONCE_LEN);
        pos += TAG_NONCE_LEN;
        body_template[pos++] = '\n';
        body_template[pos] = '\0';
    }

    if (pos <= 0 || pos >= MAX_OBJ_BUF - 64) {
        fprintf(stderr, "Object template too large\n");
        return 2;
    }

    size_t body_len = (size_t)pos;
    uint8_t obj_buf[MAX_OBJ_BUF];
    const char *obj_type = (mode == MODE_COMMIT) ? "commit" : "tag";
    int hdr_len_i = snprintf((char *)obj_buf, sizeof(obj_buf), "%s %zu", obj_type, body_len);
    if (hdr_len_i <= 0) return 2;
    size_t header_len = (size_t)hdr_len_i + 1;
    obj_buf[header_len - 1] = '\0';
    memcpy(obj_buf + header_len, body_template, body_len);
    size_t total_len = header_len + body_len;

    size_t primary_ts_pos = header_len + body_primary_pos;
    size_t secondary_pos = header_len + body_secondary_pos;

    size_t prefix_blocks = secondary_pos / 64;
    if (prefix_blocks * 64 < primary_ts_pos + 10) {
        prefix_blocks = primary_ts_pos / 64;
    }
    size_t tail_data_len = total_len - prefix_blocks * 64;
    size_t tail_blocks = (tail_data_len + 1 + 8 + 63) / 64;
    if (tail_blocks == 0 || tail_blocks > 4) {
        fprintf(stderr, "Unexpected tail block count: %zu\n", tail_blocks);
        return 2;
    }

    int64_t day_start = july7_ist_midnight(year);
    int64_t day_end = day_start + 86399;

    int num_threads = detect_cpus();
    atomic_int found_flag = 0;
#ifdef _WIN32
    CRITICAL_SECTION lock;
    InitializeCriticalSection(&lock);
    HANDLE threads[16];
#else
    pthread_mutex_t lock;
    pthread_mutex_init(&lock, NULL);
    pthread_t threads[16];
#endif

    worker_ctx_t ctxs[16];
    for (int i = 0; i < num_threads; ++i) {
        ctxs[i].thread_id = i;
        ctxs[i].num_threads = num_threads;
        ctxs[i].mode = mode;
        ctxs[i].template_buf = obj_buf;
        ctxs[i].total_len = total_len;
        ctxs[i].header_len = header_len;
        ctxs[i].primary_ts_pos = primary_ts_pos;
        ctxs[i].secondary_pos = secondary_pos;
        ctxs[i].prefix_blocks = prefix_blocks;
        ctxs[i].tail_blocks = tail_blocks;
        ctxs[i].target_h0 = target_h0;
        ctxs[i].mask_h0 = mask_h0;
        ctxs[i].prefix_hex = prefix_hex;
        ctxs[i].prefix_len = prefix_len;
        ctxs[i].day_start = day_start;
        ctxs[i].day_end = day_end;
        ctxs[i].start_off = prefer_off;
        ctxs[i].win_lo = 13 * 3600;
        ctxs[i].win_hi = 19 * 3600 + 1800;
        ctxs[i].max_commit_delta = 3600;
        ctxs[i].fixed_tag_ts = fixed_tag_ts;
        ctxs[i].found_flag = &found_flag;
        ctxs[i].lock = &lock;
        ctxs[i].found_ts1 = 0;
        ctxs[i].found_ts2 = 0;
        ctxs[i].found_nonce = 0;
        memset(ctxs[i].found_digest, 0, 20);
    }

    for (int i = 0; i < num_threads; ++i) {
#ifdef _WIN32
        threads[i] = CreateThread(NULL, 0, worker_main, &ctxs[i], 0, NULL);
#else
        pthread_create(&threads[i], NULL, worker_main, &ctxs[i]);
#endif
    }
    for (int i = 0; i < num_threads; ++i) {
#ifdef _WIN32
        WaitForSingleObject(threads[i], INFINITE);
        CloseHandle(threads[i]);
#else
        pthread_join(threads[i], NULL);
#endif
    }

#ifdef _WIN32
    DeleteCriticalSection(&lock);
#else
    pthread_mutex_destroy(&lock);
#endif

    int winner = -1;
    for (int i = 0; i < num_threads; ++i) {
        if (ctxs[i].found_ts1 != 0) {
            winner = i;
            break;
        }
    }
    if (winner < 0) {
        fprintf(stderr, "Failed to find vanity %s with prefix %s\n", obj_type, prefix_hex);
        return 1;
    }

    write_10_digits(obj_buf + primary_ts_pos, ctxs[winner].found_ts1);
    if (mode == MODE_COMMIT) {
        write_10_digits(obj_buf + secondary_pos, ctxs[winner].found_ts2);
    } else {
        write_nonce_32(obj_buf + secondary_pos, ctxs[winner].found_nonce);
    }

    FILE *fp = fopen(out_path, "wb");
    if (!fp) {
        perror("fopen");
        return 1;
    }
    if (fwrite(obj_buf + header_len, 1, body_len, fp) != body_len) {
        perror("fwrite");
        fclose(fp);
        return 1;
    }
    fclose(fp);

    char sha_hex[41];
    for (int i = 0; i < 20; ++i) {
        snprintf(sha_hex + i * 2, 3, "%02x", ctxs[winner].found_digest[i]);
    }
    sha_hex[40] = '\0';

    if (mode == MODE_COMMIT) {
        printf("SHA=%s\nAUTHOR_TS=%lld\nCOMMITTER_TS=%lld\n",
               sha_hex,
               (long long)ctxs[winner].found_ts1,
               (long long)ctxs[winner].found_ts2);
    } else {
        printf("SHA=%s\nTAGGER_TS=%lld\n",
               sha_hex,
               (long long)ctxs[winner].found_ts1);
    }
    return 0;
}
