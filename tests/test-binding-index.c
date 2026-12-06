/* Differential tests for the public guest-binding lookup and its shared cache. */
#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdint.h>
#include <inttypes.h>

#include "cli/note.h"
#include "path/binding.h"

#define MAX_BINDINGS 128
#define MAX_QUERIES (MAX_BINDINGS * 4 + 32)

typedef struct fixture {
    TALLOC_CTX *ctx;
    Tracee *first;
    Tracee *second;
    FileSystemNameSpace *fs;
    Bindings *guest;
    Bindings *host;
    Binding *items[MAX_BINDINGS];
    size_t count;
    char queries[MAX_QUERIES][PATH_MAX];
    size_t query_count;
} Fixture;

/* binding.c's lookup only needs path comparison and notices in this fixture.
 * Keep the oracle below independent from this function. */
Comparison compare_paths2(const char *a, size_t alen, const char *b, size_t blen)
{
    if (alen == 0 || blen == 0)
        return PATHS_ARE_NOT_COMPARABLE;
    if (a[alen - 1] == '/')
        --alen;
    if (b[blen - 1] == '/')
        --blen;

    size_t common = alen < blen ? alen : blen;
    if (alen < blen && b[common] != '/')
        return PATHS_ARE_NOT_COMPARABLE;
    if (blen < alen && a[common] != '/')
        return PATHS_ARE_NOT_COMPARABLE;
    if (memcmp(a, b, common) != 0)
        return PATHS_ARE_NOT_COMPARABLE;
    if (alen == blen)
        return PATHS_ARE_EQUAL;
    return alen < blen ? PATH1_IS_PREFIX : PATH2_IS_PREFIX;
}

Comparison compare_paths(const char *a, const char *b)
{
    return compare_paths2(a, strlen(a), b, strlen(b));
}

void clear_translated_dirfds(pid_t pid)
{
    (void)pid;
}

void note(const Tracee *tracee, Severity severity, Origin origin,
          const char *format, ...)
{
    (void)tracee;
    (void)severity;
    (void)origin;
    (void)format;
}

static void fail_at(const char *what, const char *path, const Binding *actual,
                    const Binding *expected)
{
    fprintf(stderr, "binding-index: %s path=%s actual=%s expected=%s\n", what, path,
            actual ? actual->guest.path : "(null)",
            expected ? expected->guest.path : "(null)");
    exit(1);
}

static bool component_prefix(const Binding *candidate, const char *path, size_t path_len)
{
    size_t n = candidate->guest.length;
    if (n > path_len || memcmp(candidate->guest.path, path, n) != 0)
        return false;
    if (n == path_len)
        return true;
    if (n == 1 && candidate->guest.path[0] == '/')
        return path[0] == '/';
    return candidate->guest.path[n - 1] == '/' || path[n] == '/';
}

static Binding *linear_longest_prefix(const Fixture *f, const char *path)
{
    Binding *best = NULL;
    size_t best_len = 0;
    size_t path_len = strlen(path);
    Binding *b;
    CIRCLEQ_FOREACH(b, f->guest, link.guest) {
        if (component_prefix(b, path, path_len) && b->guest.length > best_len) {
            best = b;
            best_len = b->guest.length;
        }
    }
    return best;
}

static void compare_lookup(const Fixture *f, const Tracee *tracee,
                           const char *path, const char *case_name)
{
    char bounded[PATH_MAX];
    size_t n = strlen(path);
    assert(n < sizeof(bounded));
    memcpy(bounded, path, n + 1);
    Binding *expected = linear_longest_prefix(f, bounded);
    Binding *actual = get_binding(tracee, GUEST, bounded);
    if (actual != expected) {
        fprintf(stderr, "guest list order:");
        Binding *item;
        CIRCLEQ_FOREACH(item, f->guest, link.guest)
            fprintf(stderr, " %s", item->guest.path);
        fputc('\n', stderr);
        fail_at(case_name, bounded, actual, expected);
    }
}

static void add_query(Fixture *f, const char *path)
{
    assert(f->query_count < MAX_QUERIES);
    size_t n = strlen(path);
    assert(n < PATH_MAX - 8);
    memcpy(f->queries[f->query_count++], path, n + 1);
}

static Binding *add_binding(Fixture *f, Tracee *tracee, const char *guest)
{
    char host[PATH_MAX];
    int n = snprintf(host, sizeof(host), "/host/binding-%03zu", f->count);
    assert(n > 0 && (size_t)n < sizeof(host));
    assert(f->count < MAX_BINDINGS);
    Binding *b = insort_binding4(tracee, f->fs, host, guest, BINDING_MOUNT_NONE);
    assert(b != NULL);
    f->items[f->count++] = b;
    return b;
}

static void add_queries_for_binding(Fixture *f, const Binding *b)
{
    char path[PATH_MAX];
    add_query(f, b->guest.path);
    int n = snprintf(path, sizeof(path), "%s%sleaf", b->guest.path,
                     b->guest.length == 1 ? "" : "/");
    assert(n > 0 && (size_t)n < sizeof(path));
    add_query(f, path);
    if (b->guest.length > 1) {
        n = snprintf(path, sizeof(path), "%sx", b->guest.path);
        assert(n > 0 && (size_t)n < sizeof(path));
        add_query(f, path);
    }
}

static Fixture fixture_new(void)
{
    Fixture f = {0};
    f.ctx = talloc_new(NULL);
    assert(f.ctx != NULL);
    f.fs = talloc_zero(f.ctx, FileSystemNameSpace);
    f.first = talloc_zero(f.ctx, Tracee);
    f.second = talloc_zero(f.ctx, Tracee);
    assert(f.fs != NULL && f.first != NULL && f.second != NULL);
    f.first->fs = f.fs;
    f.second->fs = f.fs; /* CLONE_FS-style readers share the binding cache. */
    f.first->pid = f.second->pid = 0;
    f.fs->bindings.guest = talloc_zero(f.fs, Bindings);
    f.fs->bindings.host = talloc_zero(f.fs, Bindings);
    assert(f.fs->bindings.guest != NULL && f.fs->bindings.host != NULL);
    CIRCLEQ_INIT(f.fs->bindings.guest);
    CIRCLEQ_INIT(f.fs->bindings.host);
    f.guest = f.fs->bindings.guest;
    f.host = f.fs->bindings.host;

    (void)add_binding(&f, f.first, "/");
    add_queries_for_binding(&f, f.items[0]);
    return f;
}

static void fixture_free(Fixture *f)
{
    talloc_free(f->ctx);
    memset(f, 0, sizeof(*f));
}

static const unsigned char bucket_bytes[] = {
    'a', 'b', 'c', 'z', 'A', '0', '~', 0x80, 0xff, 0x01, 0x7f, 0xfe,
};

static void populate_fixture(Fixture *f, size_t wanted)
{
    static const char *const first_paths[] = {
        "/a", "/a/sub", "/a/sub/deep", "/a/submarine", "/b", "/\200", "/\377"
    };
    assert(wanted == 1 || wanted == 8 || wanted == 16 || wanted == 32 || wanted == 128);
    for (size_t i = 0; f->count < wanted; ++i) {
        if (i < sizeof(first_paths) / sizeof(first_paths[0])) {
            (void)add_binding(f, f->first, first_paths[i]);
        } else {
            unsigned char bucket = bucket_bytes[(i - 7) % (sizeof(bucket_bytes) / sizeof(bucket_bytes[0]))];
            char path[PATH_MAX];
            int n = snprintf(path, sizeof(path), "/%c/item-%03zu", bucket, i);
            assert(n > 0 && (size_t)n < sizeof(path));
            (void)add_binding(f, f->first, path);
        }
        add_queries_for_binding(f, f->items[f->count - 1]);
    }

    /* Explicit different-bucket, same-bucket, root, and component-boundary probes. */
    add_query(f, "/unmapped/no-binding");
    add_query(f, "/a/submarineX");
    add_query(f, "/a/sub/deep/leaf");
    add_query(f, "/a/submarine/leaf");
    add_query(f, "/b/not-an-a-path");
    add_query(f, "/q/unmapped");
    add_query(f, "/\200/unmapped");
    add_query(f, "/\377/unmapped");
}

static void differential_case(size_t wanted)
{
    Fixture f = fixture_new();
    populate_fixture(&f, wanted);
    for (size_t i = 0; i < f.query_count; ++i) {
        compare_lookup(&f, f.first, f.queries[i], "first tracee");
        compare_lookup(&f, f.second, f.queries[i], "shared tracee");
    }
    printf("binding-index differential: n=%zu PASS\n", wanted);
    fixture_free(&f);
}

static void mutation_and_sharing_cases(void)
{
    Fixture f = fixture_new();
    populate_fixture(&f, 16);

    /* Warm the cache, add an absent bucket, then remove it. */
    compare_lookup(&f, f.first, "/q/new/leaf", "before insertion");
    Binding *added = add_binding(&f, f.second, "/q/new");
    compare_lookup(&f, f.first, "/q/new/leaf", "shared-fs insertion invalidates cache");
    if (get_binding(f.first, GUEST, "/q/new/leaf") != added)
        fail_at("new bucket visible from sibling", "/q/new/leaf",
                get_binding(f.first, GUEST, "/q/new/leaf"), added);
    remove_binding_and_restore_covered(f.second, added);
    compare_lookup(&f, f.first, "/q/new/leaf", "shared-fs removal invalidates cache");

    /* Duplicate replacement must expose the new top layer, then restore old. */
    Binding *old = NULL;
    for (size_t i = 0; i < f.count; ++i)
        if (strcmp(f.items[i]->guest.path, "/a/sub") == 0)
            old = f.items[i];
    assert(old != NULL);
    compare_lookup(&f, f.first, "/a/sub/child", "covered original");
    Binding *replacement = insort_binding4(f.second, f.fs,
        "/host/replacement", "/a/sub", BINDING_MOUNT_NONE);
    assert(replacement != NULL);
    compare_lookup(&f, f.first, "/a/sub/child", "duplicate override");
    if (get_binding(f.first, GUEST, "/a/sub/child") != replacement)
        fail_at("duplicate top layer", "/a/sub/child",
                get_binding(f.first, GUEST, "/a/sub/child"), replacement);
    remove_binding_and_restore_covered(f.second, replacement);
    compare_lookup(&f, f.first, "/a/sub/child", "duplicate restoration");
    if (get_binding(f.first, GUEST, "/a/sub/child") != old)
        fail_at("restored covered layer", "/a/sub/child",
                get_binding(f.first, GUEST, "/a/sub/child"), old);

    for (size_t i = 0; i < f.query_count; ++i)
        compare_lookup(&f, f.second, f.queries[i], "post-mutation sibling");
    puts("binding-index duplicate, restoration, invalidation and shared Tracee: PASS");
    fixture_free(&f);
}

static Binding *legacy_sorted_cache_lookup(const Fixture *f, const char *path)
{
    struct cache_prefix {
        Binding **entries;
        size_t count;
    };
    const struct cache_prefix *cache = (const struct cache_prefix *)f->guest->cache;
    if (cache == NULL || cache->entries == NULL)
        return linear_longest_prefix(f, path);
    const size_t path_len = strlen(path);
    const char path_first = path[0];
    for (size_t i = 0; i < cache->count; ++i) {
        Binding *b = cache->entries[i];
        if (b->guest.length > path_len)
            continue;
        if (b->guest.path[0] != path_first)
            continue;
        if (b->guest.length > 1 && b->guest.length < path_len &&
            path[b->guest.length] != '/')
            continue;
        if (memcmp(b->guest.path, path, b->guest.length) == 0)
            return b;
    }
    return NULL;
}

static uint64_t elapsed_ns(struct timespec begin, struct timespec end)
{
    return (uint64_t)(end.tv_sec - begin.tv_sec) * UINT64_C(1000000000) +
           (uint64_t)(end.tv_nsec - begin.tv_nsec);
}

static void benchmark(void)
{
    Fixture f = fixture_new();
    populate_fixture(&f, 128);
    const size_t rounds = 200000;
    volatile uintptr_t sink = 0;
    struct timespec begin, end;
    for (size_t i = 0; i < 4096; ++i)
        sink ^= (uintptr_t)get_binding(f.first, GUEST, f.queries[i % f.query_count]);
    clock_gettime(CLOCK_MONOTONIC, &begin);
    for (size_t i = 0; i < rounds; ++i)
        sink ^= (uintptr_t)get_binding(f.first, GUEST, f.queries[i % f.query_count]);
    clock_gettime(CLOCK_MONOTONIC, &end);
    uint64_t indexed = elapsed_ns(begin, end);

    clock_gettime(CLOCK_MONOTONIC, &begin);
    for (size_t i = 0; i < rounds; ++i)
        sink ^= (uintptr_t)legacy_sorted_cache_lookup(&f, f.queries[i % f.query_count]);
    clock_gettime(CLOCK_MONOTONIC, &end);
    uint64_t legacy_sorted = elapsed_ns(begin, end);

    clock_gettime(CLOCK_MONOTONIC, &begin);
    for (size_t i = 0; i < rounds; ++i)
        sink ^= (uintptr_t)linear_longest_prefix(&f, f.queries[i % f.query_count]);
    clock_gettime(CLOCK_MONOTONIC, &end);
    uint64_t linear = elapsed_ns(begin, end);

    printf("binding-index microbench (n=128, q=%zu, rounds=%zu): bucketed=%.1f ns/op legacy-sorted=%.1f ns/op linear-oracle=%.1f ns/op checksum=%" PRIxPTR "\n",
        f.query_count, rounds, (double)indexed / rounds,
        (double)legacy_sorted / rounds, (double)linear / rounds, (uintptr_t)sink);
    fixture_free(&f);
}

int main(int argc, char **argv)
{
    static const size_t sizes[] = { 1, 8, 16, 32, 128 };
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i)
        differential_case(sizes[i]);
    mutation_and_sharing_cases();
    if (argc == 2 && strcmp(argv[1], "--bench") == 0)
        benchmark();
    else if (argc != 1) {
        fprintf(stderr, "usage: %s [--bench]\n", argv[0]);
        return 2;
    }
    return 0;
}
