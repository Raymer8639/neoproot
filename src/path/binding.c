#include <sys/stat.h>
#include <unistd.h>
#include <string.h>
#include <strings.h>
#include <assert.h>
#include <limits.h>
#include <errno.h>
#include <stdio.h>
#include <sys/queue.h>
#include <talloc.h>
#include <stdlib.h>
#include <arm_neon.h>

#include "path/binding.h"
#include "path/path.h"
#include "path/canon.h"
#include "cli/note.h"
#include "compat.h"

#define fast_strlen(s)          __builtin_strlen(s)
#define fast_strcmp(a, b)       __builtin_strcmp(a, b)
#define fast_strncmp(a, b, n)   __builtin_strncmp(a, b, n)
#define fast_memcpy(d, s, n)    __builtin_memcpy(d, s, n)
#define fast_bzero(s, n)        __builtin_bzero(s, n)

#define LIKELY(x)   __builtin_expect(!!(x), 1)
#define UNLIKELY(x) __builtin_expect(!!(x), 0)
#define ALWAYS_INLINE __attribute__((always_inline)) inline

#define HEAD(tracee, side)						\
	(side == GUEST							\
		? (tracee)->fs->bindings.guest				\
		: (side == HOST						\
			? (tracee)->fs->bindings.host			\
			: (tracee)->fs->bindings.pending))

#define NEXT(binding, side)						\
	(side == GUEST							\
		? CIRCLEQ_NEXT(binding, link.guest)			\
		: (side == HOST						\
			? CIRCLEQ_NEXT(binding, link.host)		\
			: CIRCLEQ_NEXT(binding, link.pending)))

#define CIRCLEQ_FOREACH_(tracee, binding, side)				\
	for (binding = CIRCLEQ_FIRST(HEAD(tracee, side));		\
	     binding != (void *) HEAD(tracee, side);			\
	     binding = NEXT(binding, side))

#define CIRCLEQ_INSERT_AFTER_(tracee, previous, binding, side) do {	\
	switch (side) {							\
	case GUEST: CIRCLEQ_INSERT_AFTER(HEAD(tracee, side), previous, binding, link.guest); break; \
	case HOST:  CIRCLEQ_INSERT_AFTER(HEAD(tracee, side), previous, binding, link.host);  break; \
	default:    CIRCLEQ_INSERT_AFTER(HEAD(tracee, side), previous, binding, link.pending); break; \
	}								\
	(void) talloc_reference(HEAD(tracee, side), binding);		\
} while (0)

#define CIRCLEQ_INSERT_BEFORE_(tracee, next, binding, side) do {	\
	switch (side) {							\
	case GUEST: CIRCLEQ_INSERT_BEFORE(HEAD(tracee, side), next, binding, link.guest); break; \
	case HOST:  CIRCLEQ_INSERT_BEFORE(HEAD(tracee, side), next, binding, link.host);  break; \
	default:    CIRCLEQ_INSERT_BEFORE(HEAD(tracee, side), next, binding, link.pending); break; \
	}								\
	(void) talloc_reference(HEAD(tracee, side), binding);		\
} while (0)

#define CIRCLEQ_INSERT_HEAD_(tracee, binding, side) do {		\
	switch (side) {							\
	case GUEST: CIRCLEQ_INSERT_HEAD(HEAD(tracee, side), binding, link.guest); break; \
	case HOST:  CIRCLEQ_INSERT_HEAD(HEAD(tracee, side), binding, link.host);  break; \
	default:    CIRCLEQ_INSERT_HEAD(HEAD(tracee, side), binding, link.pending); break; \
	}								\
	(void) talloc_reference(HEAD(tracee, side), binding);		\
} while (0)

#define IS_LINKED(binding, link)					\
	((binding)->link.cqe_next != NULL && (binding)->link.cqe_prev != NULL)

#define CIRCLEQ_REMOVE_(tracee, binding, name) do {			\
	CIRCLEQ_REMOVE((tracee)->fs->bindings.name, binding, link.name);\
	(binding)->link.name.cqe_next = NULL;				\
	(binding)->link.name.cqe_prev = NULL;				\
	talloc_unlink((tracee)->fs->bindings.name, binding);		\
} while (0)

typedef struct binding_component_range {
	unsigned char first;
	size_t start;
	size_t end;
} BindingComponentRange;

typedef struct binding_cache {
	Binding **entries;
	size_t count;
	const char *cached_root;
	Binding *root_binding;
	Binding **component_entries;
	size_t component_count;
	BindingComponentRange *component_ranges;
	size_t component_range_count;
} BindingCache;

static ALWAYS_INLINE BindingCache *get_binding_cache(const Tracee *restrict tracee) {
	if (UNLIKELY(!tracee || !tracee->fs || !tracee->fs->bindings.guest))
		return NULL;
	Bindings *bindings = tracee->fs->bindings.guest;
	BindingCache *cache = bindings->cache;
	if (LIKELY(cache))
		return cache;
	cache = talloc_zero(bindings, BindingCache);
	if (UNLIKELY(!cache))
		return NULL;
	if (getenv("NEOPROOT_TEST_BINDING_CACHE_COUNTER") != NULL)
		fprintf(stderr, "neoproot binding cache: allocate\n");
	bindings->cache = cache;
	return cache;
}

static ALWAYS_INLINE void invalidate_binding_cache(const Tracee *restrict tracee) {
	if (UNLIKELY(!tracee || !tracee->fs || !tracee->fs->bindings.guest))
		return;
	BindingCache *cache = tracee->fs->bindings.guest->cache;
	if (UNLIKELY(!cache))
		return;
	TALLOC_FREE(cache->entries);
	TALLOC_FREE(cache->component_entries);
	TALLOC_FREE(cache->component_ranges);
	cache->count = 0;
	cache->component_count = 0;
	cache->component_range_count = 0;
	cache->cached_root = NULL;
	cache->root_binding = NULL;
	if (tracee->pid > 0)
		clear_translated_dirfds(tracee->pid);
}

static int compare_by_desc_length(const void *a, const void *b) {
	const Binding * const *ba = (const Binding * const *)a;
	const Binding * const *bb = (const Binding * const *)b;
	return (ssize_t)((*bb)->guest.length - (*ba)->guest.length);
}

static void build_guest_binding_cache(const Tracee *restrict tracee) {
	BindingCache *cache = get_binding_cache(tracee);
	if (UNLIKELY(!cache || cache->entries))
		return;
	size_t n = 0;
	Binding *b;
	CIRCLEQ_FOREACH_(tracee, b, GUEST) n++;
	if (UNLIKELY(n == 0))
		return;
	Binding **tab = talloc_array(cache, Binding *, n);
	if (UNLIKELY(!tab))
		return;
	n = 0;
	CIRCLEQ_FOREACH_(tracee, b, GUEST) tab[n++] = b;
	qsort(tab, n, sizeof(Binding *), compare_by_desc_length);
	cache->entries = tab;
	cache->count = n;
	if (n < 16)
		return; /* avoid index memory/build overhead for tiny binding sets */

	size_t counts[256] = {0};
	size_t roots = 0;
	size_t valid = 0;
	size_t largest_bucket = 0;
	for (size_t i = 0; i < n; ++i) {
		Binding *entry = tab[i];
		if (entry->guest.length == 1 && entry->guest.path[0] == '/') {
			if (cache->root_binding == NULL)
				cache->root_binding = entry;
			++roots;
			continue;
		}
		if (entry->guest.length < 2 || entry->guest.path[0] != '/')
			continue; /* malformed/noncanonical entries keep the old scan */
		++counts[(unsigned char)entry->guest.path[1]];
		++valid;
	}

	/* If any entry cannot be indexed without changing old lookup semantics,
	 * keep using the original longest-prefix table for this set. */
	size_t indexed = n - roots;
	if (indexed == 0 || valid != indexed)
		return;
	size_t distinct_buckets = 0;
	for (size_t i = 0; i < 256; ++i) {
		if (counts[i] > largest_bucket)
			largest_bucket = counts[i];
		if (counts[i] != 0)
			++distinct_buckets;
	}
	if (largest_bucket == indexed || distinct_buckets < 2)
		return;

	size_t offsets[257];
	offsets[0] = 0;
	for (size_t i = 0; i < 256; ++i)
		offsets[i + 1] = offsets[i] + counts[i];
	BindingComponentRange *ranges = talloc_array(cache, BindingComponentRange,
							     distinct_buckets);
	if (UNLIKELY(ranges == NULL))
		return;
	Binding **bucketed = talloc_array(cache, Binding *, indexed);
	if (UNLIKELY(bucketed == NULL)) {
		TALLOC_FREE(ranges);
		return;
	}
	size_t cursor[256];
	for (size_t i = 0; i < 256; ++i)
		cursor[i] = offsets[i];
	for (size_t i = 0; i < n; ++i) {
		Binding *entry = tab[i];
		if (entry->guest.length == 1 && entry->guest.path[0] == '/')
			continue;
		unsigned bucket = (unsigned char)entry->guest.path[1];
		bucketed[cursor[bucket]++] = entry;
	}
	size_t range = 0;
	for (size_t i = 0; i < 256; ++i) {
		if (counts[i] == 0)
			continue;
		ranges[range++] = (BindingComponentRange){
			.first = (unsigned char)i,
			.start = offsets[i],
			.end = offsets[i + 1],
		};
	}
	cache->component_entries = bucketed;
	cache->component_count = indexed;
	cache->component_ranges = ranges;
	cache->component_range_count = distinct_buckets;
}

static Binding *find_best_prefix(const Tracee *restrict tracee, const char *restrict path, size_t path_len) {
	BindingCache *cache = get_binding_cache(tracee);
	if (UNLIKELY(cache && !cache->entries))
		build_guest_binding_cache(tracee);
	if (UNLIKELY(!cache || !cache->entries || cache->count == 0))
		return NULL;

	if (cache->component_entries != NULL && path_len >= 2 && path[0] == '/') {
		unsigned char bucket = (unsigned char)path[1];
		size_t low = 0, high = cache->component_range_count;
		while (low < high) {
			size_t mid = low + (high - low) / 2;
			if (cache->component_ranges[mid].first < bucket)
				low = mid + 1;
			else
				high = mid;
		}
		if (low < cache->component_range_count &&
		    cache->component_ranges[low].first == bucket) {
			for (size_t i = cache->component_ranges[low].start;
			     i < cache->component_ranges[low].end; ++i) {
				Binding *b = cache->component_entries[i];
				if (b->guest.length > path_len)
					continue;
				if (b->guest.length < path_len && path[b->guest.length] != '/')
					continue;
				if (fast_strncmp(b->guest.path, path, b->guest.length) == 0)
					return b;
			}
		}
		/* The root binding is shorter than every indexed candidate. */
		return cache->root_binding;
	}

	/* Keep the established behavior for small sets or if index allocation
	 * failed / the binding set contained a noncanonical entry. */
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
		if (fast_strncmp(b->guest.path, path, b->guest.length) == 0)
			return b;
	}
	return NULL;
}

static void print_bindings(const Tracee *restrict tracee) {
	if (UNLIKELY(!tracee->fs->bindings.guest))
		return;
	const Binding *binding;
	CIRCLEQ_FOREACH_(tracee, binding, GUEST) {
		if (compare_paths(binding->host.path, binding->guest.path) == PATHS_ARE_EQUAL)
			note(tracee, INFO, USER, "binding = %s", binding->host.path);
		else
			note(tracee, INFO, USER, "binding = %s:%s", binding->host.path, binding->guest.path);
	}
}

Binding *get_binding(const Tracee *restrict tracee, Side side, const char path[PATH_MAX]) {
	if (UNLIKELY(!tracee || !path || path[0] != '/'))
		return NULL;
	if (side == GUEST) {
		size_t path_len = fast_strlen(path);
		Binding *b = find_best_prefix(tracee, path, path_len);
		if (LIKELY(b))
			return b;
	}
	Binding *binding;
	size_t path_len = fast_strlen(path);
	CIRCLEQ_FOREACH_(tracee, binding, side) {
		const Path *ref = (side == GUEST) ? &binding->guest : &binding->host;
		Comparison cmp = compare_paths2(ref->path, ref->length, path, path_len);
		if (cmp == PATHS_ARE_EQUAL || cmp == PATH1_IS_PREFIX)
			return binding;
	}
	return NULL;
}

const char *get_path_binding(const Tracee *restrict tracee, Side side, const char path[PATH_MAX]) {
	const Binding *b = get_binding(tracee, side, path);
	return UNLIKELY(!b) ? NULL : (side == GUEST ? b->guest.path : b->host.path);
}

const char *get_root(const Tracee *restrict tracee) {
	if (UNLIKELY(!tracee || !tracee->fs))
		return NULL;
	BindingCache *cache = get_binding_cache(tracee);
	if (LIKELY(cache && cache->cached_root))
		return cache->cached_root;
	const Binding *binding;
	if (tracee->fs->bindings.guest && !CIRCLEQ_EMPTY(tracee->fs->bindings.guest)) {
		binding = CIRCLEQ_LAST(tracee->fs->bindings.guest);
	} else if (tracee->fs->bindings.pending && !CIRCLEQ_EMPTY(tracee->fs->bindings.pending)) {
		binding = CIRCLEQ_LAST(tracee->fs->bindings.pending);
	} else {
		return NULL;
	}
	if (UNLIKELY(compare_paths(binding->guest.path, "/") != PATHS_ARE_EQUAL))
		return NULL;
	if (LIKELY(cache))
		cache->cached_root = binding->host.path;
	return binding->host.path;
}

int substitute_binding(const Tracee *restrict tracee, Side side, char path[PATH_MAX]) {
	const Binding *binding = get_binding(tracee, side, path);
	if (UNLIKELY(!binding))
		return -ENOENT;
	if (!binding->need_substitution)
		return 0;
	const Path *orig = (side == GUEST) ? &binding->guest : &binding->host;
	const Path *repl = (side == GUEST) ? &binding->host  : &binding->guest;
	substitute_path_prefix(path, orig->length, repl->path, repl->length);
	return 1;
}

void remove_binding_from_all_lists(const Tracee *restrict tracee, Binding *restrict binding) {
	invalidate_binding_cache(tracee);
	if (IS_LINKED(binding, link.pending))
		CIRCLEQ_REMOVE_(tracee, binding, pending);
	if (IS_LINKED(binding, link.guest))
		CIRCLEQ_REMOVE_(tracee, binding, guest);
	if (IS_LINKED(binding, link.host))
		CIRCLEQ_REMOVE_(tracee, binding, host);
}

static void insort_binding(const Tracee *restrict tracee, Side side, Binding *restrict binding) {
	if (side == GUEST)
		invalidate_binding_cache(tracee);
	Binding *iterator, *prev = NULL, *next = CIRCLEQ_FIRST(HEAD(tracee, side));
	CIRCLEQ_FOREACH_(tracee, iterator, side) {
		const Path *bp = (side == GUEST || side == PENDING) ? &binding->guest : &binding->host;
		const Path *ip = (side == GUEST || side == PENDING) ? &iterator->guest : &iterator->host;
		Comparison cmp = compare_paths2(bp->path, bp->length, ip->path, ip->length);
		if (cmp == PATHS_ARE_EQUAL) {
			if (side == HOST) {
				prev = iterator;
				break;
			}
			if (tracee->verbose > 0 && getenv("PROOT_IGNORE_MISSING_BINDINGS") == NULL)
				note(tracee, WARNING, USER, "duplicate binding, keeping last: %s", bp->path);
			/* Keep the covered layer alive after its list references are removed. */
			binding->covered = talloc_reference(binding, iterator);
			CIRCLEQ_INSERT_AFTER_(tracee, iterator, binding, side);
			remove_binding_from_all_lists(tracee, iterator);
			return;
		}
		if (cmp == PATH1_IS_PREFIX)
			prev = iterator;
		if (cmp == PATH2_IS_PREFIX && next == CIRCLEQ_FIRST(HEAD(tracee, side)))
			next = iterator;
	}
	if (prev)
		CIRCLEQ_INSERT_AFTER_(tracee, prev, binding, side);
	else if (next != CIRCLEQ_FIRST(HEAD(tracee, side)))
		CIRCLEQ_INSERT_BEFORE_(tracee, next, binding, side);
	else
		CIRCLEQ_INSERT_HEAD_(tracee, binding, side);
}

static void insort_binding2(const Tracee *restrict tracee, Binding *restrict binding) {
	binding->need_substitution = (compare_paths(binding->host.path, binding->guest.path) != PATHS_ARE_EQUAL);
	insort_binding(tracee, GUEST, binding);
	insort_binding(tracee, HOST, binding);
}

void remove_binding_and_restore_covered(const Tracee *restrict tracee,
					Binding *restrict binding) {
	Binding *covered = binding->covered;

	remove_binding_from_all_lists(tracee, binding);
	if (covered != NULL)
		insort_binding2(tracee, covered);
}

Binding *insort_binding4(const Tracee *restrict tracee, const TALLOC_CTX *restrict ctx,
                         const char *host, const char *guest,
                         BindingMountKind mount_kind) {
	Binding *b = talloc_zero(ctx, Binding);
	if (UNLIKELY(!b))
		return NULL;
	fast_memcpy(b->host.path, host, fast_strlen(host) + 1);
	fast_memcpy(b->guest.path, guest, fast_strlen(guest) + 1);
	b->host.length = fast_strlen(host);
	b->guest.length = fast_strlen(guest);
	b->mount_kind = mount_kind;
	insort_binding2(tracee, b);
	return b;
}

Binding *insort_binding3(const Tracee *restrict tracee, const TALLOC_CTX *restrict ctx,
                         const char *host, const char *guest) {
	return insort_binding4(tracee, ctx, host, guest, BINDING_MOUNT_NONE);
}

Binding *copy_binding(const Tracee *tracee, const TALLOC_CTX *context,
                     const Binding *binding, const char *guest_path) {
	bool readonly = binding->readonly;
	bool source_readonly = binding->source_readonly;
	unsigned long mount_flags = binding->mount_flags;
	unsigned long source_mount_flags = binding->source_mount_flags;
	Binding *copy = insort_binding4(tracee, context, binding->host.path,
				       guest_path, binding->mount_kind);
	if (copy != NULL) {
		copy->readonly = readonly;
		copy->source_readonly = source_readonly;
		copy->mount_flags = mount_flags;
		copy->source_mount_flags = source_mount_flags;
	}
	return copy;
}

/* A list can outlive its tracee attachment during chroot or unshare. */
#define DEFINE_BINDING_DESTRUCTOR(side) \
static int remove_##side##_bindings(Bindings *bindings) { \
	Binding *b = CIRCLEQ_FIRST(bindings); \
	while (b != (void *)bindings) { \
		Binding *next = CIRCLEQ_NEXT(b, link.side); \
		CIRCLEQ_REMOVE(bindings, b, link.side); \
		b->link.side.cqe_next = NULL; \
		b->link.side.cqe_prev = NULL; \
		talloc_unlink(bindings, b); \
		b = next; \
	} \
	return 0; \
}
DEFINE_BINDING_DESTRUCTOR(pending)
DEFINE_BINDING_DESTRUCTOR(guest)
DEFINE_BINDING_DESTRUCTOR(host)
#undef DEFINE_BINDING_DESTRUCTOR

Binding *new_binding(Tracee *restrict tracee, const char *host, const char *guest, bool must_exist) {
	if (UNLIKELY(!tracee->fs->bindings.pending)) {
		tracee->fs->bindings.pending = talloc_zero(tracee->fs, Bindings);
		if (UNLIKELY(!tracee->fs->bindings.pending))
			return NULL;
		CIRCLEQ_INIT(tracee->fs->bindings.pending);
		talloc_set_destructor(tracee->fs->bindings.pending, remove_pending_bindings);
	}
	Binding *b = talloc_zero(tracee->ctx, Binding);
	if (UNLIKELY(!b))
		return NULL;
	int st;
	/* /proc/self/... 必须在 syscall 时按 tracee 自己的 pid 解析，
	 * 不能在初始化时用 realpath() 解析成 proot 的 pid。 */
	if (strncmp(host, "/proc/self", strlen("/proc/self")) == 0
	    && (host[strlen("/proc/self")] == '/' || host[strlen("/proc/self")] == '\0')) {
		if (strnlen(host, PATH_MAX) >= PATH_MAX) {
			if (must_exist && getenv("PROOT_IGNORE_MISSING_BINDINGS") == NULL)
				note(tracee, WARNING, INTERNAL, "can't sanitize binding \"%s\": %s",
					host, strerror(ENAMETOOLONG));
			goto fail;
		}
		strcpy(b->host.path, host);
		st = 0;
	} else {
		st = realpath2(tracee->reconf.tracee, b->host.path, host, true);
		if (st < 0 && must_exist && getenv("PROOT_IGNORE_MISSING_BINDINGS") == NULL) {
			note(tracee, WARNING, INTERNAL, "bad binding: %s", host);
			goto fail;
		}
	}
	b->host.length = fast_strlen(b->host.path);
	if (!guest)
		guest = host;
	char base[PATH_MAX] = "/";
	if (guest[0] != '/') {
		if (getcwd2(tracee->reconf.tracee, base) < 0)
			goto fail;
	}
	if (join_paths(2, b->guest.path, base, guest) < 0)
		goto fail;
	b->guest.length = fast_strlen(b->guest.path);
	insort_binding(tracee, PENDING, b);
	return b;
fail:
	TALLOC_FREE(b);
	return NULL;
}

static void initialize_binding(Tracee *restrict tracee, Binding *restrict b) {
	if (compare_paths(b->guest.path, "/") != PATHS_ARE_EQUAL) {
		char path[PATH_MAX];
		fast_memcpy(path, b->guest.path, fast_strlen(b->guest.path) + 1);
		size_t len = fast_strlen(path);
		int deref = !(len > 0 && path[len-1] == '!');
		if (!deref)
			path[len-1] = 0;
		fast_memcpy(b->guest.path, "/", 2);
		struct stat st;
		int bst = lstat(b->host.path, &st);
		/* /dev/std* 这类 host 是 symlink/magic link 时，build_glue()
		 * 无法用 mknod 复现符号链接，统一降级为普通文件占位。 */
		tracee->glue_type = (bst < 0 || S_ISBLK(st.st_mode) || S_ISCHR(st.st_mode)
				     || S_ISLNK(st.st_mode))
			? S_IFREG : (st.st_mode & S_IFMT);
		/* host 源是目录但 guest 目标是符号链接时，保留字面目标路径，
		 * 否则绑定会注册到链接指向的真实路径，stat 字面目标仍是链接。 */
		if (bst >= 0 && S_ISDIR(st.st_mode))
			deref = false;
		if (canonicalize(tracee, path, deref, b->guest.path, 0) < 0)
			return;
		chop_finality(b->guest.path);
		tracee->glue_type = 0;
	}
	b->guest.length = fast_strlen(b->guest.path);
	insort_binding2(tracee, b);
}

static void add_induced_bindings(Tracee *restrict tracee, const Binding *restrict new_binding) {
	if (UNLIKELY(!tracee->reconf.tracee))
		return;
	char path[PATH_MAX];
	fast_memcpy(path, new_binding->host.path, fast_strlen(new_binding->host.path) + 1);
	if (detranslate_path(tracee->reconf.tracee, path, NULL) < 0)
		return;
	Binding *old;
	CIRCLEQ_FOREACH_(tracee->reconf.tracee, old, GUEST) {
		Comparison cmp = compare_paths(path, old->guest.path);
		if (cmp != PATH1_IS_PREFIX)
			continue;
		size_t pre = fast_strlen(path);
		if (pre == 1)
			pre = 0;
		char path2[PATH_MAX];
		if (join_paths(2, path2, new_binding->guest.path, old->guest.path + pre) < 0)
			continue;
		Binding *ind = talloc_zero(tracee->ctx, Binding);
		if (UNLIKELY(!ind))
			continue;
		fast_memcpy(ind->host.path, old->host.path, fast_strlen(old->host.path) + 1);
		fast_memcpy(ind->guest.path, path2, fast_strlen(path2) + 1);
		ind->host.length = fast_strlen(ind->host.path);
		ind->guest.length = fast_strlen(ind->guest.path);
		insort_binding2(tracee, ind);
	}
}

int initialize_bindings(Tracee *restrict tracee) {
	assert(get_root(tracee) != NULL);
	assert(tracee->fs->bindings.pending != NULL);
	tracee->fs->bindings.guest = talloc_zero(tracee->fs, Bindings);
	tracee->fs->bindings.host  = talloc_zero(tracee->fs, Bindings);
	if (UNLIKELY(!tracee->fs->bindings.guest || !tracee->fs->bindings.host))
		return -1;
	CIRCLEQ_INIT(tracee->fs->bindings.guest);
	CIRCLEQ_INIT(tracee->fs->bindings.host);
	talloc_set_destructor(tracee->fs->bindings.guest, remove_guest_bindings);
	talloc_set_destructor(tracee->fs->bindings.host,  remove_host_bindings);
	Binding *b, *prev;
	for (b = CIRCLEQ_LAST(tracee->fs->bindings.pending);
	     b != (void*)tracee->fs->bindings.pending;
	     b = prev) {
		prev = CIRCLEQ_PREV(b, link.pending);
		initialize_binding(tracee, b);
		add_induced_bindings(tracee, b);
	}
	build_guest_binding_cache(tracee);
	TALLOC_FREE(tracee->fs->bindings.pending);
	if (tracee->verbose > 0)
		print_bindings(tracee);
	return 0;
}
