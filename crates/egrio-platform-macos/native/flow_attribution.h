#ifndef EGRIO_FLOW_ATTRIBUTION_H
#define EGRIO_FLOW_ATTRIBUTION_H
/* Rust bridge ABI shared by the two flow-ownership sources: socket_scan.c
 * (libproc descriptors: the process that holds a flow's socket) and
 * statistics_scan.c (the kernel's network statistics: the process a flow
 * works for when that is not a descriptor's holder). Each source fills its
 * own candidates and report. */
#include <libproc.h>
#include <pthread.h>
#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
#define EGRIO_MAX_PIDS 4096u
#define EGRIO_MAX_FDS 65536u
#define EGRIO_MAX_CANDIDATES 2048u
#define EGRIO_PATH_CAP 4096u
#define EGRIO_PATHS_CAP (256u * 1024u)
/* Four times ntstat.h's NSTAT_MAX_MSG_SIZE, the most the kernel sends at once. */
#define EGRIO_STATISTICS_DATAGRAM (16u * 1024u)
#define EGRIO_MAX_BUDGET_NS UINT64_C(100000000)
/* Report flags: any flag makes that source's observation incomplete. */
#define LIMIT_PIDS 1u
#define LIMIT_FDS 2u
#define LIMIT_CANDIDATES 4u
#define TIMED_OUT 8u
#define CANCELLED 16u
#define PERMISSION 32u
#define RACED 64u
#define SYSCALL_ERROR 128u
/* Candidate flags. */
#define REUSE_PORT 1u
#define REUSE_ADDR 2u
#define SHARED 4u
#define DUAL_STACK 8u
#define USERLAND_FLOW 16u
#define TAINTED 32u
/* Not a flow's holder but the process a socket works for: `pid` and the path
 * are that process's, and the endpoints are the socket's, which the holder's
 * descriptor reports as well. With TAINTED the process is unverified. */
#define DELEGATE 64u

struct egrio_query { uint32_t protocol; uint16_t local_port; uint16_t reserved; };
struct egrio_endpoint { uint8_t address[16]; uint32_t family; uint32_t scope_id; uint16_t port; uint16_t reserved; };
struct egrio_candidate {
    uint64_t start_sec, start_usec, socket_id, socket_generation;
    uint32_t pid, fd, protocol, flags, tcp_state, owner_pid;
    struct egrio_endpoint local, remote;
    uint32_t path_offset, path_len;
};
struct egrio_report {
    uint64_t elapsed_ns;
    uint32_t flags, pids_scanned, fds_scanned, permission_denied, raced;
    uint32_t candidate_count, syscall_errors, statistics_rows;
};
/* A flow of a requested port in the kernel's statistics. A `userland` flow
 * has no BSD socket. The effective process is the one the flow works for: its
 * owner unless the kernel recorded a delegate. A unique ID is never reused. */
struct egrio_flow_row {
    uint64_t owner_unique_id, effective_unique_id;
    uint32_t protocol, userland, owner_pid, effective_pid;
    struct egrio_endpoint local, remote;
};
typedef int (*cancel_fn)(void *);
_Static_assert(PROC_PIDPATHINFO_MAXSIZE <= EGRIO_PATH_CAP, "SDK path limit exceeds bridge capacity");
_Static_assert(sizeof(struct egrio_endpoint) == 28, "unexpected bridge endpoint ABI");
_Static_assert(sizeof(struct egrio_candidate) == 120, "unexpected bridge candidate ABI");
_Static_assert(sizeof(struct egrio_report) == 40, "unexpected bridge report ABI");
_Static_assert(sizeof(struct egrio_flow_row) == 88, "unexpected statistics row ABI");

/* Helpers shared by both sources (flow_shared.c). */
uint64_t egrio_flow_clock(void);
uint64_t egrio_flow_deadline(uint64_t started, uint64_t budget_ns);
int egrio_flow_begin(struct egrio_report *, const struct egrio_query *, uint32_t,
    const struct egrio_candidate *, uint32_t, const uint8_t *, uint32_t);
int egrio_flow_stop(struct egrio_report *, uint64_t, cancel_fn, void *);
int egrio_flow_requested(const struct egrio_query *, uint32_t, uint32_t, uint16_t);
int egrio_flow_path(pid_t, char[EGRIO_PATH_CAP]);
int egrio_flow_intern_path(uint8_t *paths, uint32_t paths_capacity, uint32_t *paths_used,
    const char *path, uint32_t len, uint32_t *out_offset);
/* The key's destructor owns the allocation until the scanning thread exits. */
void *egrio_flow_scratch(pthread_key_t key, size_t size);

/* Bridge entry points. */
size_t egrio_macos_flow_candidate_size(void);
int egrio_macos_scan_sockets(const struct egrio_query *, uint32_t, uint64_t,
    struct egrio_candidate *, uint32_t, uint8_t *, uint32_t, struct egrio_report *, cancel_fn, void *);
int egrio_macos_scan_statistics(const struct egrio_query *, uint32_t, uint64_t,
    struct egrio_candidate *, uint32_t, uint8_t *, uint32_t, struct egrio_report *, cancel_fn, void *);
/* One poll: the flows of the requested ports into `rows` (room for
 * EGRIO_MAX_CANDIDATES), each datagram read into `bytes` (room for
 * EGRIO_STATISTICS_DATAGRAM), until the clock reaches `deadline`. */
int egrio_macos_poll_statistics(const struct egrio_query *queries, uint32_t query_count,
    struct egrio_flow_row *rows, uint8_t *bytes, uint32_t *count, struct egrio_report *report,
    uint64_t deadline, cancel_fn cancelled, void *context);
/* Decodes one datagram of the poll `context`, appending the flows of the
 * requested ports to `rows` (none are decoded without `rows`). Returns 1 at
 * the reply that ends a request, with `*more` set when the kernel keeps
 * further flows for another request; 0 while datagrams follow; -1 after
 * flagging the report. */
int egrio_parse_statistics(const uint8_t *bytes, size_t length, uint64_t context,
    const struct egrio_query *queries, uint32_t query_count,
    struct egrio_flow_row *rows, uint32_t capacity, uint32_t *count, int *more,
    struct egrio_report *report);
#endif
