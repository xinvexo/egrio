/* Read-only kernel network statistics: the process a flow works for when that
 * is not the holder of a descriptor. API/format basis: Apple's XNU
 * bsd/net/ntstat.h (nstat_msg_hdr, nstat_msg_add_all_srcs,
 * nstat_msg_get_src_description, nstat_msg_src_description,
 * nstat_tcp_descriptor, nstat_udp_descriptor), bsd/net/ntstat.c
 * (nstat_client_handle_add_all, nstat_client_handle_get_src_description,
 * nstat_accumulate_msg, nstat_tcp_copy_descriptor),
 * bsd/kern/uipc_socket.c so_set_effective_pid and
 * bsd/sys/proc_info_private.h proc_uniqidentifierinfo. No implementation
 * copied. https://github.com/apple-oss-distributions/xnu
 * The control socket is the SDK's (sys/kern_control.h, sys/sys_domain.h); the
 * messages on it and the unique-identifier flavor are absent from the public
 * SDK. Keep their decoding here, outside Rust's bridge ABI; reject truncated
 * or contradictory records. Other libproc identities use SDK structures.
 *
 * One poll lists every flow this user may see with its owner and, when the
 * owner opened it for another process (a privileged setsockopt), that
 * process. Two kinds of flow are published. A userland flow
 * (Network.framework's own TCP or UDP) has no BSD socket and no descriptor:
 * the poll is the only record of it. A kernel flow is a BSD socket, whose
 * holder the descriptor scan names; it is published only when it works for
 * another process, under its tuple, which the holder's descriptor shares.
 *
 * The kernel names both processes by PID and by an identifier that is never
 * reused. A process is published only while its PID still carries the
 * identifier of the flow and belongs to this user. Every flow is settled
 * alone and never raises a source-wide flag: a userland flow that cannot be
 * verified is dropped, and a socket is published as working for an unverified
 * process (TAINTED), which keeps its flows unknown instead of naming the
 * holder. Only an unusable poll, the budget or cancellation make the whole
 * pass incomplete, and then nothing is published.
 */
#include <libproc.h>
#include <sys/proc_info.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/sys_domain.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "flow_attribution.h"

#define CONTROL_NAME "com.apple.network.statistics"
/* A request yields at most 100 descriptions of up to 512 bytes; the control's
 * own 8 KiB of receive space would drop most of them unseen. */
#define RECEIVE_SPACE (256 * 1024)
#define MESSAGE_SUCCESS 0u
#define MESSAGE_ERROR 1u
#define MESSAGE_ADD_ALL_SOURCES 1002u
#define MESSAGE_GET_DESCRIPTION 1005u
#define MESSAGE_DESCRIPTION 10003u
#define PROVIDER_TCP_KERNEL 2u
#define PROVIDER_TCP_USERLAND 3u
#define PROVIDER_UDP_KERNEL 4u
#define PROVIDER_UDP_USERLAND 5u
/* The flows are read by one poll, not announced one by one. */
#define FILTER_SUPPRESS_SOURCE_ADDED UINT64_C(0x100000)
/* A request that takes its answer in parts, and a reply with parts left. */
#define FLAG_CONTINUATION 2u
#define ALL_SOURCES UINT64_MAX
#define POLL_CONTEXT UINT64_C(0x6567726966) /* Any value the requests agree on. */
/* proc_info_private.h PROC_PIDUNIQIDENTIFIERINFO. */
#define UNIQUE_IDENTIFIER_FLAVOR 17

struct message_header {
    uint64_t context;
    uint32_t type;
    uint16_t length, flags;
};
struct add_all_sources {
    struct message_header header;
    uint64_t filter, events;
    uint32_t provider;
    int32_t target_pid;
    uint8_t target_uuid[16];
};
struct get_description {
    struct message_header header;
    uint64_t source;
};
struct description {
    struct message_header header;
    uint64_t source, event_flags;
    uint32_t provider;
    uint8_t reserved[4];
};
union flow_address {
    struct sockaddr_in v4;
    struct sockaddr_in6 v6;
};
/* The descriptors up to the last field read here; the kernel's are longer
 * and have grown at their end from release to release. */
struct tcp_descriptor {
    uint64_t owner_unique_id, effective_unique_id, start_timestamp, timestamp;
    uint64_t rx_transfer_size, tx_transfer_size, activity[3];
    uint32_t ifindex, state, sndbufsize, sndbufused, rcvbufsize, rcvbufused;
    uint32_t txunacked, txwindow, txcwindow, traffic_class, traffic_mgt_flags;
    uint32_t owner_pid, effective_pid;
    union flow_address local, remote;
};
struct udp_descriptor {
    uint64_t owner_unique_id, effective_unique_id, start_timestamp, timestamp;
    uint64_t activity[3];
    union flow_address local, remote;
    uint32_t ifindex, rcvbufsize, rcvbufused, traffic_class, owner_pid;
    char name[64];
    uint32_t effective_pid;
};
struct unique_identifier {
    uint8_t uuid[16];
    uint64_t unique_id, parent_unique_id;
    int32_t version, parent_version;
    uint64_t reserved[2];
};
#define TCP_DESCRIPTOR_BYTES (offsetof(struct tcp_descriptor, remote) + sizeof(union flow_address))
#define UDP_DESCRIPTOR_BYTES (offsetof(struct udp_descriptor, effective_pid) + sizeof(uint32_t))
_Static_assert(sizeof(struct message_header) == 16, "statistics header size");
_Static_assert(sizeof(struct add_all_sources) == 56, "statistics subscription size");
_Static_assert(sizeof(struct get_description) == 24, "statistics request size");
_Static_assert(sizeof(struct description) == 40, "statistics description prefix size");
_Static_assert(sizeof(union flow_address) == 28, "statistics address size");
_Static_assert(offsetof(struct tcp_descriptor, owner_pid) == 116, "TCP owner offset");
_Static_assert(offsetof(struct tcp_descriptor, local) == 124, "TCP endpoint offset");
_Static_assert(TCP_DESCRIPTOR_BYTES == 180, "TCP descriptor prefix size");
_Static_assert(offsetof(struct udp_descriptor, local) == 56, "UDP endpoint offset");
_Static_assert(offsetof(struct udp_descriptor, owner_pid) == 128, "UDP owner offset");
_Static_assert(UDP_DESCRIPTOR_BYTES == 200, "UDP descriptor prefix size");
_Static_assert(sizeof(struct unique_identifier) == 56, "unique identifier size");

static int unavailable(struct egrio_report *report) {
    report->flags |= SYSCALL_ERROR;
    report->syscall_errors++;
    return -1;
}

/* An address the kernel has not filled yet has no family. */
static int endpoint(const union flow_address *address, struct egrio_endpoint *out) {
    memset(out, 0, sizeof(*out));
    if (address->v4.sin_family == AF_INET) {
        out->family = 4;
        out->port = ntohs(address->v4.sin_port);
        memcpy(out->address, &address->v4.sin_addr, 4);
        return 1;
    }
    if (address->v6.sin6_family == AF_INET6) {
        out->family = 6;
        out->port = ntohs(address->v6.sin6_port);
        out->scope_id = address->v6.sin6_scope_id;
        memcpy(out->address, &address->v6.sin6_addr, 16);
        return 1;
    }
    return 0;
}

int egrio_parse_statistics(const uint8_t *bytes, size_t length, uint64_t context,
    const struct egrio_query *queries, uint32_t query_count,
    struct egrio_flow_row *rows, uint32_t capacity, uint32_t *count, int *more,
    struct egrio_report *report) {
    if (!report) return -1;
    if (!bytes || !count || !more || (rows && (!queries || query_count == 0 || capacity == 0))) return unavailable(report);
    int finished = 0;
    for (size_t offset = 0; offset < length;) {
        struct message_header header;
        if (length - offset < sizeof(header)) return unavailable(report);
        memcpy(&header, bytes + offset, sizeof(header));
        if (header.length < sizeof(header) || header.length > length - offset) return unavailable(report);
        const uint8_t *message = bytes + offset;
        offset += header.length;
        if (header.type == MESSAGE_ERROR) return unavailable(report);
        if (header.type == MESSAGE_SUCCESS) {
            if (header.context != context) continue;
            finished = 1;
            *more = (header.flags & FLAG_CONTINUATION) != 0;
            continue;
        }
        if (header.type != MESSAGE_DESCRIPTION || !rows) continue;
        struct description description;
        if (header.length < sizeof(description)) return unavailable(report);
        memcpy(&description, message, sizeof(description));
        const uint8_t *data = message + sizeof(description);
        const size_t data_length = header.length - sizeof(description);
        struct egrio_flow_row row = {0};
        union flow_address local, remote;
        uint32_t effective_pid;
        uint64_t effective_unique_id;
        if (description.provider == PROVIDER_TCP_KERNEL || description.provider == PROVIDER_TCP_USERLAND) {
            struct tcp_descriptor descriptor;
            if (data_length < TCP_DESCRIPTOR_BYTES) return unavailable(report);
            memcpy(&descriptor, data, TCP_DESCRIPTOR_BYTES);
            row.protocol = IPPROTO_TCP;
            row.userland = description.provider == PROVIDER_TCP_USERLAND;
            row.owner_pid = descriptor.owner_pid;
            row.owner_unique_id = descriptor.owner_unique_id;
            effective_pid = descriptor.effective_pid;
            effective_unique_id = descriptor.effective_unique_id;
            local = descriptor.local;
            remote = descriptor.remote;
        } else if (description.provider == PROVIDER_UDP_KERNEL || description.provider == PROVIDER_UDP_USERLAND) {
            struct udp_descriptor descriptor;
            if (data_length < UDP_DESCRIPTOR_BYTES) return unavailable(report);
            memcpy(&descriptor, data, UDP_DESCRIPTOR_BYTES);
            row.protocol = IPPROTO_UDP;
            row.userland = description.provider == PROVIDER_UDP_USERLAND;
            row.owner_pid = descriptor.owner_pid;
            row.owner_unique_id = descriptor.owner_unique_id;
            effective_pid = descriptor.effective_pid;
            effective_unique_id = descriptor.effective_unique_id;
            local = descriptor.local;
            remote = descriptor.remote;
        } else continue;
        // A flow that works for its own owner names it again, or nobody.
        const int delegated = effective_pid != 0 && effective_pid != row.owner_pid;
        row.effective_pid = delegated ? effective_pid : row.owner_pid;
        row.effective_unique_id = delegated ? effective_unique_id : row.owner_unique_id;
        if (row.owner_pid == 0 || !endpoint(&local, &row.local)) continue;
        if (!egrio_flow_requested(queries, query_count, row.protocol, row.local.port)) continue;
        if (!endpoint(&remote, &row.remote)) memset(&row.remote, 0, sizeof(row.remote));
        // A flow without a descriptor is told from the others by both endpoints.
        if (row.userland && row.remote.port == 0) continue;
        if (*count == capacity) {
            report->flags |= LIMIT_CANDIDATES;
            return -1;
        }
        rows[(*count)++] = row;
        report->statistics_rows++;
    }
    return finished;
}

static int open_statistics(struct egrio_report *report) {
    int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd < 0) return unavailable(report);
    struct ctl_info info = {0};
    strlcpy(info.ctl_name, CONTROL_NAME, sizeof(info.ctl_name));
    struct sockaddr_ctl address = {0};
    address.sc_len = sizeof(address);
    address.sc_family = AF_SYSTEM;
    address.ss_sysaddr = AF_SYS_CONTROL;
    int space = RECEIVE_SPACE;
    int opened = ioctl(fd, CTLIOCGINFO, &info) == 0;
    address.sc_id = info.ctl_id;
    if (!opened || connect(fd, (const struct sockaddr *)&address, sizeof(address)) != 0 ||
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &space, sizeof(space)) != 0) {
        close(fd);
        return unavailable(report);
    }
    return fd;
}

/* The kernel answers within the request's own send; the wait only bounds a
 * reply that never comes. */
static int receive(int fd, uint8_t *bytes, size_t *length, struct egrio_report *report,
    uint64_t deadline, cancel_fn cancelled, void *context) {
    for (;;) {
        if (egrio_flow_stop(report, deadline, cancelled, context)) return -1;
        struct pollfd readable = {.fd = fd, .events = POLLIN};
        int ready = poll(&readable, 1, 5);
        if (ready < 0 && errno != EINTR) return unavailable(report);
        if (ready <= 0) continue;
        ssize_t received = recv(fd, bytes, EGRIO_STATISTICS_DATAGRAM, 0);
        if (received <= 0) return unavailable(report);
        *length = (size_t)received;
        return 0;
    }
}

/* Sends one request and reads to the reply that ends it. */
static int request(int fd, const void *message, size_t message_length, uint8_t *bytes,
    const struct egrio_query *queries, uint32_t query_count,
    struct egrio_flow_row *rows, uint32_t *count, int *more, struct egrio_report *report,
    uint64_t deadline, cancel_fn cancelled, void *context) {
    if (send(fd, message, message_length, 0) != (ssize_t)message_length) return unavailable(report);
    for (;;) {
        size_t length = 0;
        if (receive(fd, bytes, &length, report, deadline, cancelled, context) != 0) return -1;
        int finished = egrio_parse_statistics(bytes, length, POLL_CONTEXT, queries, query_count,
            rows, EGRIO_MAX_CANDIDATES, count, more, report);
        if (finished) return finished < 0 ? -1 : 0;
    }
}

static int queried(const struct egrio_query *queries, uint32_t count, uint32_t protocol) {
    for (uint32_t i = 0; i < count; ++i) if (queries[i].protocol == protocol) return 1;
    return 0;
}

int egrio_macos_poll_statistics(const struct egrio_query *queries, uint32_t query_count,
    struct egrio_flow_row *rows, uint8_t *bytes, uint32_t *count, struct egrio_report *report,
    uint64_t deadline, cancel_fn cancelled, void *context) {
    *count = 0;
    int fd = open_statistics(report);
    if (fd < 0) return -1;
    static const struct { uint32_t protocol, provider; } providers[] = {
        {IPPROTO_TCP, PROVIDER_TCP_KERNEL}, {IPPROTO_TCP, PROVIDER_TCP_USERLAND},
        {IPPROTO_UDP, PROVIDER_UDP_KERNEL}, {IPPROTO_UDP, PROVIDER_UDP_USERLAND},
    };
    int result = 0, more = 0;
    for (size_t p = 0; p < sizeof(providers) / sizeof(providers[0]) && result == 0; ++p) {
        if (!queried(queries, query_count, providers[p].protocol)) continue;
        struct add_all_sources subscription = {0};
        subscription.header.context = POLL_CONTEXT;
        subscription.header.type = MESSAGE_ADD_ALL_SOURCES;
        subscription.header.length = sizeof(subscription);
        subscription.filter = FILTER_SUPPRESS_SOURCE_ADDED;
        subscription.provider = providers[p].provider;
        result = request(fd, &subscription, sizeof(subscription), bytes, NULL, 0, NULL, count, &more,
            report, deadline, cancelled, context);
    }
    for (more = 1; result == 0 && more;) {
        struct get_description poll_all = {0};
        poll_all.header.context = POLL_CONTEXT;
        poll_all.header.type = MESSAGE_GET_DESCRIPTION;
        poll_all.header.length = sizeof(poll_all);
        poll_all.header.flags = FLAG_CONTINUATION;
        poll_all.source = ALL_SOURCES;
        more = 0;
        result = request(fd, &poll_all, sizeof(poll_all), bytes, queries, query_count, rows, count, &more,
            report, deadline, cancelled, context);
    }
    close(fd);
    return result;
}

/* A flow's own failure is counted for diagnostics only; see the file comment. */
static void row_failure(struct egrio_report *report) {
    if (errno == EPERM || errno == EACCES) report->permission_denied++;
    else if (errno == ESRCH) report->raced++;
    else report->syscall_errors++;
}
static int same_process(pid_t pid, uint64_t unique_id, int32_t *version, struct egrio_report *report) {
    struct unique_identifier identifier;
    errno = 0;
    if (proc_pidinfo(pid, UNIQUE_IDENTIFIER_FLAVOR, 0, &identifier, (int)sizeof(identifier)) != (int)sizeof(identifier)) {
        row_failure(report);
        return 0;
    }
    if (identifier.unique_id != unique_id) { report->raced++; return 0; }
    *version = identifier.version;
    return 1;
}
/* The process a flow works for, read while its PID carries the identifier the
 * kernel recorded and before it runs another program. Returns 0 when it
 * cannot be verified, -1 once the path arena is full. */
static int flow_process(const struct egrio_flow_row *row, struct egrio_candidate *candidate,
    uint8_t *paths, uint32_t paths_capacity, uint32_t *paths_used, struct egrio_report *report) {
    const pid_t pid = (pid_t)row->effective_pid;
    int32_t before = 0, after = 0;
    report->pids_scanned++;
    if (!same_process(pid, row->effective_unique_id, &before, report)) return 0;
    struct proc_bsdinfo info;
    memset(&info, 0, sizeof(info));
    errno = 0;
    if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, (int)sizeof(info)) != (int)sizeof(info)) {
        row_failure(report);
        return 0;
    }
    // The statistics are system-wide; publication is still restricted to our UID.
    if (info.pbi_uid != geteuid()) { report->permission_denied++; return 0; }
    char path[EGRIO_PATH_CAP];
    int path_len = egrio_flow_path(pid, path);
    if (path_len <= 0) { row_failure(report); return 0; }
    if (!same_process(pid, row->effective_unique_id, &after, report)) return 0;
    if (before != after) { report->raced++; return 0; }
    uint32_t path_offset = 0;
    int interned = egrio_flow_intern_path(paths, paths_capacity, paths_used, path, (uint32_t)path_len, &path_offset);
    if (interned <= 0) return interned;
    candidate->start_sec = info.pbi_start_tvsec;
    candidate->start_usec = info.pbi_start_tvusec;
    candidate->path_offset = path_offset;
    candidate->path_len = (uint32_t)path_len;
    return 1;
}
static int unique_row(const struct egrio_flow_row *rows, uint32_t count, const struct egrio_flow_row *row) {
    uint32_t matches = 0;
    for (uint32_t n = 0; n < count; ++n) {
        if (rows[n].protocol == row->protocol && rows[n].userland == row->userland &&
            memcmp(&rows[n].local, &row->local, sizeof(row->local)) == 0 &&
            memcmp(&rows[n].remote, &row->remote, sizeof(row->remote)) == 0) matches++;
    }
    return matches == 1;
}

struct statistics_scratch {
    struct egrio_flow_row rows[EGRIO_MAX_CANDIDATES];
    uint8_t bytes[EGRIO_STATISTICS_DATAGRAM];
};
static pthread_key_t scratch_key;
static pthread_once_t scratch_once = PTHREAD_ONCE_INIT;
static int scratch_key_error;
static void create_scratch_key(void) {
    scratch_key_error = pthread_key_create(&scratch_key, free);
}

static void publish(const struct egrio_flow_row *rows, uint32_t count,
    struct egrio_candidate *candidates, uint32_t capacity,
    uint8_t *paths, uint32_t paths_capacity, struct egrio_report *report,
    uint64_t deadline, cancel_fn cancelled, void *context) {
    uint32_t paths_used = 0;
    for (uint32_t i = 0; i < count; ++i) {
        if (egrio_flow_stop(report, deadline, cancelled, context)) return;
        const struct egrio_flow_row *row = &rows[i];
        // A socket its holder uses for itself is the descriptor scan's alone.
        if (!row->userland && row->effective_pid == row->owner_pid) continue;
        if (report->candidate_count == capacity) { report->flags |= LIMIT_CANDIDATES; return; }
        struct egrio_candidate *candidate = &candidates[report->candidate_count];
        memset(candidate, 0, sizeof(*candidate));
        candidate->pid = row->effective_pid;
        candidate->owner_pid = row->owner_pid;
        candidate->protocol = row->protocol;
        candidate->flags = row->userland ? USERLAND_FLOW : DELEGATE;
        candidate->local = row->local;
        candidate->remote = row->remote;
        int verified = 0;
        if (unique_row(rows, count, row)) {
            verified = flow_process(row, candidate, paths, paths_capacity, &paths_used, report);
            if (verified < 0) { report->flags |= LIMIT_CANDIDATES; return; }
        } else report->raced++;
        if (!verified) {
            if (row->userland) continue;
            candidate->flags |= TAINTED;
        }
        report->candidate_count++;
    }
}

int egrio_macos_scan_statistics(const struct egrio_query *queries, uint32_t query_count, uint64_t budget_ns,
    struct egrio_candidate *candidates, uint32_t capacity,
    uint8_t *paths, uint32_t paths_capacity, struct egrio_report *report,
    cancel_fn cancelled, void *context) {
    if (!report) return -1;
    uint64_t started = egrio_flow_clock();
    if (!egrio_flow_begin(report, queries, query_count, candidates, capacity, paths, paths_capacity)) return -1;
    uint64_t deadline = egrio_flow_deadline(started, budget_ns);
    pthread_once(&scratch_once, create_scratch_key);
    struct statistics_scratch *scratch = scratch_key_error ? NULL : egrio_flow_scratch(scratch_key, sizeof(*scratch));
    uint32_t count = 0;
    if (!scratch) unavailable(report);
    else if (!egrio_flow_stop(report, deadline, cancelled, context) &&
        egrio_macos_poll_statistics(queries, query_count, scratch->rows, scratch->bytes, &count, report,
            deadline, cancelled, context) == 0) {
        publish(scratch->rows, count, candidates, capacity, paths, paths_capacity, report, deadline, cancelled, context);
    }
    // A partial observation is never published; Rust then knows holders alone.
    if (report->flags) report->candidate_count = 0;
    report->elapsed_ns = egrio_flow_clock() - started;
    return report->flags ? -1 : 0;
}
