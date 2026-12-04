/* libproc socket ownership: same-UID processes and their TCP/UDP descriptors.
 * Compile against SDK libproc.h/sys/proc_info.h; never reproduce their ABI.
 * Official behavior reference (no implementation copied): Apple XNU
 * bsd/kern/proc_info.c: proc_security_policy, proc_pidfdinfo, fill_fileinfo;
 * bsd/kern/socket_info.c: fill_socketinfo (opaque IDs, network-order
 * inpcb ports, address unions and generation count);
 * libsyscall/wrappers/libproc/libproc.c. Sources:
 * https://github.com/apple-oss-distributions/xnu
 */
#include <libproc.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "flow_attribution.h"

static void observation_error(struct egrio_report *report) {
    if (errno == EPERM || errno == EACCES) { report->flags |= PERMISSION; report->permission_denied++; }
    else if (errno == ESRCH || errno == EBADF || errno == ENOENT || errno == ENOTSOCK) {
        report->raced++;
    }
    else { report->flags |= SYSCALL_ERROR; report->syscall_errors++; }
}
static void taint_candidates(struct egrio_candidate *candidates, uint32_t from, uint32_t to) {
    for (uint32_t i = from; i < to; ++i) {
        candidates[i].flags |= TAINTED;
        candidates[i].path_offset = 0;
        candidates[i].path_len = 0;
    }
}
static int process_identity(pid_t pid, struct proc_bsdinfo *identity, struct egrio_report *report) {
    memset(identity, 0, sizeof(*identity)); errno = 0;
    int count = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, identity, (int)sizeof(*identity));
    if (count != (int)sizeof(*identity)) { observation_error(report); return 0; }
    if (identity->pbi_pid != (uint32_t)pid || identity->pbi_uid != geteuid()) {
        report->raced++; return 0;
    }
    return 1;
}
static int process_path(pid_t pid, char path[EGRIO_PATH_CAP], uint32_t *out_len, struct egrio_report *report) {
    int result = egrio_flow_path(pid, path);
    if (result == 0) { observation_error(report); return 0; }
    if (result < 0) { report->flags |= SYSCALL_ERROR; report->syscall_errors++; return 0; }
    *out_len = (uint32_t)result;
    return 1;
}
static int socket_candidate(pid_t pid, int fd, const struct egrio_query *queries, uint32_t query_count,
    struct egrio_candidate *candidate, struct egrio_report *report) {
    struct socket_fdinfo info; memset(&info, 0, sizeof(info)); errno = 0;
    int count = proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, &info, (int)sizeof(info));
    if (count != (int)sizeof(info)) { observation_error(report); return -1; }
    const struct socket_info *socket = &info.psi;
    if (socket->soi_family != AF_INET && socket->soi_family != AF_INET6) return 0;
    const struct in_sockinfo *inet;
    if (socket->soi_kind == SOCKINFO_TCP && socket->soi_protocol == IPPROTO_TCP) {
        inet = &socket->soi_proto.pri_tcp.tcpsi_ini;
    } else if (socket->soi_kind == SOCKINFO_IN && socket->soi_protocol == IPPROTO_UDP) {
        inet = &socket->soi_proto.pri_in;
    } else return 0;
    uint32_t protocol = (uint32_t)socket->soi_protocol;
    uint16_t local_port = ntohs((uint16_t)inet->insi_lport);
    if (queries && !egrio_flow_requested(queries, query_count, protocol, local_port)) return 0;
    memset(candidate, 0, sizeof(*candidate));
    candidate->pid = candidate->owner_pid = (uint32_t)pid; candidate->fd = (uint32_t)fd;
    candidate->protocol = protocol;
    candidate->socket_id = socket->soi_so;
    candidate->socket_generation = inet->insi_gencnt;
    candidate->local.port = local_port;
    candidate->remote.port = ntohs((uint16_t)inet->insi_fport);
    if (socket->soi_options & SO_REUSEPORT) candidate->flags |= REUSE_PORT;
    if (socket->soi_options & SO_REUSEADDR) candidate->flags |= REUSE_ADDR;
    if (info.pfi.fi_status & PROC_FP_SHARED) candidate->flags |= SHARED;
    if (socket->soi_kind == SOCKINFO_TCP) candidate->tcp_state = (uint32_t)socket->soi_proto.pri_tcp.tcpsi_state;
    if ((inet->insi_vflag & (INI_IPV4|INI_IPV6)) == (INI_IPV4|INI_IPV6)) candidate->flags |= DUAL_STACK;
    if ((inet->insi_vflag & INI_IPV4) && !(inet->insi_vflag & INI_IPV6)) {
        candidate->local.family = candidate->remote.family = 4;
        memcpy(candidate->local.address, &inet->insi_laddr.ina_46.i46a_addr4, 4);
        memcpy(candidate->remote.address, &inet->insi_faddr.ina_46.i46a_addr4, 4);
    } else if (inet->insi_vflag & INI_IPV6) {
        candidate->local.family = candidate->remote.family = 6;
        memcpy(candidate->local.address, &inet->insi_laddr.ina_6, 16);
        memcpy(candidate->remote.address, &inet->insi_faddr.ina_6, 16);
        candidate->local.scope_id = candidate->remote.scope_id = inet->insi_v6.in6_ifindex;
    } else return 0;
    return 1;
}
static int same_socket(const struct egrio_candidate *a, const struct egrio_candidate *b) {
    return a->socket_id == b->socket_id && a->socket_generation == b->socket_generation &&
        a->protocol == b->protocol && a->flags == b->flags && a->tcp_state == b->tcp_state &&
        memcmp(&a->local, &b->local, sizeof(a->local)) == 0 && memcmp(&a->remote, &b->remote, sizeof(a->remote)) == 0;
}

struct socket_scratch {
    int pids[EGRIO_MAX_PIDS];
    struct proc_fdinfo fds[EGRIO_MAX_FDS];
};
static pthread_key_t scratch_key;
static pthread_once_t scratch_once = PTHREAD_ONCE_INIT;
static int scratch_key_error;
static void create_scratch_key(void) {
    scratch_key_error = pthread_key_create(&scratch_key, free);
}

int egrio_macos_scan_sockets(const struct egrio_query *queries, uint32_t query_count, uint64_t budget_ns,
    struct egrio_candidate *candidates, uint32_t capacity,
    uint8_t *paths, uint32_t paths_capacity, struct egrio_report *report,
    cancel_fn cancelled, void *context) {
    if (!report) return -1;
    uint64_t started = egrio_flow_clock();
    if (!egrio_flow_begin(report, queries, query_count, candidates, capacity, paths, paths_capacity)) return -1;
    uint64_t deadline = egrio_flow_deadline(started, budget_ns);
    uint32_t paths_used = 0;
    if (egrio_flow_stop(report, deadline, cancelled, context)) goto done;
    pthread_once(&scratch_once, create_scratch_key);
    struct socket_scratch *scratch = scratch_key_error ? NULL : egrio_flow_scratch(scratch_key, sizeof(*scratch));
    if (!scratch) { report->flags |= SYSCALL_ERROR; report->syscall_errors++; goto done; }
    int *pids = scratch->pids;
    struct proc_fdinfo *fds = scratch->fds;
    errno = 0;
    int bytes = proc_listpids(PROC_UID_ONLY, (uint32_t)geteuid(), pids, (int)(EGRIO_MAX_PIDS*sizeof(*pids)));
    if (bytes <= 0 || bytes % (int)sizeof(*pids) != 0) { report->flags |= SYSCALL_ERROR; report->syscall_errors++; goto done; }
    if ((uint32_t)bytes >= EGRIO_MAX_PIDS*sizeof(*pids)) report->flags |= LIMIT_PIDS;
    uint32_t pid_count = (uint32_t)bytes/(uint32_t)sizeof(*pids);
    if (pid_count > EGRIO_MAX_PIDS) pid_count=EGRIO_MAX_PIDS;
    /* Most processes hold no requested socket, so each costs one descriptor
     * listing plus one call per socket: the listing takes the remaining
     * capacity at once (the kernel copies only the open descriptors, so no
     * size query first), and the process identity is read only once a
     * candidate exists, then again after the candidates are re-verified. */
    for (uint32_t p=0; p<pid_count; ++p) {
        if (egrio_flow_stop(report, deadline, cancelled, context)) break;
        pid_t pid = pids[p]; if (pid <= 0) continue;
        struct proc_bsdinfo before, after;
        report->pids_scanned++;
        uint32_t remaining = EGRIO_MAX_FDS - report->fds_scanned;
        if (!remaining) { report->flags |= LIMIT_FDS; break; }
        errno = 0;
        int returned = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, (int)(remaining*sizeof(*fds)));
        if (returned < 0 || (returned == 0 && errno != 0) || returned % (int)sizeof(*fds) != 0 ||
            (uint32_t)returned > remaining*sizeof(*fds)) {
            observation_error(report);
            if (report->flags & SYSCALL_ERROR) goto done;
            continue;
        }
        uint32_t count = (uint32_t)returned/(uint32_t)sizeof(*fds);
        if (count >= remaining) report->flags |= LIMIT_FDS;
        uint32_t base = report->candidate_count;
        for (uint32_t f=0; f<count; ++f) {
            if (egrio_flow_stop(report, deadline, cancelled, context)) goto done;
            report->fds_scanned++;
            if (fds[f].proc_fdtype != PROX_FDTYPE_SOCKET || fds[f].proc_fd < 0) continue;
            struct egrio_candidate candidate;
            int result = socket_candidate(pid, fds[f].proc_fd, queries, query_count, &candidate, report);
            if (report->flags & SYSCALL_ERROR) { report->candidate_count = base; goto done; }
            if (result <= 0) continue;
            if (report->candidate_count == capacity) { report->flags |= LIMIT_CANDIDATES; goto done; }
            candidates[report->candidate_count++] = candidate;
        }
        if (report->candidate_count == base) continue;
        char path_before[EGRIO_PATH_CAP], path_after[EGRIO_PATH_CAP];
        uint32_t len_before = 0, len_after = 0;
        if (egrio_flow_stop(report, deadline, cancelled, context)) { report->candidate_count=base; break; }
        if (!process_identity(pid, &before, report)) {
            if (report->flags & SYSCALL_ERROR) { report->candidate_count=base; goto done; }
            taint_candidates(candidates, base, report->candidate_count);
            continue;
        }
        for (uint32_t current=base; current<report->candidate_count; ++current) {
            candidates[current].start_sec=before.pbi_start_tvsec; candidates[current].start_usec=before.pbi_start_tvusec;
        }
        if (!process_path(pid, path_before, &len_before, report)) {
            if (report->flags & SYSCALL_ERROR) { report->candidate_count=base; goto done; }
            taint_candidates(candidates, base, report->candidate_count);
            continue;
        }
        uint32_t write=base;
        int any_clean = 0;
        for (uint32_t current=base; current<report->candidate_count; ++current) {
            if (egrio_flow_stop(report, deadline, cancelled, context)) { report->candidate_count=base; goto done; }
            struct egrio_candidate prev = candidates[current];
            struct egrio_candidate verified;
            int matched = 0;
            /* A concurrent fork/exec in `pid` transiently flips PROC_FP_SHARED on
             * the same kernel socket (soi_so + insi_gencnt); re-read until two
             * back-to-back observations agree or the socket identity changes. */
            for (int attempt = 0; attempt < 3; ++attempt) {
                int result = socket_candidate(pid, (int)prev.fd, NULL, 0, &verified, report);
                if (report->flags & SYSCALL_ERROR) { report->candidate_count=base; goto done; }
                if (result < 0) { matched = -1; break; }
                if (result == 0) break;
                verified.start_sec = prev.start_sec;
                verified.start_usec = prev.start_usec;
                if (same_socket(&prev, &verified)) { matched = 1; break; }
                if (verified.socket_id != prev.socket_id || verified.socket_generation != prev.socket_generation) break;
                prev = verified;
                if (attempt == 1) usleep(200);
            }
            if (matched != 1) {
                if (matched == 0) report->raced++;
                prev.flags |= TAINTED;
                prev.path_offset = 0;
                prev.path_len = 0;
                candidates[write++] = prev;
                continue;
            }
            any_clean = 1;
            candidates[write++]=verified;
        }
        report->candidate_count=write;
        if (!any_clean) continue;
        if (egrio_flow_stop(report, deadline, cancelled, context)) { report->candidate_count=base; break; }
        if (!process_path(pid, path_after, &len_after, report) || !process_identity(pid,&after,report)) {
            if (report->flags & SYSCALL_ERROR) { report->candidate_count=base; goto done; }
            taint_candidates(candidates, base, report->candidate_count);
            continue;
        }
        if (before.pbi_start_tvsec != after.pbi_start_tvsec || before.pbi_start_tvusec != after.pbi_start_tvusec ||
            len_before != len_after || memcmp(path_before, path_after, len_after) != 0) {
            report->raced++;
            taint_candidates(candidates, base, report->candidate_count);
            continue;
        }
        uint32_t path_offset = 0;
        int interned = egrio_flow_intern_path(paths, paths_capacity, &paths_used, path_after, len_after, &path_offset);
        if (interned < 0) { report->candidate_count=base; report->flags |= LIMIT_CANDIDATES; goto done; }
        if (interned == 0) { report->candidate_count=base; report->flags |= SYSCALL_ERROR; report->syscall_errors++; continue; }
        for (uint32_t current=base; current<report->candidate_count; ++current) {
            if (!(candidates[current].flags & TAINTED)) {
                candidates[current].path_offset = path_offset;
                candidates[current].path_len = len_after;
            }
        }
    }
done:
    report->elapsed_ns=egrio_flow_clock()-started;
    return report->flags & SYSCALL_ERROR ? -1 : 0;
}
