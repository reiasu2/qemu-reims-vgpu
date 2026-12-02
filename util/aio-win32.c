/*
 * QEMU aio implementation
 *
 * Copyright IBM Corp., 2008
 * Copyright Red Hat Inc., 2012
 *
 * Authors:
 *  Anthony Liguori   <aliguori@us.ibm.com>
 *  Paolo Bonzini     <pbonzini@redhat.com>
 *
 * This work is licensed under the terms of the GNU GPL, version 2.  See
 * the COPYING file in the top-level directory.
 *
 * Contributions after 2012-01-13 are licensed under the terms of the
 * GNU GPL, version 2 or (at your option) any later version.
 */

#include "qemu/osdep.h"
#include "block/block.h"
#include "qemu/main-loop.h"
#include "qemu/lockcnt.h"
#include "qemu/queue.h"
#include "qemu/sockets.h"
#include "qemu/rcu_queue.h"
#include "qemu/error-report.h"
#include "system/iothread.h"
#include "trace.h"

struct AioHandler {
    EventNotifier *e;
    IOHandler *io_read;
    IOHandler *io_write;
    EventNotifierHandler *io_notify;
    AioPollFn *io_poll;
    IOHandler *io_poll_ready;
    EventNotifierHandler *io_poll_begin;
    EventNotifierHandler *io_poll_end;
    GPollFD pfd;
    bool deleted;
    bool poll_started;
    bool poll_dispatching;
    bool poll_recheck;
    bool poll_notifier_pending;
    bool poll_dispatched;
    void *opaque;
    int64_t poll_ns;
    QLIST_ENTRY(AioHandler) node;
    QLIST_ENTRY(AioHandler) node_poll;
    QLIST_ENTRY(AioHandler) node_ready;
    QLIST_ENTRY(AioHandler) node_deleted;
};

bool aio_poll_disabled(AioContext *ctx)
{
    return qatomic_read(&ctx->poll_disable_cnt);
}

static void aio_add_poll_handler(AioContext *ctx, AioHandler *node)
{
    if (!node->io_poll) {
        qatomic_inc(&ctx->poll_disable_cnt);
    } else if (node->io_notify == NULL || node->e != &ctx->notifier) {
        QLIST_INSERT_HEAD(&ctx->poll_aio_handlers, node, node_poll);
    }
}

static void aio_remove_fd_handler(AioContext *ctx, AioHandler *node)
{
    if (!node->io_poll) {
        qatomic_dec(&ctx->poll_disable_cnt);
    }
    QLIST_SAFE_REMOVE(node, node_poll);

    /*
     * If the GSource is in the process of being destroyed then
     * g_source_remove_poll() causes an assertion failure.  Skip
     * removal in that case, because glib cleans up its state during
     * destruction anyway.
     */
    if (node->io_notify && !g_source_is_destroyed(&ctx->source)) {
        g_source_remove_poll(&ctx->source, &node->pfd);
    }

    /* If aio_poll is in progress, just mark the node as deleted */
    if (qemu_lockcnt_count(&ctx->list_lock)) {
        qatomic_set(&node->deleted, true);
        node->pfd.revents = 0;
        QLIST_INSERT_HEAD_RCU(&ctx->deleted_aio_handlers, node, node_deleted);
    } else {
        /* Otherwise, delete it for real.  We can't just mark it as
         * deleted because deleted nodes are only cleaned up after
         * releasing the list_lock.
         */
        QLIST_REMOVE(node, node);
        g_free(node);
    }
}

void aio_set_fd_handler(AioContext *ctx,
                        int fd,
                        IOHandler *io_read,
                        IOHandler *io_write,
                        AioPollFn *io_poll,
                        IOHandler *io_poll_ready,
                        void *opaque)
{
    AioHandler *old_node;
    AioHandler *node = NULL;
    SOCKET s;

    if (!fd_is_socket(fd)) {
        error_report("fd=%d is not a socket, AIO implementation is missing", fd);
        return;
    }

    s = _get_osfhandle(fd);
    if (!io_poll_ready) {
        io_poll = NULL;
    }

    qemu_lockcnt_lock(&ctx->list_lock);
    QLIST_FOREACH(old_node, &ctx->aio_handlers, node) {
        if (old_node->pfd.fd == s && !old_node->io_notify &&
            !old_node->deleted) {
            break;
        }
    }

    if (io_read || io_write || io_poll) {
        HANDLE event;
        long bitmask = 0;

        /* Alloc and insert if it's not already there */
        node = g_new0(AioHandler, 1);
        node->pfd.fd = s;

        node->e = &ctx->notifier;

        /* Update handler with latest information */
        node->opaque = opaque;
        node->io_read = io_read;
        node->io_write = io_write;
        node->io_poll = io_poll;
        node->io_poll_ready = io_poll_ready;

        if (io_read) {
            node->pfd.events |= G_IO_IN;
            bitmask |= FD_READ | FD_ACCEPT | FD_CLOSE;
        }

        if (io_write) {
            node->pfd.events |= G_IO_OUT;
            bitmask |= FD_WRITE | FD_CONNECT;
        }

        aio_add_poll_handler(ctx, node);
        QLIST_INSERT_HEAD_RCU(&ctx->aio_handlers, node, node);
        event = event_notifier_get_handle(&ctx->notifier);
        qemu_socket_select_nofail(fd, event, bitmask);
    }
    if (old_node) {
        aio_remove_fd_handler(ctx, old_node);
    }

    qemu_lockcnt_unlock(&ctx->list_lock);
    aio_notify(ctx);
}

void aio_set_event_notifier(AioContext *ctx,
                            EventNotifier *e,
                            EventNotifierHandler *io_notify,
                            AioPollFn *io_poll,
                            EventNotifierHandler *io_poll_ready)
{
    AioHandler *old_node;

    qemu_lockcnt_lock(&ctx->list_lock);
    QLIST_FOREACH(old_node, &ctx->aio_handlers, node) {
        if (old_node->e == e && old_node->io_notify && !old_node->deleted) {
            break;
        }
    }
    if (old_node) {
        aio_remove_fd_handler(ctx, old_node);
    }

    if (io_notify) {
        AioHandler *node = g_new0(AioHandler, 1);

        node->e = e;
        node->opaque = e;
        node->pfd.fd = (uintptr_t)event_notifier_get_handle(e);
        node->pfd.events = G_IO_IN;
        node->io_notify = io_notify;
        node->io_poll = io_poll_ready ? io_poll : NULL;
        node->io_poll_ready = (IOHandler *)io_poll_ready;
        aio_add_poll_handler(ctx, node);
        QLIST_INSERT_HEAD_RCU(&ctx->aio_handlers, node, node);
        g_source_add_poll(&ctx->source, &node->pfd);
    }

    qemu_lockcnt_unlock(&ctx->list_lock);
    aio_notify(ctx);
}

void aio_set_event_notifier_poll(AioContext *ctx,
                                 EventNotifier *notifier,
                                 EventNotifierHandler *io_poll_begin,
                                 EventNotifierHandler *io_poll_end)
{
    AioHandler *node;

    qemu_lockcnt_lock(&ctx->list_lock);
    QLIST_FOREACH(node, &ctx->aio_handlers, node) {
        if (node->e != notifier || !node->io_notify || node->deleted) {
            continue;
        }
        node->io_poll_begin = io_poll_begin;
        node->io_poll_end = io_poll_end;
        break;
    }
    qemu_lockcnt_unlock(&ctx->list_lock);
    aio_notify(ctx);
}

static void aio_add_poll_ready_handler(AioHandlerList *ready_list,
                                       AioHandler *node)
{
    /* A nested aio_poll() may have found the same handler ready. */
    QLIST_SAFE_REMOVE(node, node_ready);
    QLIST_INSERT_HEAD(ready_list, node, node_ready);
}

/* Called by the AioContext thread with list_lock held. */
static bool poll_stop(AioContext *ctx, AioHandlerList *ready_list)
{
    AioHandler *node;
    bool progress = false;

    ctx->poll_started = false;
    QLIST_FOREACH(node, &ctx->poll_aio_handlers, node_poll) {
        EventNotifierHandler *end = node->poll_started ? node->io_poll_end
                                                       : NULL;

        node->poll_started = false;
        if (end) {
            end(node->e);
        }
        /* Catch work published while guest notifications were suppressed. */
        if (!ready_list && !end) {
            continue;
        }
        if (node->poll_dispatching) {
            /*
             * Do not recursively dispatch a handler already on the call
             * stack. Remember to recheck once the outer callback returns,
             * and wake the current inner wait without signaling node->e.
             */
            if (end && node->io_poll(node->opaque)) {
                node->poll_recheck = true;
                progress = true;
            }
        } else if (node->io_poll(node->opaque)) {
            if (ready_list) {
                aio_add_poll_ready_handler(ready_list, node);
                progress = true;
            } else {
                /* GLib dispatches the event notifier, not poll callbacks. */
                event_notifier_set(node->e);
            }
        }
    }
    return progress;
}

static bool aio_select(AioContext *ctx)
{
    static struct timeval tv0;
    AioHandler *node;
    bool have_select_revents = false;
    fd_set rfds, wfds;

    /*
     * We have to walk very carefully in case aio_set_fd_handler is
     * called while we're walking.
     */
    qemu_lockcnt_inc(&ctx->list_lock);

    /* fill fd sets */
    FD_ZERO(&rfds);
    FD_ZERO(&wfds);
    QLIST_FOREACH_RCU(node, &ctx->aio_handlers, node) {
        if (!qatomic_read(&node->deleted) && node->io_read) {
            FD_SET ((SOCKET)node->pfd.fd, &rfds);
        }
        if (!qatomic_read(&node->deleted) && node->io_write) {
            FD_SET ((SOCKET)node->pfd.fd, &wfds);
        }
    }

    if (select(0, &rfds, &wfds, NULL, &tv0) > 0) {
        QLIST_FOREACH_RCU(node, &ctx->aio_handlers, node) {
            node->pfd.revents = 0;
            if (FD_ISSET(node->pfd.fd, &rfds)) {
                node->pfd.revents |= G_IO_IN;
                have_select_revents = true;
            }

            if (FD_ISSET(node->pfd.fd, &wfds)) {
                node->pfd.revents |= G_IO_OUT;
                have_select_revents = true;
            }
        }
    }

    qemu_lockcnt_dec(&ctx->list_lock);
    return have_select_revents;
}

bool aio_prepare(AioContext *ctx)
{
    bool ready = false;

    if (ctx->poll_started) {
        qemu_lockcnt_lock(&ctx->list_lock);
        ready = poll_stop(ctx, NULL);
        qemu_lockcnt_unlock(&ctx->list_lock);
    }
    return aio_select(ctx) || ready;
}

bool aio_pending(AioContext *ctx)
{
    AioHandler *node;
    bool result = false;

    /*
     * We have to walk very carefully in case aio_set_fd_handler is
     * called while we're walking.
     */
    qemu_lockcnt_inc(&ctx->list_lock);
    QLIST_FOREACH_RCU(node, &ctx->aio_handlers, node) {
        if (qatomic_read(&node->deleted)) {
            continue;
        }
        if (node->pfd.revents && node->io_notify) {
            result = true;
            break;
        }

        if ((node->pfd.revents & G_IO_IN) && node->io_read) {
            result = true;
            break;
        }
        if ((node->pfd.revents & G_IO_OUT) && node->io_write) {
            result = true;
            break;
        }
    }

    qemu_lockcnt_dec(&ctx->list_lock);
    return result;
}

static void aio_free_deleted_handlers(AioContext *ctx)
{
    AioHandler *node;

    if (QLIST_EMPTY_RCU(&ctx->deleted_aio_handlers) ||
        !qemu_lockcnt_dec_if_lock(&ctx->list_lock)) {
        return;
    }

    while ((node = QLIST_FIRST(&ctx->deleted_aio_handlers))) {
        QLIST_REMOVE(node, node_deleted);
        QLIST_SAFE_REMOVE(node, node_ready);
        QLIST_REMOVE(node, node);
        g_free(node);
    }
    qemu_lockcnt_inc_and_unlock(&ctx->list_lock);
}

static bool aio_dispatch_handlers(AioContext *ctx, HANDLE event,
                                  bool track_poll)
{
    AioHandler *node;
    bool progress = false;
    AioHandler *tmp;

    /*
     * We have to walk very carefully in case aio_set_fd_handler is
     * called while we're walking.
     */
    QLIST_FOREACH_SAFE_RCU(node, &ctx->aio_handlers, node, tmp) {
        int revents = node->pfd.revents;

        if (!qatomic_read(&node->deleted) && node->io_notify &&
            (revents || (HANDLE)node->pfd.fd == event)) {
            node->pfd.revents = 0;
            if (node->poll_dispatching &&
                (node->io_poll_begin || node->io_poll_end)) {
                if (event_notifier_test_and_clear(node->e)) {
                    node->poll_notifier_pending = true;
                }
                continue;
            }
            QLIST_SAFE_REMOVE(node, node_ready);
            node->poll_dispatched |= track_poll;
            node->io_notify(node->e);

            /* aio_notify() does not count as progress */
            if (node->e != &ctx->notifier) {
                progress = true;
            }
        }

        if (!qatomic_read(&node->deleted) &&
            (node->io_read || node->io_write)) {
            node->pfd.revents = 0;
            if (revents & (G_IO_IN | G_IO_OUT)) {
                QLIST_SAFE_REMOVE(node, node_ready);
                node->poll_dispatched |= track_poll;
            }
            if ((revents & G_IO_IN) && node->io_read) {
                node->io_read(node->opaque);
                progress = true;
            }
            if ((revents & G_IO_OUT) && node->io_write) {
                node->io_write(node->opaque);
                progress = true;
            }

            /* if the next select() will return an event, we have progressed */
            if (event == event_notifier_get_handle(&ctx->notifier)) {
                WSANETWORKEVENTS ev;
                WSAEnumNetworkEvents(node->pfd.fd, event, &ev);
                if (ev.lNetworkEvents) {
                    progress = true;
                }
            }
        }
    }

    return progress;
}

void aio_dispatch(AioContext *ctx)
{
    qemu_lockcnt_inc(&ctx->list_lock);
    aio_bh_poll(ctx);
    aio_dispatch_handlers(ctx, INVALID_HANDLE_VALUE, false);
    aio_free_deleted_handlers(ctx);
    qemu_lockcnt_dec(&ctx->list_lock);
    timerlistgroup_run_timers(&ctx->tlg);
}

static bool try_poll_mode(AioContext *ctx, AioHandlerList *ready_list,
                          int64_t *timeout)
{
    int64_t start, max_ns;
    bool progress = false;
    bool polled = false;

    qemu_lockcnt_lock(&ctx->list_lock);
    max_ns = qemu_soonest_timeout(*timeout, ctx->poll_ns);
    if ((!max_ns && !ctx->poll_started) || !ctx->poll_max_ns ||
        aio_poll_disabled(ctx) ||
        QLIST_EMPTY(&ctx->poll_aio_handlers)) {
        qemu_lockcnt_unlock(&ctx->list_lock);
        return false;
    }

    trace_run_poll_handlers_begin(ctx, max_ns, *timeout);
    start = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    ctx->poll_started = true;

    for (;;) {
        AioHandler *node;

        QLIST_FOREACH(node, &ctx->poll_aio_handlers, node_poll) {
            if (node->poll_dispatching) {
                continue;
            }
            /* Notifier and poll callbacks can be registered separately. */
            if (!node->poll_started && (node->io_poll_begin ||
                                        node->io_poll_end)) {
                node->poll_started = true;
                if (node->io_poll_begin) {
                    node->io_poll_begin(node->e);
                }
            }
            if (node->io_poll(node->opaque)) {
                aio_add_poll_ready_handler(ready_list, node);
                progress = true;
            }
        }
        polled = true;
        qemu_lockcnt_unlock(&ctx->list_lock);

        if (progress) {
            *timeout = 0;
            break;
        }
        /* IOCP schedules completions as BHs. Exit spin without sleeping. */
        if (qatomic_read(&ctx->notified)) {
            *timeout = 0;
            break;
        }
        if (!max_ns ||
            qemu_clock_get_ns(QEMU_CLOCK_REALTIME) - start >= max_ns) {
            break;
        }

        qemu_lockcnt_lock(&ctx->list_lock);
        if (!ctx->poll_max_ns || aio_poll_disabled(ctx)) {
            polled = false;
            qemu_lockcnt_unlock(&ctx->list_lock);
            break;
        }
    }

    trace_run_poll_handlers_end(ctx, progress, *timeout);
    return polled;
}

static bool aio_dispatch_poll_ready(AioContext *ctx, AioHandlerList *ready_list,
                                    bool track_poll)
{
    AioHandler *node;
    bool progress = false;

    while ((node = QLIST_FIRST(ready_list))) {
        QLIST_SAFE_REMOVE(node, node_ready);
        if (qatomic_read(&node->deleted)) {
            continue;
        }
        /* Suppress recursive dispatch if the callback calls aio_poll(). */
        node->poll_dispatching = true;
        node->poll_dispatched |= track_poll;
        node->io_poll_ready(node->opaque);
        node->poll_dispatching = false;
        if (node->poll_recheck || node->poll_notifier_pending) {
            bool recheck = node->poll_recheck;
            bool notifier_pending = node->poll_notifier_pending;

            node->poll_recheck = false;
            node->poll_notifier_pending = false;
            qemu_lockcnt_lock(&ctx->list_lock);
            if (!qatomic_read(&node->deleted) &&
                (notifier_pending ||
                 (recheck && !node->poll_started && node->io_poll &&
                  node->io_poll(node->opaque)))) {
                event_notifier_set(node->e);
            }
            qemu_lockcnt_unlock(&ctx->list_lock);
        }
        progress = true;
    }
    return progress;
}

static void adjust_polling_time(AioContext *ctx, int64_t block_ns)
{
    int64_t old = ctx->poll_ns;

    if (block_ns > old) {
        ctx->poll_ns = old > ctx->poll_max_ns / ctx->poll_grow
            ? ctx->poll_max_ns : MAX(block_ns, old * ctx->poll_grow);
        trace_poll_grow(ctx, old, ctx->poll_ns);
    } else if (block_ns < old / ctx->poll_shrink) {
        ctx->poll_ns = old / ctx->poll_shrink;
        trace_poll_shrink(ctx, old, ctx->poll_ns);
    }
}

static void update_handler_poll_times(AioContext *ctx, int64_t block_ns,
                                      bool bh_progress)
{
    AioHandler *node;
    int64_t max_poll_ns = -1;
    bool enabled;

    qemu_lockcnt_lock(&ctx->list_lock);
    enabled = ctx->poll_max_ns && !aio_poll_disabled(ctx);
    QLIST_FOREACH(node, &ctx->poll_aio_handlers, node_poll) {
        bool active = bh_progress || node->poll_dispatched;

        node->poll_dispatched = false;
        if (!enabled) {
            continue;
        }
        if (active) {
            /* BH completions are not associated with a particular handler. */
            node->poll_ns = node->poll_ns
                ? node->poll_ns - (node->poll_ns >> ctx->poll_weight) +
                  (block_ns >> ctx->poll_weight)
                : block_ns;
            if (node->poll_ns > ctx->poll_max_ns) {
                node->poll_ns = 0;
            }
            max_poll_ns = MAX(max_poll_ns, node->poll_ns);
        } else if (node->poll_ns) {
            node->poll_ns = block_ns <= ctx->poll_max_ns - node->poll_ns
                ? node->poll_ns + block_ns : 0;
        }
    }
    if (max_poll_ns >= 0) {
        adjust_polling_time(ctx, max_poll_ns);
    }
    qemu_lockcnt_unlock(&ctx->list_lock);
}

bool aio_poll(AioContext *ctx, bool blocking)
{
    AioHandlerList ready_list = QLIST_HEAD_INITIALIZER(ready_list);
    AioHandler *node;
    HANDLE events[MAXIMUM_WAIT_OBJECTS];
    HANDLE event;
    bool progress = false;
    bool bh_progress = false;
    bool polled = false;
    bool have_select_revents;
    bool first = true;
    bool track_poll;
    bool use_notify_me;
    unsigned count = 0;
    int64_t start = 0;
    int64_t dispatch_time = 0;
    int64_t timeout;

    /*
     * There cannot be two concurrent aio_poll calls for the same AioContext (or
     * an aio_poll concurrent with a GSource prepare/check/dispatch callback).
     * We rely on this below to avoid slow locked accesses to ctx->notify_me.
     *
     * aio_poll() may only be called in the AioContext's thread. iohandler_ctx
     * is special in that it runs in the main thread, but that thread's context
     * is qemu_aio_context.
     */
    assert(in_aio_context_home_thread(ctx == iohandler_get_aio_context() ?
                                      qemu_get_aio_context() : ctx));
    qemu_lockcnt_inc(&ctx->list_lock);
    /* Nested polls must leave the outer poll's dispatch marks intact. */
    track_poll = blocking && qatomic_read(&ctx->poll_max_ns) &&
                 qemu_lockcnt_count(&ctx->list_lock) == 1;
    if (track_poll) {
        start = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
    }
    have_select_revents = aio_select(ctx);
    timeout = blocking && !have_select_revents ? aio_compute_timeout(ctx) : 0;

    if (qatomic_read(&ctx->poll_max_ns) && (timeout || ctx->poll_started)) {
        polled = try_poll_mode(ctx, &ready_list, &timeout);
    }

    if (timeout) {
        timeout = qatomic_read(&ctx->notified) ? 0 : aio_compute_timeout(ctx);
    }
    if (ctx->poll_started &&
        (timeout || !polled || !qatomic_read(&ctx->poll_max_ns) ||
         aio_poll_disabled(ctx))) {
        bool stopped_ready;

        qemu_lockcnt_lock(&ctx->list_lock);
        stopped_ready = poll_stop(ctx, &ready_list);
        qemu_lockcnt_unlock(&ctx->list_lock);
        if (stopped_ready) {
            timeout = 0;
        }
    }

    /* Check Windows events even when polling has already found work. */
    QLIST_FOREACH_RCU(node, &ctx->aio_handlers, node) {
        if (!qatomic_read(&node->deleted) && node->io_notify &&
            (!node->poll_dispatching ||
             (!node->io_poll_begin && !node->io_poll_end))) {
            assert(count < MAXIMUM_WAIT_OBJECTS);
            events[count++] = (HANDLE)node->pfd.fd;
        }
    }
    /* ctx->notifier is always registered. */
    assert(count > 0);

    use_notify_me = timeout != 0;
    if (use_notify_me) {
        qatomic_set(&ctx->notify_me, qatomic_read(&ctx->notify_me) + 2);
        /* Pairs with smp_mb() in aio_notify(). */
        smp_mb();
        if (qatomic_read(&ctx->notified)) {
            timeout = 0;
        }
    }

    /* Multiple iterations, all of them non-blocking except the first,
     * may be necessary to process all pending events.  After the first
     * iteration ctx->notify_me will be decremented.
     */
    do {
        int wait_ms = first ? qemu_timeout_ns_to_ms(timeout) : 0;
        DWORD ret = WaitForMultipleObjects(count, events, FALSE, wait_ms);

        if (first) {
            if (use_notify_me) {
                qatomic_store_release(&ctx->notify_me,
                                      qatomic_read(&ctx->notify_me) - 2);
            }
            aio_notify_accept(ctx);
            if (track_poll) {
                dispatch_time = qemu_clock_get_ns(QEMU_CLOCK_REALTIME);
            }
            bh_progress = aio_bh_poll(ctx);
            first = false;
        }

        event = NULL;
        if (ret - WAIT_OBJECT_0 < count) {
            event = events[ret - WAIT_OBJECT_0];
            events[ret - WAIT_OBJECT_0] = events[--count];
        }

        progress |= aio_dispatch_handlers(ctx, event, track_poll);
    } while (event && count > 0);

    progress |= aio_dispatch_poll_ready(ctx, &ready_list, track_poll);
    aio_free_deleted_handlers(ctx);
    if (track_poll) {
        update_handler_poll_times(ctx, dispatch_time - start, bh_progress);
    }

    qemu_lockcnt_dec(&ctx->list_lock);

    progress |= timerlistgroup_run_timers(&ctx->tlg);
    return progress || bh_progress;
}

bool aio_context_setup(AioContext *ctx, Error **errp)
{
    return true;
}

void aio_context_destroy(AioContext *ctx)
{
    qemu_lockcnt_inc(&ctx->list_lock);
    aio_free_deleted_handlers(ctx);
    qemu_lockcnt_dec(&ctx->list_lock);
}

void aio_context_set_poll_params(AioContext *ctx, int64_t max_ns,
                                 int64_t grow, int64_t shrink,
                                 int64_t weight, Error **errp)
{
    AioHandler *node;

    qemu_lockcnt_lock(&ctx->list_lock);
    QLIST_FOREACH(node, &ctx->poll_aio_handlers, node_poll) {
        node->poll_ns = 0;
    }
    ctx->poll_ns = 0;
    ctx->poll_grow = grow ? grow : IOTHREAD_POLL_GROW_DEFAULT;
    ctx->poll_shrink = shrink ? shrink : IOTHREAD_POLL_SHRINK_DEFAULT;
    ctx->poll_weight = weight ? weight : IOTHREAD_POLL_WEIGHT_DEFAULT;
    qatomic_set(&ctx->poll_max_ns, max_ns);
    qemu_lockcnt_unlock(&ctx->list_lock);
    aio_notify(ctx);
}

void aio_context_set_aio_params(AioContext *ctx, int64_t max_batch)
{
}
