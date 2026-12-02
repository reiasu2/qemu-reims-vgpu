/*
 * Block driver for RAW files (win32)
 *
 * Copyright (c) 2006 Fabrice Bellard
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL
 * THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#include "qemu/osdep.h"
#include "block/block-io.h"
#include "block/block_int.h"
#include "qemu/aio.h"
#include "qemu/aio-wait.h"
#include "block/raw-aio.h"
#include "qemu/defer-call.h"
#include "qemu/error-report.h"
#include "qemu/iov.h"
#include "qemu/lockable.h"
#include "qemu/memalign.h"
#include "qemu/thread.h"
#include "qemu/units.h"
#include <windows.h>

enum {
    WIN32_AIO_KEY_IO = 1,
    WIN32_AIO_KEY_STOP,
};

#define WIN32_AIO_BOUNCE_MAX_CACHED 16
#define WIN32_AIO_IORING_BATCH 64
#define WIN32_AIO_IORING_SQ_SIZE 256
#define WIN32_AIO_IORING_CQ_SIZE 512

#ifndef IORING_E_SUBMISSION_QUEUE_FULL
#define IORING_E_SUBMISSION_QUEUE_FULL ((HRESULT)0x80460002L)
#endif
#ifndef IORING_E_COMPLETION_QUEUE_TOO_FULL
#define IORING_E_COMPLETION_QUEUE_TOO_FULL ((HRESULT)0x80460008L)
#endif
#ifndef IORING_E_SUBMIT_IN_PROGRESS
#define IORING_E_SUBMIT_IN_PROGRESS ((HRESULT)0x80460006L)
#endif
#ifndef FACILITY_NT_BIT
#define FACILITY_NT_BIT 0x10000000L
#endif

/* IORING ABI, also needed when the Windows SDK declarations are hidden. */
typedef struct HIORING__ *Win32IoRing;

enum {
    WIN32_IORING_VERSION_3 = 300,
    WIN32_IORING_OP_READ = 1,
    WIN32_IORING_OP_WRITE = 5,
};

typedef struct Win32IoRingCapabilities {
    UINT32 max_version;
    UINT32 max_sq_size;
    UINT32 max_cq_size;
    UINT32 feature_flags;
} Win32IoRingCapabilities;

typedef struct Win32IoRingCreateFlags {
    UINT32 required;
    UINT32 advisory;
} Win32IoRingCreateFlags;

typedef struct Win32IoRingInfo {
    UINT32 version;
    Win32IoRingCreateFlags flags;
    UINT32 sq_size;
    UINT32 cq_size;
} Win32IoRingInfo;

typedef struct Win32IoRingFileRef {
    UINT32 kind;
    union {
        HANDLE handle;
        UINT32 index;
    } file;
} Win32IoRingFileRef;

typedef struct Win32IoRingBufferRef {
    UINT32 kind;
    union {
        void *address;
        struct {
            UINT32 index;
            UINT32 offset;
        } registered;
    } buffer;
} Win32IoRingBufferRef;

typedef struct Win32IoRingCqe {
    UINT_PTR user_data;
    HRESULT result;
    ULONG_PTR information;
} Win32IoRingCqe;

typedef HRESULT WINAPI Win32IoRingQuery(Win32IoRingCapabilities *caps);
typedef HRESULT WINAPI Win32IoRingCreate(UINT32 version,
    Win32IoRingCreateFlags flags, UINT32 sq_size, UINT32 cq_size,
    Win32IoRing *ring);
typedef HRESULT WINAPI Win32IoRingGetInfo(Win32IoRing ring,
                                         Win32IoRingInfo *info);
typedef HRESULT WINAPI Win32IoRingClose(Win32IoRing ring);
typedef BOOL WINAPI Win32IoRingSupports(Win32IoRing ring, UINT32 op);
typedef HRESULT WINAPI Win32IoRingSetEvent(Win32IoRing ring, HANDLE event);
typedef HRESULT WINAPI Win32IoRingRead(Win32IoRing ring,
    Win32IoRingFileRef file, Win32IoRingBufferRef buffer, UINT32 bytes,
    UINT64 offset, UINT_PTR data, UINT32 flags);
typedef HRESULT WINAPI Win32IoRingWrite(Win32IoRing ring,
    Win32IoRingFileRef file, Win32IoRingBufferRef buffer, UINT32 bytes,
    UINT64 offset, UINT32 write_flags, UINT_PTR data, UINT32 flags);
typedef HRESULT WINAPI Win32IoRingSubmit(Win32IoRing ring, UINT32 wait,
    UINT32 timeout, UINT32 *submitted);
typedef HRESULT WINAPI Win32IoRingPop(Win32IoRing ring, Win32IoRingCqe *cqe);
typedef ULONG WINAPI Win32NtStatusToDosError(ULONG status);

static struct {
    Win32IoRingQuery *query;
    Win32IoRingCreate *create;
    Win32IoRingGetInfo *get_info;
    Win32IoRingClose *close;
    Win32IoRingSupports *supports;
    Win32IoRingSetEvent *set_event;
    Win32IoRingRead *read;
    Win32IoRingWrite *write;
    Win32IoRingSubmit *submit;
    Win32IoRingPop *pop;
    Win32NtStatusToDosError *ntstatus_to_dos_error;
} ioring_api;

static const struct {
    size_t size;
    unsigned int capacity;
} bounce_buckets[] = {
    { 64 * KiB, WIN32_AIO_BOUNCE_MAX_CACHED },
    { 256 * KiB, 8 },
    { MiB, 8 },
};

typedef struct Win32AioBounceBucket {
    void *buffers[WIN32_AIO_BOUNCE_MAX_CACHED];
    unsigned int count;
} Win32AioBounceBucket;

typedef struct Win32AioDeferredFlush {
    QEMUWin32AIOState *aio;
    bool scheduled;
    bool detached;
} Win32AioDeferredFlush;

struct QEMUWin32AIOState {
    HANDLE hIOCP;
    QemuThread waiter_thread;
    AioContext *aio_ctx;
    bool skip_iocp_on_success;
    bool use_ioring;
    Win32IoRing ioring;
    EventNotifier ioring_notifier;
    QEMUBH *completion_bh;
    Win32AioDeferredFlush *ioring_deferred;
    CoQueue ioring_free_reqs;
    unsigned int ioring_sq_size;
    unsigned int ioring_cq_size;
    unsigned int ioring_sq_pending;
    unsigned int ioring_in_flight;
    unsigned int ioring_ready_idx;
    unsigned int ioring_ready_count;
    unsigned int ioring_dispatching;
    Win32IoRingCqe ioring_ready[WIN32_AIO_IORING_BATCH];
    QemuMutex pool_lock;
    size_t pool_align;
    Win32AioBounceBucket pool[ARRAY_SIZE(bounce_buckets)];
};

typedef struct Win32AioCoReq {
    OVERLAPPED ov;
    HANDLE hfile;
    Coroutine *co;
    AioContext *req_ctx;
    DWORD win32_err;
    DWORD transferred;
} Win32AioCoReq;

static bool win32_aio_ioring_init(QEMUWin32AIOState *s)
{
    static gsize initialized;
    Win32IoRingCapabilities caps;
    Win32IoRingCreateFlags flags = { 0 };
    Win32IoRingInfo info;

    if (g_strcmp0(g_getenv("QEMU_WIN32_AIO_DISABLE_IORING"), "1") == 0) {
        return false;
    }

    if (g_once_init_enter(&initialized)) {
        HMODULE module = GetModuleHandleW(L"kernelbase.dll");
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");

#define LOAD_IORING(member, name)                                      \
        ioring_api.member = (typeof(ioring_api.member))                 \
            GetProcAddress(module, name)
        if (module) {
            LOAD_IORING(query, "QueryIoRingCapabilities");
            LOAD_IORING(create, "CreateIoRing");
            LOAD_IORING(get_info, "GetIoRingInfo");
            LOAD_IORING(close, "CloseIoRing");
            LOAD_IORING(supports, "IsIoRingOpSupported");
            LOAD_IORING(set_event, "SetIoRingCompletionEvent");
            LOAD_IORING(read, "BuildIoRingReadFile");
            LOAD_IORING(write, "BuildIoRingWriteFile");
            LOAD_IORING(submit, "SubmitIoRing");
            LOAD_IORING(pop, "PopIoRingCompletion");
        }
#undef LOAD_IORING
        if (ntdll) {
            ioring_api.ntstatus_to_dos_error = (Win32NtStatusToDosError *)
                GetProcAddress(ntdll, "RtlNtStatusToDosError");
        }
        g_once_init_leave(&initialized, 1);
    }

    if (!ioring_api.query || !ioring_api.create || !ioring_api.close ||
        !ioring_api.supports || !ioring_api.set_event || !ioring_api.read ||
        !ioring_api.write || !ioring_api.submit || !ioring_api.pop ||
        FAILED(ioring_api.query(&caps)) ||
        caps.max_version < WIN32_IORING_VERSION_3 ||
        FAILED(ioring_api.create(WIN32_IORING_VERSION_3, flags,
                                 WIN32_AIO_IORING_SQ_SIZE,
                                 WIN32_AIO_IORING_CQ_SIZE, &s->ioring))) {
        return false;
    }

    if (!ioring_api.supports(s->ioring, WIN32_IORING_OP_READ) ||
        !ioring_api.supports(s->ioring, WIN32_IORING_OP_WRITE) ||
        event_notifier_init(&s->ioring_notifier, 0) < 0) {
        goto close_ring;
    }
    if (FAILED(ioring_api.set_event(
            s->ioring, event_notifier_get_handle(&s->ioring_notifier)))) {
        event_notifier_cleanup(&s->ioring_notifier);
        goto close_ring;
    }
    if (ioring_api.get_info &&
        SUCCEEDED(ioring_api.get_info(s->ioring, &info))) {
        s->ioring_sq_size = info.sq_size;
        s->ioring_cq_size = info.cq_size;
    } else {
        s->ioring_sq_size = WIN32_AIO_IORING_SQ_SIZE;
        s->ioring_cq_size = WIN32_AIO_IORING_CQ_SIZE;
    }
    return true;

close_ring:
    ioring_api.close(s->ioring);
    s->ioring = NULL;
    return false;
}

static DWORD win32_aio_ioring_error(HRESULT hr)
{
    if (SUCCEEDED(hr)) {
        return ERROR_SUCCESS;
    }
    if ((hr & FACILITY_NT_BIT) && ioring_api.ntstatus_to_dos_error) {
        DWORD err = ioring_api.ntstatus_to_dos_error(
            (ULONG)(hr & ~FACILITY_NT_BIT));

        return err == ERROR_SUCCESS || err == ERROR_MR_MID_NOT_FOUND ?
               ERROR_GEN_FAILURE : err;
    }
    if (HRESULT_FACILITY(hr) == FACILITY_WIN32) {
        return HRESULT_CODE(hr) ?: ERROR_GEN_FAILURE;
    }
    return ERROR_GEN_FAILURE;
}

static void win32_aio_ioring_finish(QEMUWin32AIOState *s, Win32AioCoReq *req,
                                   DWORD err, ULONG_PTR transferred)
{
    Coroutine *co = req->co;

    req->win32_err = err;
    req->transferred = err == ERROR_HANDLE_EOF ? 0 : transferred;
    s->ioring_in_flight--;
    if (s->ioring_in_flight < s->ioring_cq_size) {
        qemu_co_enter_next(&s->ioring_free_reqs, NULL);
    }
    aio_co_wake(co);
}

static void win32_aio_ioring_flush_sq(QEMUWin32AIOState *s)
{
    UINT32 submitted = 0;
    HRESULT hr;

    if (!s->ioring_sq_pending) {
        return;
    }
    hr = ioring_api.submit(s->ioring, 0, 0, &submitted);
    if (SUCCEEDED(hr)) {
        /*
         * SubmitIoRing publishes all staged SQEs before NtSubmitIoRing and does
         * not roll back on error, so retries can succeed with submitted == 0.
         */
        s->ioring_sq_pending = 0;
        if (s->ioring_in_flight < s->ioring_cq_size &&
            !qemu_co_queue_empty(&s->ioring_free_reqs)) {
            qemu_bh_schedule(s->completion_bh);
        } else if (!s->ioring_dispatching &&
                   s->ioring_ready_idx == s->ioring_ready_count) {
            qemu_bh_cancel(s->completion_bh);
        }
        return;
    }
    if (hr == IORING_E_COMPLETION_QUEUE_TOO_FULL ||
        hr == IORING_E_SUBMIT_IN_PROGRESS) {
        qemu_bh_schedule(s->completion_bh);
        return;
    }

    /* The kernel may already be using some of the request buffers. */
    error_report("SubmitIoRing failed: 0x%08lx", (unsigned long)hr);
    abort();
}

void win32_aio_flush(QEMUWin32AIOState *aio)
{
    if (aio->use_ioring && aio->aio_ctx == qemu_get_current_aio_context() &&
        aio->ioring_sq_pending) {
        win32_aio_ioring_flush_sq(aio);
    }
}

static void win32_aio_ioring_deferred_flush_cb(void *opaque)
{
    Win32AioDeferredFlush *dc = opaque;

    dc->scheduled = false;
    if (dc->detached) {
        g_free(dc);
        return;
    }
    win32_aio_ioring_flush_sq(dc->aio);
}

static void win32_aio_ioring_schedule_deferred_flush(QEMUWin32AIOState *s)
{
    Win32AioDeferredFlush *dc = s->ioring_deferred;

    if (!dc->scheduled) {
        dc->scheduled = true;
        defer_call(win32_aio_ioring_deferred_flush_cb, dc);
    }
}

static bool win32_aio_ioring_poll(void *opaque)
{
    EventNotifier *e = opaque;
    QEMUWin32AIOState *s = container_of(e, QEMUWin32AIOState, ioring_notifier);

    if (s->ioring_sq_pending) {
        win32_aio_ioring_flush_sq(s);
    }
    if (s->ioring_ready_idx < s->ioring_ready_count) {
        return true;
    }
    if (!s->ioring_in_flight) {
        return false;
    }
    s->ioring_ready_idx = s->ioring_ready_count = 0;
    while (s->ioring_ready_count < ARRAY_SIZE(s->ioring_ready) &&
           ioring_api.pop(s->ioring,
                          &s->ioring_ready[s->ioring_ready_count]) == S_OK) {
        s->ioring_ready_count++;
    }
    return s->ioring_ready_count != 0;
}

static void win32_aio_ioring_complete_batch(QEMUWin32AIOState *s)
{
    Win32IoRingCqe *ready = s->ioring_ready;

    s->ioring_dispatching++;
    defer_call_begin();

    while (s->ioring_in_flight) {
        if (s->ioring_ready_idx == s->ioring_ready_count) {
            s->ioring_ready_idx = s->ioring_ready_count = 0;
        }
        while (s->ioring_ready_count < ARRAY_SIZE(s->ioring_ready) &&
               ioring_api.pop(s->ioring,
                              &ready[s->ioring_ready_count]) == S_OK) {
            s->ioring_ready_count++;
        }
        if (s->ioring_ready_idx == s->ioring_ready_count) {
            break;
        }
        while (s->ioring_ready_idx < s->ioring_ready_count) {
            Win32IoRingCqe cqe = s->ioring_ready[s->ioring_ready_idx++];
            bool full_batch = s->ioring_ready_count ==
                              ARRAY_SIZE(s->ioring_ready);

            if (s->ioring_ready_idx == s->ioring_ready_count) {
                s->ioring_ready_idx = s->ioring_ready_count = 0;
            }
            /*
             * Let nested aio_poll() dispatch remaining CQEs from this batch or
             * still queued in the kernel CQ when the batch filled completely.
             */
            if (s->ioring_ready_idx < s->ioring_ready_count || full_batch) {
                qemu_bh_schedule(s->completion_bh);
            }
            win32_aio_ioring_finish(s, (Win32AioCoReq *)cqe.user_data,
                                   win32_aio_ioring_error(cqe.result),
                                   cqe.information);
        }
        s->ioring_ready_idx = s->ioring_ready_count = 0;
    }
    s->ioring_ready_idx = s->ioring_ready_count = 0;
    while (!qemu_co_queue_empty(&s->ioring_free_reqs) &&
           s->ioring_in_flight < s->ioring_cq_size &&
           s->ioring_sq_pending < s->ioring_sq_size) {
        qemu_co_enter_next(&s->ioring_free_reqs, NULL);
    }
    s->ioring_dispatching--;
    if (!s->ioring_dispatching && !s->ioring_sq_pending) {
        qemu_bh_cancel(s->completion_bh);
    }
    defer_call_end();
    if (s->ioring_sq_pending) {
        win32_aio_ioring_flush_sq(s);
    }
}

static void win32_aio_ioring_completion_bh(void *opaque)
{
    win32_aio_ioring_complete_batch(opaque);
}

static void win32_aio_ioring_read(EventNotifier *e)
{
    QEMUWin32AIOState *s = container_of(e, QEMUWin32AIOState, ioring_notifier);

    event_notifier_test_and_clear(e);
    win32_aio_ioring_complete_batch(s);
}

static void win32_aio_ioring_poll_ready(EventNotifier *e)
{
    QEMUWin32AIOState *s = container_of(e, QEMUWin32AIOState, ioring_notifier);

    win32_aio_ioring_complete_batch(s);
}

static void coroutine_fn win32_aio_ioring_submit(QEMUWin32AIOState *s,
    Win32AioCoReq *req, void *buf, UINT64 offset, UINT32 bytes, bool is_read)
{
    Win32IoRingFileRef file = { .file.handle = req->hfile };
    Win32IoRingBufferRef buffer = { .buffer.address = buf };
    AioContext *orig_ctx = qemu_get_current_aio_context();
    bool rescheduled = orig_ctx != s->aio_ctx;
    HRESULT hr;

    for (;;) {
        while (qemu_get_current_aio_context() != s->aio_ctx) {
            aio_co_reschedule_self(s->aio_ctx);
        }
        if (s->ioring_in_flight < s->ioring_cq_size &&
            s->ioring_sq_pending < s->ioring_sq_size) {
            break;
        }
        if (s->ioring_sq_pending) {
            win32_aio_ioring_flush_sq(s);
        }
        win32_aio_ioring_complete_batch(s);
        if (s->ioring_in_flight >= s->ioring_cq_size ||
            s->ioring_sq_pending >= s->ioring_sq_size) {
            qemu_co_queue_wait(&s->ioring_free_reqs, NULL);
        }
    }
    hr = is_read ?
        ioring_api.read(s->ioring, file, buffer, bytes, offset,
                        (UINT_PTR)req, 0) :
        ioring_api.write(s->ioring, file, buffer, bytes, offset, 0,
                         (UINT_PTR)req, 0);
    req->win32_err = win32_aio_ioring_error(hr);
    if (SUCCEEDED(hr)) {
        s->ioring_sq_pending++;
        s->ioring_in_flight++;
        win32_aio_ioring_schedule_deferred_flush(s);
        if (s->ioring_sq_pending &&
            (s->ioring_dispatching || !qatomic_read(&s->aio_ctx->poll_max_ns) ||
             aio_poll_disabled(s->aio_ctx) ||
             (!s->aio_ctx->poll_started &&
              !qatomic_read(&s->aio_ctx->poll_ns)))) {
            qemu_bh_schedule(s->completion_bh);
        }
        qemu_coroutine_yield();
    } else if (s->ioring_in_flight < s->ioring_cq_size &&
               s->ioring_sq_pending < s->ioring_sq_size) {
        qemu_co_enter_next(&s->ioring_free_reqs, NULL);
    }

    if (rescheduled && qemu_get_current_aio_context() != orig_ctx) {
        aio_co_reschedule_self(orig_ctx);
    }
}

static int win32_error_to_errno(DWORD err)
{
    switch (err) {
    case ERROR_DISK_FULL:
    case ERROR_HANDLE_DISK_FULL:
        return -ENOSPC;
    case ERROR_ACCESS_DENIED:
        return -EACCES;
    case ERROR_INVALID_PARAMETER:
        return -EINVAL;
    case ERROR_OPERATION_ABORTED:
        return -ECANCELED;
    case ERROR_NOT_ENOUGH_MEMORY:
    case ERROR_OUTOFMEMORY:
        return -ENOMEM;
    default:
        return -EIO;
    }
}

static void *win32_aio_bounce_alloc(QEMUWin32AIOState *aio,
                                    BlockDriverState *bs, size_t bytes,
                                    int *bucket_out)
{
    int bucket = 0;
    void *buf;

    while (bucket < ARRAY_SIZE(bounce_buckets) &&
           bytes > bounce_buckets[bucket].size) {
        bucket++;
    }
    if (bucket == ARRAY_SIZE(bounce_buckets) ||
        bdrv_min_mem_align(bs) > aio->pool_align) {
        *bucket_out = -1;
        return qemu_try_blockalign(bs, bytes);
    }

    WITH_QEMU_LOCK_GUARD(&aio->pool_lock) {
        Win32AioBounceBucket *pool = &aio->pool[bucket];

        if (pool->count) {
            *bucket_out = bucket;
            return pool->buffers[--pool->count];
        }
    }
    buf = qemu_try_memalign(aio->pool_align, bounce_buckets[bucket].size);
    if (buf) {
        *bucket_out = bucket;
    }
    return buf;
}

static void win32_aio_bounce_free(QEMUWin32AIOState *aio, void *buf, int bucket)
{
    if (!buf) {
        return;
    }
    if (bucket >= 0) {
        Win32AioBounceBucket *pool = &aio->pool[bucket];
        QEMU_LOCK_GUARD(&aio->pool_lock);

        if (pool->count < bounce_buckets[bucket].capacity) {
            pool->buffers[pool->count++] = buf;
            return;
        }
    }
    qemu_vfree(buf);
}

static void *win32_aio_waiter(void *opaque)
{
    QEMUWin32AIOState *s = opaque;

    for (;;) {
        DWORD count = 0;
        ULONG_PTR key;
        OVERLAPPED *ov;
        Win32AioCoReq *req;
        AioContext *ctx;
        Coroutine *co;
        BOOL ok = GetQueuedCompletionStatus(s->hIOCP, &count, &key, &ov,
                                            INFINITE);
        DWORD err = ok ? ERROR_SUCCESS : GetLastError();

        if (!ov) {
            if (!ok) {
                error_report("GetQueuedCompletionStatus failed: %lu", err);
                abort();
            }
            assert(key == WIN32_AIO_KEY_STOP);
            break;
        }

        assert(key == WIN32_AIO_KEY_IO);
        req = container_of(ov, Win32AioCoReq, ov);
        ctx = req->req_ctx;
        co = req->co;
        req->win32_err = err;
        req->transferred = err == ERROR_HANDLE_EOF ? 0 : count;
        aio_co_schedule(ctx, co);
    }
    return NULL;
}

static void coroutine_fn win32_aio_iocp_submit(QEMUWin32AIOState *aio,
    Win32AioCoReq *req, void *buf, uint64_t offset, DWORD bytes, bool is_read)
{
    DWORD sync_transferred = 0;
    BOOL ok;
    DWORD err;

    /* The waiter can queue the coroutine before the system call returns. */
    req->ov.Offset = (DWORD)offset;
    req->ov.OffsetHigh = (DWORD)(offset >> 32);
    req->req_ctx = qemu_get_current_aio_context();
    if (is_read) {
        ok = ReadFile(req->hfile, buf, bytes,
                      aio->skip_iocp_on_success ? &sync_transferred : NULL,
                      &req->ov);
    } else {
        ok = WriteFile(req->hfile, buf, bytes,
                       aio->skip_iocp_on_success ? &sync_transferred : NULL,
                       &req->ov);
    }
    err = ok ? ERROR_SUCCESS : GetLastError();
    if (err == ERROR_IO_PENDING || (ok && !aio->skip_iocp_on_success)) {
        qemu_coroutine_yield();
    } else {
        req->win32_err = err;
        req->transferred = ok ? sync_transferred : 0;
    }
}

int coroutine_fn win32_aio_co_submit(BlockDriverState *bs,
        QEMUWin32AIOState *aio, HANDLE hfile,
        uint64_t offset, uint64_t bytes, QEMUIOVector *qiov, int type)
{
    Win32AioCoReq req;
    void *bounce_buf = NULL;
    int bucket = -1;
    void *buf;
    DWORD transferred;
    DWORD win32_err;
    int ret = 0;
    bool direct = bs->open_flags & BDRV_O_NOCACHE;
    bool is_read = (type & QEMU_AIO_TYPE_MASK) == QEMU_AIO_READ;

    assert(aio->aio_ctx);
    if (bytes != qiov->size || bytes > BDRV_REQUEST_MAX_BYTES ||
        bytes > UINT32_MAX) {
        return -EINVAL;
    }
    if (bytes == 0) {
        return 0;
    }
    if (direct && (!QEMU_IS_ALIGNED(offset, bs->bl.request_alignment) ||
                   !QEMU_IS_ALIGNED(bytes, bs->bl.request_alignment))) {
        return -EINVAL;
    }

    if (qiov->niov > 1 ||
        (direct && !QEMU_PTR_IS_ALIGNED(qiov->iov[0].iov_base,
                                       bdrv_min_mem_align(bs)))) {
        bounce_buf = win32_aio_bounce_alloc(aio, bs, bytes, &bucket);
        if (!bounce_buf) {
            return -ENOMEM;
        }
        if (!is_read) {
            iov_to_buf(qiov->iov, qiov->niov, 0, bounce_buf, bytes);
        }
    }
    buf = bounce_buf ? bounce_buf : qiov->iov[0].iov_base;

    req = (Win32AioCoReq) {
        .hfile = hfile,
        .co = qemu_coroutine_self(),
    };
    if (aio->use_ioring) {
        win32_aio_ioring_submit(aio, &req, buf, offset, bytes, is_read);
    } else {
        win32_aio_iocp_submit(aio, &req, buf, offset, bytes, is_read);
    }
    win32_err = req.win32_err;
    transferred = req.transferred;

    if (win32_err != ERROR_SUCCESS &&
        !(is_read && win32_err == ERROR_HANDLE_EOF)) {
        ret = win32_error_to_errno(win32_err);
    } else if (transferred > bytes || (!is_read && transferred < bytes)) {
        ret = -EIO;
    } else if (is_read) {
        if (bounce_buf && transferred) {
            iov_from_buf(qiov->iov, qiov->niov, 0, bounce_buf, transferred);
        }
        if (transferred < bytes) {
            qemu_iovec_memset(qiov, transferred, 0, bytes - transferred);
        }
    }

    win32_aio_bounce_free(aio, bounce_buf, bucket);
    return ret;
}

int win32_aio_attach(QEMUWin32AIOState *aio, HANDLE hfile)
{
    UCHAR modes = FILE_SKIP_COMPLETION_PORT_ON_SUCCESS |
                  FILE_SKIP_SET_EVENT_ON_HANDLE;

    if (aio->use_ioring) {
        SetFileCompletionNotificationModes(hfile,
                                           FILE_SKIP_SET_EVENT_ON_HANDLE);
        return 0;
    }

    if (!CreateIoCompletionPort(hfile, aio->hIOCP, WIN32_AIO_KEY_IO, 0)) {
        return win32_error_to_errno(GetLastError());
    }
    if (!aio->aio_ctx) {
        aio->skip_iocp_on_success =
            SetFileCompletionNotificationModes(hfile, modes) != 0;
    } else if (aio->skip_iocp_on_success) {
        if (!SetFileCompletionNotificationModes(hfile, modes)) {
            return win32_error_to_errno(GetLastError());
        }
    } else {
        SetFileCompletionNotificationModes(hfile,
                                           FILE_SKIP_SET_EVENT_ON_HANDLE);
    }
    return 0;
}

static void win32_aio_ioring_detach_bh(void *opaque)
{
    QEMUWin32AIOState *aio = opaque;
    Win32AioDeferredFlush *dc = aio->ioring_deferred;

    win32_aio_ioring_flush_sq(aio);
    assert(!aio->ioring_in_flight && !aio->ioring_sq_pending &&
           aio->ioring_ready_idx == aio->ioring_ready_count);
    if (dc->scheduled) {
        dc->detached = true;
        dc->aio = NULL;
    } else {
        g_free(dc);
    }
    aio->ioring_deferred = NULL;
    aio_set_event_notifier(aio->aio_ctx, &aio->ioring_notifier,
                           NULL, NULL, NULL);
    qemu_bh_delete(aio->completion_bh);
    aio->completion_bh = NULL;
    aio->aio_ctx = NULL;
}

static void win32_aio_noop_bh(void *opaque)
{
}

void win32_aio_detach_aio_context(QEMUWin32AIOState *aio,
                                  AioContext *old_context)
{
    assert(aio->aio_ctx == old_context);
    /* Block layer drain has waited for all requests to finish. */
    if (aio->use_ioring) {
        if (qemu_get_current_aio_context() == old_context) {
            win32_aio_ioring_detach_bh(aio);
        } else {
            aio_wait_bh_oneshot(old_context, win32_aio_ioring_detach_bh, aio);
            /* Wait for aio_poll() to discard its old handle array. */
            aio_wait_bh_oneshot(old_context, win32_aio_noop_bh, NULL);
        }
        return;
    }

    if (!PostQueuedCompletionStatus(aio->hIOCP, 0, WIN32_AIO_KEY_STOP, NULL)) {
        error_report("PostQueuedCompletionStatus failed: %lu", GetLastError());
        abort();
    }
    qemu_thread_join(&aio->waiter_thread);
    aio->aio_ctx = NULL;
}

void win32_aio_attach_aio_context(QEMUWin32AIOState *aio,
                                  AioContext *new_context)
{
    assert(!aio->aio_ctx);
    aio->aio_ctx = new_context;
    if (aio->use_ioring) {
        aio->ioring_deferred = g_new0(Win32AioDeferredFlush, 1);
        aio->ioring_deferred->aio = aio;
        aio->completion_bh =
            aio_bh_new(new_context, win32_aio_ioring_completion_bh, aio);
        aio_set_event_notifier(new_context, &aio->ioring_notifier,
                               win32_aio_ioring_read, win32_aio_ioring_poll,
                               win32_aio_ioring_poll_ready);
        return;
    }
    qemu_thread_create(&aio->waiter_thread, "win32-aio", win32_aio_waiter, aio,
                       QEMU_THREAD_JOINABLE);
}

QEMUWin32AIOState *win32_aio_init(void)
{
    QEMUWin32AIOState *s = g_new0(QEMUWin32AIOState, 1);

    qemu_co_queue_init(&s->ioring_free_reqs);
    s->use_ioring = win32_aio_ioring_init(s);
    if (!s->use_ioring) {
        s->hIOCP = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
        if (!s->hIOCP) {
            DWORD err = GetLastError();

            g_free(s);
            SetLastError(err);
            return NULL;
        }
    }
    qemu_mutex_init(&s->pool_lock);
    s->pool_align = qemu_real_host_page_size();
    return s;
}

void win32_aio_cleanup(QEMUWin32AIOState *aio)
{
    assert(!aio->aio_ctx);
    for (int i = 0; i < ARRAY_SIZE(aio->pool); i++) {
        Win32AioBounceBucket *pool = &aio->pool[i];

        for (unsigned int j = 0; j < pool->count; j++) {
            qemu_vfree(pool->buffers[j]);
        }
    }
    qemu_mutex_destroy(&aio->pool_lock);
    if (aio->use_ioring) {
        ioring_api.close(aio->ioring);
        event_notifier_cleanup(&aio->ioring_notifier);
    } else {
        CloseHandle(aio->hIOCP);
    }
    g_free(aio);
}
