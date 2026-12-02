/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * QEMU Windows Hypervisor Platform accelerator (WHPX)
 *
 * Copyright Microsoft Corp. 2017
 */

#include "qemu/osdep.h"
#include "cpu.h"
#include "system/address-spaces.h"
#include "system/ioport.h"
#include "gdbstub/helpers.h"
#include "qemu/accel.h"
#include "accel/accel-ops.h"
#include "system/memory.h"
#include "system/whpx.h"
#include "system/cpus.h"
#include "system/runstate.h"
#include "qemu/main-loop.h"
#include "qemu/queue.h"
#include "qemu/thread.h"
#include "hw/core/boards.h"
#include "hw/intc/ioapic.h"
#include "qemu/error-report.h"
#include "qemu/event_notifier.h"
#include "qemu/target-info.h"
#include "qapi/error.h"
#include "qapi/qapi-types-common.h"
#include "qapi/qapi-type-infos-common.h"
#include "qapi/qapi-visit-common.h"
#include "migration/blocker.h"
#include "accel/accel-cpu-target.h"
#include <winerror.h>

#include "system/whpx-internal.h"
#include "system/whpx-accel-ops.h"
#include "system/whpx-common.h"
#include "system/whpx-all.h"

#include <winhvplatform.h>
#include <winhvplatformdefs.h>

bool whpx_allowed;
bool whpx_irqchip_in_kernel;
static bool whp_dispatch_initialized;
static HMODULE hWinHvPlatform;

struct whpx_state whpx_global;
struct WHPDispatch whp_dispatch;

void whpx_flush_cpu_state(CPUState *cpu)
{
    if (cpu->vcpu_dirty) {
        WHPXStateLevel level = (cpu->accel && cpu->accel->loadvm_pending)
            ? WHPX_LEVEL_FULL_STATE
            : WHPX_LEVEL_RUNTIME_STATE;
        whpx_set_registers(cpu, level);
        cpu->vcpu_dirty = false;
        if (cpu->accel) {
            cpu->accel->loadvm_pending = false;
        }
    }
}

void whpx_get_reg(CPUState *cpu, WHV_REGISTER_NAME reg, WHV_REGISTER_VALUE* val)
{
    struct whpx_state *whpx = &whpx_global;
    HRESULT hr;

    whpx_flush_cpu_state(cpu);

    hr = whp_dispatch.WHvGetVirtualProcessorRegisters(whpx->partition, cpu->cpu_index,
         &reg, 1, val);

    if (FAILED(hr)) {
        error_report("WHPX: Failed to get register %08x, hr=%08lx", reg, hr);
    }
}

void whpx_set_reg(CPUState *cpu, WHV_REGISTER_NAME reg, WHV_REGISTER_VALUE val)
{
    struct whpx_state *whpx = &whpx_global;
    HRESULT hr;
    hr = whp_dispatch.WHvSetVirtualProcessorRegisters(whpx->partition, cpu->cpu_index,
         &reg, 1, &val);

    if (FAILED(hr)) {
        error_report("WHPX: Failed to set register %08x, hr=%08lx", reg, hr);
    }
}

/* Tries to find a breakpoint at the specified address. */
struct whpx_breakpoint *whpx_lookup_breakpoint_by_addr(uint64_t address)
{
    struct whpx_state *whpx = &whpx_global;
    int i;

    if (whpx->breakpoints.breakpoints) {
        for (i = 0; i < whpx->breakpoints.breakpoints->used; i++) {
            if (address == whpx->breakpoints.breakpoints->data[i].address) {
                return &whpx->breakpoints.breakpoints->data[i];
            }
        }
    }

    return NULL;
}

/*
 * This function is called when the a VCPU is about to start and no other
 * VCPUs have been started so far. Since the VCPU start order could be
 * arbitrary, it doesn't have to be VCPU#0.
 *
 * It is used to commit the breakpoints into memory, and configure WHPX
 * to intercept debug exceptions.
 *
 * Note that whpx_set_exception_exit_bitmap() cannot be called if one or
 * more VCPUs are already running, so this is the best place to do it.
 */
int whpx_first_vcpu_starting(CPUState *cpu)
{
    struct whpx_state *whpx = &whpx_global;

    g_assert(bql_locked());

    if (!QTAILQ_EMPTY(&cpu->breakpoints) ||
            (whpx->breakpoints.breakpoints &&
             whpx->breakpoints.breakpoints->used)) {
        CPUBreakpoint *bp;
        int i = 0;
        bool update_pending = false;

        QTAILQ_FOREACH(bp, &cpu->breakpoints, entry) {
            if (i >= whpx->breakpoints.original_address_count ||
                bp->pc != whpx->breakpoints.original_addresses[i]) {
                update_pending = true;
            }

            i++;
        }

        if (i != whpx->breakpoints.original_address_count) {
            update_pending = true;
        }

        if (update_pending) {
            /*
             * The CPU breakpoints have changed since the last call to
             * whpx_translate_cpu_breakpoints(). WHPX breakpoints must
             * now be recomputed.
             */
            whpx_translate_cpu_breakpoints(&whpx->breakpoints, cpu, i);
        }
        /* Actually insert the breakpoints into the memory. */
        whpx_apply_breakpoints(whpx->breakpoints.breakpoints, cpu, true);
    }
    HRESULT hr;
    uint64_t exception_mask;
    if (whpx->step_pending ||
        (whpx->breakpoints.breakpoints &&
         whpx->breakpoints.breakpoints->used)) {
        /*
         * We are either attempting to single-step one or more CPUs, or
         * have one or more breakpoints enabled. Both require intercepting
         * the WHvX64ExceptionTypeBreakpointTrap exception.
         */
        exception_mask = 1UL << WHPX_INTERCEPT_DEBUG_TRAPS;
    } else {
        /* Let the guest handle all exceptions. */
        exception_mask = 0;
    }
    hr = whpx_set_exception_exit_bitmap(exception_mask);
    if (!SUCCEEDED(hr)) {
        error_report("WHPX: Failed to update exception exit mask,"
                     "hr=%08lx.", hr);
        return 1;
    }
    return 0;
}

/*
 * This function is called when the last VCPU has finished running.
 * It is used to remove any previously set breakpoints from memory.
 */
int whpx_last_vcpu_stopping(CPUState *cpu)
{
    whpx_apply_breakpoints(whpx_global.breakpoints.breakpoints, cpu, false);
    return 0;
}

static void do_whpx_cpu_synchronize_state(CPUState *cpu, run_on_cpu_data arg)
{
    if (!cpu->vcpu_dirty) {
        whpx_get_registers(cpu, WHPX_LEVEL_FULL_STATE);
        cpu->vcpu_dirty = true;
    }
}

static void do_whpx_cpu_synchronize_post_reset(CPUState *cpu,
                                               run_on_cpu_data arg)
{
    whpx_set_registers(cpu, WHPX_LEVEL_RESET_STATE);
    cpu->vcpu_dirty = false;
}

static void do_whpx_cpu_synchronize_post_init(CPUState *cpu,
                                              run_on_cpu_data arg)
{
    whpx_set_registers(cpu, WHPX_LEVEL_FULL_STATE);
    cpu->vcpu_dirty = false;
}

static void do_whpx_cpu_synchronize_pre_loadvm(CPUState *cpu,
                                               run_on_cpu_data arg)
{
    cpu->vcpu_dirty = true;
    if (cpu->accel) {
        cpu->accel->loadvm_pending = true;
    }
}

static void do_whpx_cpu_synchronize_post_loadvm(CPUState *cpu,
                                                run_on_cpu_data arg)
{
    if (cpu->accel && cpu->accel->loadvm_pending) {
        whpx_set_registers(cpu, WHPX_LEVEL_FULL_STATE);
        cpu->vcpu_dirty = false;
        cpu->accel->loadvm_pending = false;
    }
}

/*
 * CPU support.
 */

void whpx_cpu_synchronize_state(CPUState *cpu)
{
    if (!cpu->vcpu_dirty) {
        run_on_cpu(cpu, do_whpx_cpu_synchronize_state, RUN_ON_CPU_NULL);
    }
}

void whpx_cpu_synchronize_post_reset(CPUState *cpu)
{
    run_on_cpu(cpu, do_whpx_cpu_synchronize_post_reset, RUN_ON_CPU_NULL);
}

void whpx_cpu_synchronize_post_init(CPUState *cpu)
{
    run_on_cpu(cpu, do_whpx_cpu_synchronize_post_init, RUN_ON_CPU_NULL);
}

void whpx_cpu_synchronize_pre_loadvm(CPUState *cpu)
{
    run_on_cpu(cpu, do_whpx_cpu_synchronize_pre_loadvm, RUN_ON_CPU_NULL);
}

static void whpx_pre_resume_vm(AccelState *as, bool step_pending)
{
    CPUState *cpu;
    bool any_loadvm = false;

    whpx_global.step_pending = step_pending;

    CPU_FOREACH(cpu) {
        if (cpu->accel && cpu->accel->loadvm_pending) {
            any_loadvm = true;
            break;
        }
    }
    if (any_loadvm) {
        uint64_t max_tsc = 0;
        CPU_FOREACH(cpu) {
            uint64_t t = cpu_env(cpu)->tsc;
            if (t > max_tsc) {
                max_tsc = t;
            }
        }
        if (whp_dispatch.WHvSuspendPartitionTime) {
            whp_dispatch.WHvSuspendPartitionTime(whpx_global.partition);
        }
        CPU_FOREACH(cpu) {
            if (cpu->accel && cpu->accel->loadvm_pending) {
                cpu_env(cpu)->tsc = max_tsc;
                run_on_cpu(cpu, do_whpx_cpu_synchronize_post_loadvm,
                           RUN_ON_CPU_NULL);
            }
        }
    }
}

/*
 * Vcpu support.
 */

int whpx_vcpu_exec(CPUState *cpu)
{
    int ret;
    int fatal;

    for (;;) {
        if (cpu->exception_index >= EXCP_INTERRUPT) {
            ret = cpu->exception_index;
            cpu->exception_index = -1;
            break;
        }

        fatal = whpx_vcpu_run(cpu);

        if (fatal) {
            error_report("WHPX: Failed to exec a virtual processor");
            abort();
        }
    }

    return ret;
}

void whpx_destroy_vcpu(CPUState *cpu)
{
    struct whpx_state *whpx = &whpx_global;

    whp_dispatch.WHvDeleteVirtualProcessor(whpx->partition, cpu->cpu_index);
    whpx_arch_destroy_vcpu(cpu);
    g_free(cpu->accel);
}


void whpx_vcpu_kick(CPUState *cpu)
{
    struct whpx_state *whpx = &whpx_global;
    whp_dispatch.WHvCancelRunVirtualProcessor(
        whpx->partition, cpu->cpu_index, 0);
}

/*
 * Memory support.
 */

/*
 * The ranges a device mapped ahead of their RAM region's add
 * (whpx_map_ahead), each until the listener meets its add; and those it
 * unmapped ahead of their RAM region's removal (whpx_unmap_before_del), each
 * until the listener meets the removal.
 */
typedef struct WhpxMappedAhead {
    uint64_t gpa;
    uint64_t size;
    void *host;
    QSLIST_ENTRY(WhpxMappedAhead) next;
} WhpxMappedAhead;

static QSLIST_HEAD(, WhpxMappedAhead) whpx_mapped_ahead =
    QSLIST_HEAD_INITIALIZER(whpx_mapped_ahead);
static QSLIST_HEAD(, WhpxMappedAhead) whpx_unmapped_ahead =
    QSLIST_HEAD_INITIALIZER(whpx_unmapped_ahead);
static QemuMutex whpx_mapped_ahead_lock;

static void __attribute__((__constructor__)) whpx_mapped_ahead_init(void)
{
    qemu_mutex_init(&whpx_mapped_ahead_lock);
}

/*
 * Takes the entry a device mapped ahead for exactly @gpa, @size and @host, if
 * any: true where the listener's map of that section is already done.
 */
static bool whpx_take_mapped_ahead(uint64_t gpa, uint64_t size, void *host)
{
    WhpxMappedAhead *m;
    bool found = false;

    qemu_mutex_lock(&whpx_mapped_ahead_lock);
    QSLIST_FOREACH(m, &whpx_mapped_ahead, next) {
        if (m->gpa == gpa && m->size == size && m->host == host) {
            QSLIST_REMOVE(&whpx_mapped_ahead, m, WhpxMappedAhead, next);
            g_free(m);
            found = true;
            break;
        }
    }
    qemu_mutex_unlock(&whpx_mapped_ahead_lock);
    return found;
}

bool whpx_map_ahead(void *host, uint64_t gpa, uint64_t size)
{
    struct whpx_state *whpx = &whpx_global;
    WhpxMappedAhead *m;
    HRESULT hr;

    hr = whp_dispatch.WHvMapGpaRange(whpx->partition, host, gpa, size,
                                     WHvMapGpaRangeFlagRead |
                                     WHvMapGpaRangeFlagWrite |
                                     WHvMapGpaRangeFlagExecute);
    if (FAILED(hr)) {
        return false;
    }
    m = g_new0(WhpxMappedAhead, 1);
    m->gpa = gpa;
    m->size = size;
    m->host = host;
    qemu_mutex_lock(&whpx_mapped_ahead_lock);
    QSLIST_INSERT_HEAD(&whpx_mapped_ahead, m, next);
    qemu_mutex_unlock(&whpx_mapped_ahead_lock);
    return true;
}

void whpx_unmap_ahead(uint64_t gpa, uint64_t size, void *host)
{
    struct whpx_state *whpx = &whpx_global;

    if (whpx_take_mapped_ahead(gpa, size, host)) {
        whp_dispatch.WHvUnmapGpaRange(whpx->partition, gpa, size);
    }
}

/*
 * Takes the entry a device unmapped ahead for exactly @gpa and @size, if any:
 * true where the listener's unmap of that section is already done.
 */
static bool whpx_take_unmapped_ahead(uint64_t gpa, uint64_t size)
{
    WhpxMappedAhead *m;
    bool found = false;

    qemu_mutex_lock(&whpx_mapped_ahead_lock);
    QSLIST_FOREACH(m, &whpx_unmapped_ahead, next) {
        if (m->gpa == gpa && m->size == size) {
            QSLIST_REMOVE(&whpx_unmapped_ahead, m, WhpxMappedAhead, next);
            g_free(m);
            found = true;
            break;
        }
    }
    qemu_mutex_unlock(&whpx_mapped_ahead_lock);
    return found;
}

bool whpx_unmap_before_del(uint64_t gpa, uint64_t size)
{
    struct whpx_state *whpx = &whpx_global;
    WhpxMappedAhead *m, *a;
    HRESULT hr;

    m = g_new0(WhpxMappedAhead, 1);
    m->gpa = gpa;
    m->size = size;
    qemu_mutex_lock(&whpx_mapped_ahead_lock);
    QSLIST_FOREACH(a, &whpx_mapped_ahead, next) {
        if (a->gpa == gpa) {
            /* Its add is still to come: the listener unmaps it as usual. */
            qemu_mutex_unlock(&whpx_mapped_ahead_lock);
            g_free(m);
            return false;
        }
    }
    /* Recorded first: a removal the listener meets meanwhile unmaps nothing. */
    QSLIST_INSERT_HEAD(&whpx_unmapped_ahead, m, next);
    qemu_mutex_unlock(&whpx_mapped_ahead_lock);
    hr = whp_dispatch.WHvUnmapGpaRange(whpx->partition, gpa, size);
    if (FAILED(hr)) {
        whpx_take_unmapped_ahead(gpa, size);
        return false;
    }
    return true;
}

bool whpx_can_populate(void)
{
    return whp_dispatch.WHvAdviseGpaRange != NULL;
}

int whpx_populate(uint64_t gpa, uint64_t size)
{
    struct whpx_state *whpx = &whpx_global;
    WHV_MEMORY_RANGE_ENTRY range = {
        .GuestAddress = gpa,
        .SizeInBytes = size,
    };
    WHV_ADVISE_GPA_RANGE_POPULATE populate = {
        .AccessType = WHvMemoryAccessWrite,
    };
    HRESULT hr;

    if (!whp_dispatch.WHvAdviseGpaRange) {
        return -ENOTSUP;
    }
    hr = whp_dispatch.WHvAdviseGpaRange(whpx->partition, &range, 1,
                                        WHvAdviseGpaRangeCodePopulate,
                                        &populate, sizeof(populate));
    return FAILED(hr) ? -EIO : 0;
}

static void whpx_set_phys_mem(MemoryRegionSection *section, bool add)
{
    struct whpx_state *whpx = &whpx_global;
    MemoryRegion *area = section->mr;
    bool writable = !area->readonly && !area->rom_device;
    WHV_MAP_GPA_RANGE_FLAGS flags;
    uint64_t page_size = qemu_real_host_page_size();
    uint64_t gva = section->offset_within_address_space;
    uint64_t size = int128_get64(section->size);
    HRESULT hr;
    void *mem;

    if (!memory_region_is_ram(area)) {
        if (writable) {
            return;
        } else if (!memory_region_is_romd(area)) {
            add = false;
        }
    }

    if (!QEMU_IS_ALIGNED(size, page_size) ||
        !QEMU_IS_ALIGNED(gva, page_size)) {
        /* Not page aligned, so we can not map as RAM */
        add = false;
    }

    if (!add) {
        /* A device unmapped it ahead, outside the BQL: the unmap is done. */
        if (whpx_take_unmapped_ahead(gva, size)) {
            return;
        }
        hr = whp_dispatch.WHvUnmapGpaRange(whpx->partition,
                gva, size);
        if (FAILED(hr)) {
            error_report("WHPX: failed to unmap GPA range");
            abort();
        }
        return;
    }

    flags = WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagExecute
     | (writable ? WHvMapGpaRangeFlagWrite : 0);
    mem = memory_region_get_ram_ptr(area) + section->offset_within_region;

    /* A device mapped it ahead, outside the BQL: the map is done. */
    if (writable && whpx_take_mapped_ahead(gva, size, mem)) {
        return;
    }

    hr = whp_dispatch.WHvMapGpaRange(whpx->partition,
         mem, gva, size, flags);
    if (FAILED(hr)) {
        error_report("WHPX: failed to map GPA range");
        abort();
    }
}

static void whpx_doorbells_invalidate_section(MemoryRegionSection *section);

static void whpx_region_add(MemoryListener *listener,
                           MemoryRegionSection *section)
{
    whpx_set_phys_mem(section, true);
    whpx_doorbells_invalidate_section(section);
}

static void whpx_region_del(MemoryListener *listener,
                           MemoryRegionSection *section)
{
    whpx_set_phys_mem(section, false);
    whpx_doorbells_invalidate_section(section);
}

static void whpx_transaction_begin(MemoryListener *listener)
{
    whpx_global.in_memory_transaction = true;
}

static void whpx_transaction_commit(MemoryListener *listener)
{
    whpx_global.in_memory_transaction = false;
    if (whpx_global.doorbells_dirty && whpx_global.doorbells_enabled) {
        whpx_doorbells_set_enabled(true);
    }
    whpx_global.doorbells_dirty = false;
}

static void whpx_log_sync(MemoryListener *listener,
                         MemoryRegionSection *section)
{
    MemoryRegion *mr = section->mr;

    if (!memory_region_is_ram(mr) || !runstate_is_running()) {
        return;
    }

    memory_region_set_dirty(mr, 0, int128_get64(section->size));
}

typedef struct WhpxDoorbell {
    EventNotifier *notifier;
    uint64_t data;
    unsigned size;
    bool match_data;
    WHV_NOTIFICATION_PORT_HANDLE port;
    unsigned port_size;
} WhpxDoorbell;

static bool whpx_doorbells_compatible(const GArray *group)
{
    const WhpxDoorbell *first = &g_array_index(group, WhpxDoorbell, 0);

    switch (first->size) {
    case 0:
        return !first->match_data && group->len == 1;
    case 1:
    case 2:
    case 4:
    case 8:
        break;
    default:
        return false;
    }

    /* WHP allows multiple rules only for distinct values of one width. */
    for (unsigned i = 0; i < group->len; i++) {
        const WhpxDoorbell *rule = &g_array_index(group, WhpxDoorbell, i);

        if (rule->size != first->size ||
            (!rule->match_data && group->len > 1)) {
            return false;
        }
        for (unsigned j = 0; j < i; j++) {
            if (rule->data == g_array_index(group, WhpxDoorbell, j).data) {
                return false;
            }
        }
    }
    return true;
}

static void whpx_doorbell_remove(hwaddr gpa, WhpxDoorbell *rule)
{
    HRESULT hr;

    if (!rule->port) {
        return;
    }

    hr = whp_dispatch.WHvDeleteNotificationPort(whpx_global.partition,
                                               rule->port);
    if (FAILED(hr)) {
        error_report("WHPX: Failed to delete doorbell at GPA 0x%" HWADDR_PRIx
                     ", hr=%08lx", gpa, hr);
        abort();
    }
    rule->port = NULL;
}

static bool whpx_doorbell_mapped(hwaddr gpa, unsigned size)
{
    MemoryRegionSection mapping =
        memory_region_find(address_space_memory.root, gpa, size);
    bool mapped = mapping.mr && !mapping.readonly &&
                  !memory_region_is_ram(mapping.mr) &&
                  !memory_region_is_romd(mapping.mr) &&
                  int128_get64(mapping.size) == size;

    memory_region_unref(mapping.mr);
    return mapped;
}

static bool whpx_doorbell_wildcard_fits(hwaddr gpa, unsigned size)
{
    uint64_t page_size = qemu_real_host_page_size();
    GHashTableIter iter;
    gpointer key, value;

    if (page_size - gpa % page_size < size ||
        !whpx_doorbell_mapped(gpa, size)) {
        return false;
    }

    g_hash_table_iter_init(&iter, whpx_global.doorbells);
    while (g_hash_table_iter_next(&iter, &key, &value)) {
        hwaddr other_gpa = *(hwaddr *)key;
        const GArray *other_group = value;

        if (other_gpa >= gpa) {
            if (other_gpa != gpa && other_gpa - gpa < size) {
                return false;
            }
            continue;
        }
        for (unsigned i = 0; i < other_group->len; i++) {
            const WhpxDoorbell *other =
                &g_array_index(other_group, WhpxDoorbell, i);

            if (gpa - other_gpa < other->size) {
                return false;
            }
        }
    }
    return true;
}

static void whpx_doorbells_invalidate_section(MemoryRegionSection *section)
{
    hwaddr sec_start = section->offset_within_address_space;
    uint64_t sec_size = int128_gethi(section->size) ?
                        UINT64_MAX : int128_getlo(section->size);
    GHashTableIter iter;
    gpointer key, value;

    if (!whpx_global.doorbells || !g_hash_table_size(whpx_global.doorbells)) {
        return;
    }

    whpx_global.doorbells_dirty = true;
    if (!sec_size) {
        return;
    }

    g_hash_table_iter_init(&iter, whpx_global.doorbells);
    while (g_hash_table_iter_next(&iter, &key, &value)) {
        hwaddr gpa = *(hwaddr *)key;
        GArray *group = value;

        for (unsigned i = 0; i < group->len; i++) {
            WhpxDoorbell *rule = &g_array_index(group, WhpxDoorbell, i);
            unsigned span = rule->port_size ? rule->port_size :
                            MAX(rule->size, 2);

            if ((gpa >= sec_start && gpa - sec_start < sec_size) ||
                (sec_start > gpa && sec_start - gpa < span)) {
                whpx_doorbell_remove(gpa, rule);
            }
        }
    }
}

static void whpx_doorbells_update(hwaddr gpa, GArray *group)
{
    unsigned size = g_array_index(group, WhpxDoorbell, 0).size;
    bool enable = whpx_global.doorbells_enabled &&
                  whpx_doorbells_compatible(group);

    if (enable && size) {
        enable = whpx_doorbell_mapped(gpa, size);
    } else if (enable) {
        /*
         * Narrow wildcard subscriptions to 2 bytes (modern VirtIO notify) so
         * wider writes spanning adjacent queues always fall back to emulation.
         */
        size = 2;
        enable = whpx_doorbell_wildcard_fits(gpa, size);
    }

    for (unsigned i = 0; i < group->len; i++) {
        WhpxDoorbell *rule = &g_array_index(group, WhpxDoorbell, i);
        WHV_NOTIFICATION_PORT_PARAMETERS params = {
            .NotificationPortType = WHvNotificationPortTypeDoorbell,
            .Doorbell = {
                .GuestAddress = gpa,
                .Length = size,
                .Value = rule->match_data ? rule->data : 0,
                .MatchOnLength = size != 0,
                .MatchOnValue = rule->match_data,
            },
        };
        WHV_NOTIFICATION_PORT_HANDLE port;
        HRESULT hr;

        if (!enable || rule->port_size != size) {
            whpx_doorbell_remove(gpa, rule);
        }
        if (!enable || rule->port) {
            continue;
        }
        hr = whp_dispatch.WHvCreateNotificationPort(
            whpx_global.partition, &params,
            event_notifier_get_handle(rule->notifier), &port);
        if (FAILED(hr)) {
            warn_report("WHPX: Failed to create doorbell at GPA 0x%"
                        HWADDR_PRIx ", hr=%08lx", gpa, hr);
            continue;
        }
        rule->port = port;
        rule->port_size = size;
    }
}

static void whpx_doorbells_update_nearby(hwaddr gpa, unsigned size)
{
    GHashTable *doorbells = whpx_global.doorbells;
    /* A narrowed wildcard (2 bytes) starts at most one byte before overlap. */
    hwaddr first = gpa - MIN(gpa, 1);
    uint64_t count = gpa - first + MAX(size, 1);
    GArray *group;

    if (!whpx_global.doorbells_enabled) {
        return;
    }
    if (whpx_global.in_memory_transaction) {
        whpx_global.doorbells_dirty = true;
        return;
    }

    for (uint64_t i = 0; i < count && i <= UINT64_MAX - first; i++) {
        hwaddr neighbor = first + i;

        if (neighbor == gpa) {
            continue;
        }
        group = g_hash_table_lookup(doorbells, &neighbor);
        if (group && !g_array_index(group, WhpxDoorbell, 0).size) {
            whpx_doorbells_update(neighbor, group);
        }
    }

    group = g_hash_table_lookup(doorbells, &gpa);
    if (group) {
        whpx_doorbells_update(gpa, group);
    }
}

void whpx_doorbells_set_enabled(bool enabled)
{
    GHashTableIter iter;
    gpointer gpa, group;

    if (!whpx_global.doorbells) {
        return;
    }

    assert(bql_locked());
    whpx_global.doorbells_enabled = enabled;
    g_hash_table_iter_init(&iter, whpx_global.doorbells);
    while (g_hash_table_iter_next(&iter, &gpa, &group)) {
        whpx_doorbells_update(*(hwaddr *)gpa, group);
    }
}

static void whpx_eventfd_add(MemoryListener *listener,
                            MemoryRegionSection *section, bool match_data,
                            uint64_t data, EventNotifier *notifier)
{
    hwaddr gpa = section->offset_within_address_space;
    GHashTable *doorbells = whpx_global.doorbells;
    GArray *group = g_hash_table_lookup(doorbells, &gpa);
    WhpxDoorbell rule = {
        .notifier = notifier,
        .data = data,
        .size = int128_get64(section->size),
        .match_data = match_data,
    };

    if (!group) {
        hwaddr *key = g_new(hwaddr, 1);

        *key = gpa;
        group = g_array_new(false, false, sizeof(WhpxDoorbell));
        g_hash_table_insert(doorbells, key, group);
    }
    g_array_append_val(group, rule);
    whpx_doorbells_update_nearby(gpa, rule.size);
}

static void whpx_eventfd_del(MemoryListener *listener,
                            MemoryRegionSection *section, bool match_data,
                            uint64_t data, EventNotifier *notifier)
{
    hwaddr gpa = section->offset_within_address_space;
    unsigned size = int128_get64(section->size);
    GHashTable *doorbells = whpx_global.doorbells;
    GArray *group = g_hash_table_lookup(doorbells, &gpa);

    assert(group);
    for (unsigned i = 0; i < group->len; i++) {
        WhpxDoorbell *rule = &g_array_index(group, WhpxDoorbell, i);

        if (rule->notifier != notifier || rule->size != size ||
            rule->match_data != match_data ||
            (match_data && rule->data != data)) {
            continue;
        }
        whpx_doorbell_remove(gpa, rule);
        g_array_remove_index_fast(group, i);
        if (!group->len) {
            g_hash_table_remove(doorbells, &gpa);
        }
        whpx_doorbells_update_nearby(gpa, size);
        return;
    }
    g_assert_not_reached();
}

static MemoryListener whpx_memory_listener = {
    .name = "whpx",
    .begin = whpx_transaction_begin,
    .commit = whpx_transaction_commit,
    .region_add = whpx_region_add,
    .region_del = whpx_region_del,
    .log_sync = whpx_log_sync,
    .priority = MEMORY_LISTENER_PRIORITY_ACCEL,
};

void whpx_memory_init(void)
{
    if (whp_dispatch.WHvCreateNotificationPort &&
        whp_dispatch.WHvDeleteNotificationPort) {
        whpx_global.doorbells = g_hash_table_new_full(
            g_int64_hash, g_int64_equal, g_free, (GDestroyNotify)g_array_unref);
        whpx_global.doorbells_enabled = true;
        whpx_memory_listener.eventfd_add = whpx_eventfd_add;
        whpx_memory_listener.eventfd_del = whpx_eventfd_del;
    }
    memory_listener_register(&whpx_memory_listener, &address_space_memory);
}

/*
 * Load the functions from the given library, using the given handle. If a
 * handle is provided, it is used, otherwise the library is opened. The
 * handle will be updated on return with the opened one.
 */
static bool load_whp_dispatch_fns(HMODULE *handle,
    WHPFunctionList function_list)
{
    HMODULE hLib = *handle;

    #define WINHV_PLATFORM_DLL "WinHvPlatform.dll"
    #define WHP_LOAD_FIELD_OPTIONAL(return_type, function_name, signature) \
        whp_dispatch.function_name = \
            (function_name ## _t)GetProcAddress(hLib, #function_name); \

    #define WHP_LOAD_FIELD(return_type, function_name, signature) \
        whp_dispatch.function_name = \
            (function_name ## _t)GetProcAddress(hLib, #function_name); \
        if (!whp_dispatch.function_name) { \
            error_report("Could not load function %s", #function_name); \
            goto error; \
        } \

    #define WHP_LOAD_LIB(lib_name, handle_lib) \
    if (!handle_lib) { \
        handle_lib = LoadLibrary(lib_name); \
        if (!handle_lib) { \
            error_report("Could not load library %s.", lib_name); \
            goto error; \
        } \
    } \

    switch (function_list) {
    case WINHV_PLATFORM_FNS_DEFAULT:
        WHP_LOAD_LIB(WINHV_PLATFORM_DLL, hLib)
        LIST_WINHVPLATFORM_FUNCTIONS(WHP_LOAD_FIELD)
        break;
    case WINHV_PLATFORM_FNS_SUPPLEMENTAL:
        WHP_LOAD_LIB(WINHV_PLATFORM_DLL, hLib)
        LIST_WINHVPLATFORM_FUNCTIONS_SUPPLEMENTAL(WHP_LOAD_FIELD_OPTIONAL)
        break;
    }

    *handle = hLib;
    return true;

error:
    if (hLib) {
        FreeLibrary(hLib);
    }

    return false;
}

static void whpx_set_kernel_irqchip(Object *obj, int value,
                                    Error **errp)
{
    struct whpx_state *whpx = &whpx_global;

    switch (value) {
    case ON_OFF_SPLIT_ON:
        whpx->kernel_irqchip_allowed = true;
        whpx->kernel_irqchip_required = true;
        break;

    case ON_OFF_SPLIT_OFF:
        whpx->kernel_irqchip_allowed = false;
        whpx->kernel_irqchip_required = false;
        break;

    case ON_OFF_SPLIT_SPLIT:
        error_setg(errp, "WHPX: split irqchip currently not supported");
        error_append_hint(errp,
            "Try without kernel-irqchip or with kernel-irqchip=on|off");
        break;

    default:
        g_assert_not_reached();
    }
}

static void whpx_set_hyperv(Object *obj, int value, Error **errp)
{
    struct whpx_state *whpx = &whpx_global;

    switch (value) {
    case ON_OFF_AUTO_ON:
        whpx->hyperv_enlightenments_allowed = true;
        whpx->hyperv_enlightenments_required = true;
        break;

    case ON_OFF_AUTO_OFF:
        whpx->hyperv_enlightenments_allowed = false;
        whpx->hyperv_enlightenments_required = false;
        break;

    case ON_OFF_AUTO_AUTO:
        whpx->hyperv_enlightenments_allowed = true;
        whpx->hyperv_enlightenments_required = false;
        break;
    default:
        g_assert_not_reached();
    }
}

static void whpx_cpu_accel_class_init(ObjectClass *oc, const void *data)
{
    AccelCPUClass *acc = ACCEL_CPU_CLASS(oc);

    acc->cpu_instance_init = whpx_cpu_instance_init;
}

/* TYPE_ACCEL_CPU is only registered for current target cpu type */
static bool whpx_cpu_accel_is_available(void)
{
    return !strcmp(target_cpu_type(), CPU_RESOLVING_TYPE);
}

static const TypeInfo whpx_cpu_accel_type = {
    .name = ACCEL_CPU_NAME("whpx"),

    .parent = TYPE_ACCEL_CPU,
    .class_init = whpx_cpu_accel_class_init,
    .is_available = whpx_cpu_accel_is_available,
    .abstract = true,
};

static void whpx_accel_class_init(ObjectClass *oc, const void *data)
{
    AccelClass *ac = ACCEL_CLASS(oc);
    ac->name = "WHPX";
    ac->init_machine = whpx_accel_init;
    ac->pre_resume_vm = whpx_pre_resume_vm;
    ac->allowed = &whpx_allowed;

    object_class_property_add_enum(oc, "kernel-irqchip", "on|off|split",
                                   &OnOffSplit_type_info, NULL,
                                   whpx_set_kernel_irqchip);
    object_class_property_set_description(oc, "kernel-irqchip",
        "Configure WHPX in-kernel irqchip");
    object_class_property_add_enum(oc, "hyperv", "OnOffAuto",
                                   &OnOffAuto_type_info, NULL,
                                   whpx_set_hyperv);
    object_class_property_set_description(oc, "hyperv",
        "Configure Hyper-V enlightenments");

    whpx_arch_accel_class_init(oc);
}

static void whpx_accel_instance_init(Object *obj)
{
    struct whpx_state *whpx = &whpx_global;

    memset(whpx, 0, sizeof(struct whpx_state));
    /* Turn on kernel-irqchip, by default */
    whpx->kernel_irqchip_allowed = true;

    whpx->hyperv_enlightenments_allowed = true;
    whpx->hyperv_enlightenments_required = false;
    /* Value determined at whpx_accel_init */
    whpx->hyperv_enlightenments_enabled = false;
    whpx->ignore_unknown_msr = true;
    whpx->intercept_msr_gp = false;
    whpx->separate_security_domain = true;
}

static const TypeInfo whpx_accel_type = {
    .name = ACCEL_CLASS_NAME("whpx"),
    .parent = TYPE_ACCEL,
    .instance_init = whpx_accel_instance_init,
    .class_init = whpx_accel_class_init,
};

static void whpx_type_init(void)
{
    type_register_static(&whpx_accel_type);
    type_register_static(&whpx_cpu_accel_type);
}

bool init_whp_dispatch(void)
{
    if (whp_dispatch_initialized) {
        return true;
    }

    if (!load_whp_dispatch_fns(&hWinHvPlatform, WINHV_PLATFORM_FNS_DEFAULT)) {
        goto error;
    }
    assert(load_whp_dispatch_fns(&hWinHvPlatform,
        WINHV_PLATFORM_FNS_SUPPLEMENTAL));
    whp_dispatch_initialized = true;

    return true;
error:
    if (hWinHvPlatform) {
        FreeLibrary(hWinHvPlatform);
    }
    return false;
}

type_init(whpx_type_init);
