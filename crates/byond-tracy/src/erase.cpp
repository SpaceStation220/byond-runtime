// Hard-delete zones. All three functions are plain cdecl with stack arguments
// on both platforms, checked at their callers on 516.1687, so one file serves
// both. Arguments are declared as words because only the pass-through matters.
// The string tree rebuild lives here too, since it opens the same kind of zone.
#include <cstdint>
#include <exception>

extern "C" {
	uint64_t byond_tracy_erase_begin(uint32_t loc);
	// The map phases' end call: a token decodes the same whichever zone made it.
	void byond_tracy_map_end(uint64_t token, uint8_t unwinding);
	void *byond_tracy_erase_ref_original = nullptr;
	void *byond_tracy_erase_image_ref_original = nullptr;
	void *byond_tracy_scan_mem_original = nullptr;
#ifndef _WIN32
	void *byond_tracy_rebalance_strings_original = nullptr;
	void *byond_tracy_turf_slot_gc_original = nullptr;
	void *byond_tracy_pathfind_step_dir_original = nullptr;
	uint32_t byond_tracy_turf_slot_gc_tick();
	void byond_tracy_turf_slot_gc_ran();
#endif
}

// Must match `EngineLoc` in zones.rs.
static const uint32_t LOC_ERASE_REF = 12;
static const uint32_t LOC_ERASE_IMAGE_REF = 13;
static const uint32_t LOC_SCAN_MEM = 14;
#ifndef _WIN32
static const uint32_t LOC_REBALANCE_STRINGS = 15;
static const uint32_t LOC_TURF_SLOT_GC = 22;
static const uint32_t LOC_PATHFIND_STEP_DIR = 23;
#endif

struct EraseZone {
	uint64_t token;
	int exceptions_at_open;
	bool report_unwinding;

	// scan_mem leaves through GarbageScanFinished once the last reference is
	// found. That is how it finishes, so it must not read as a runtime error.
	EraseZone(uint32_t loc, bool report_unwinding)
		: token(byond_tracy_erase_begin(loc)),
		  exceptions_at_open(std::uncaught_exceptions()),
		  report_unwinding(report_unwinding) {}

	~EraseZone() {
		byond_tracy_map_end(
			token, report_unwinding && std::uncaught_exceptions() > exceptions_at_open);
	}

	EraseZone(const EraseZone &) = delete;
	EraseZone &operator=(const EraseZone &) = delete;
};

using EraseRefFn = uint32_t (*)(uint32_t, uint32_t, uint32_t);
extern "C" uint32_t byond_tracy_erase_ref_hook(uint32_t tag, uint32_t data, uint32_t refcount) {
	EraseZone zone(LOC_ERASE_REF, true);
	return reinterpret_cast<EraseRefFn>(byond_tracy_erase_ref_original)(tag, data, refcount);
}

using EraseImageRefFn = void (*)(uint32_t, uint32_t);
extern "C" void byond_tracy_erase_image_ref_hook(uint32_t tag, uint32_t data) {
	EraseZone zone(LOC_ERASE_IMAGE_REF, true);
	reinterpret_cast<EraseImageRefFn>(byond_tracy_erase_image_ref_original)(tag, data);
}

using ScanMemFn = uint32_t (*)(uint32_t, uint32_t, uint32_t, uint32_t);
extern "C" uint32_t byond_tracy_scan_mem_hook(uint32_t a, uint32_t b, uint32_t c, uint32_t flags) {
	EraseZone zone(LOC_SCAN_MEM, false);
	return reinterpret_cast<ScanMemFn>(byond_tracy_scan_mem_original)(a, b, c, flags);
}

// Windows inlines the mid-round rebuild into its string tree search, so a hook
// on this entry would only see world load there. Linux calls it out of line.
#ifndef _WIN32
using RebalanceStringsFn = void (*)();
extern "C" void byond_tracy_rebalance_strings_hook() {
	EraseZone zone(LOC_REBALANCE_STRINGS, true);
	reinterpret_cast<RebalanceStringsFn>(byond_tracy_rebalance_strings_original)();
}

// cdecl with one stack word, 0 from server_tick and 1 from turf_slot_intern.
// The original overwrites its own copy of the word before it returns, so this
// never reads the argument after the call. server_tick calls it every tick and
// it mostly returns at once, so a run is told by the last-run tick it stores.
using TurfSlotGcFn = void (*)(uint32_t);
extern "C" void byond_tracy_turf_slot_gc_hook(uint32_t when) {
	uint32_t before = byond_tracy_turf_slot_gc_tick();
	{
		EraseZone zone(LOC_TURF_SLOT_GC, true);
		reinterpret_cast<TurfSlotGcFn>(byond_tracy_turf_slot_gc_original)(when);
	}
	if (byond_tracy_turf_slot_gc_tick() != before) {
		byond_tracy_turf_slot_gc_ran();
	}
}

// Plain cdecl: `(this, ref.tag, ref.data, trg.tag, trg.data, min, speed, out_dirs)`.
using PathfindStepDirFn = int32_t (*)(
	uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t);
extern "C" int32_t byond_tracy_pathfind_step_dir_hook(
	uint32_t this_ptr,
	uint32_t ref_tag,
	uint32_t ref_data,
	uint32_t trg_tag,
	uint32_t trg_data,
	uint32_t min_tiles,
	uint32_t speed_bits,
	uint32_t out_dirs) {
	EraseZone zone(LOC_PATHFIND_STEP_DIR, true);
	return reinterpret_cast<PathfindStepDirFn>(byond_tracy_pathfind_step_dir_original)(
		this_ptr, ref_tag, ref_data, trg_tag, trg_data, min_tiles, speed_bits, out_dirs);
}
#endif
