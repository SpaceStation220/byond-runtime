// Stand-ins for the three BYOND functions the profiler wraps. Each one opens a
// zone, calls the original through retour's trampoline, and closes the zone
// from a destructor.
//
// The destructor is the point. A DM runtime error travels as a C++ exception,
// and a zone end written after the call would be skipped whenever one passes
// through. Phase 0 found `exec_proc` catches its own frame's errors, so this is
// the cheap way to stay right if some path does not, not a known live case.
//
// No Rust frame may sit between BYOND and these on an unwinding path: an
// exception crossing a Rust `extern "C"` frame kills the process. The callbacks
// below are only ever called, never unwound through.

#include <cstdint>
#include <exception>

#ifdef _WIN32
#define LINUX_REGPARM2
#else
#define LINUX_REGPARM2 __attribute__((regparm(2)))
#endif

struct Value {
	uint32_t type;
	uint32_t value;
};

// Just the two fields read here.
struct ProcInstanceHead {
	uint32_t proc_id; // +0x00
	uint8_t unread[0x14];
	void *context; // +0x18, non-null when the scheduler resumes a slept frame
};

// Must match `ZoneKind` and `EngineLoc` in zones.rs.
static const uint8_t KIND_INTERPRETED = 0;
static const uint8_t KIND_RESUMED = 1;
static const uint8_t KIND_ENGINE = 3;
static const uint32_t LOC_SERVER_TICK = 0;
static const uint32_t LOC_SEND_MAPS = 1;

extern "C" {
	void *byond_tracy_exec_proc_original = nullptr;
	void *byond_tracy_server_tick_original = nullptr;
	void *byond_tracy_send_maps_original = nullptr;

	uint64_t byond_tracy_zone_begin(uint32_t loc, uint8_t kind);
	void byond_tracy_zone_end(uint64_t token, uint8_t unwinding);
	void byond_tracy_tick_enter();
}

struct ZoneScope {
	uint64_t token;
	int exceptions_at_open;

	ZoneScope(uint32_t loc, uint8_t kind)
		: token(byond_tracy_zone_begin(loc, kind)),
		  exceptions_at_open(std::uncaught_exceptions()) {}

	~ZoneScope() {
		byond_tracy_zone_end(token, std::uncaught_exceptions() > exceptions_at_open);
	}

	ZoneScope(const ZoneScope &) = delete;
	ZoneScope(ZoneScope &&) = delete;
	ZoneScope &operator=(const ZoneScope &) = delete;
	ZoneScope &operator=(ZoneScope &&) = delete;
};

// W: plain cdecl, `Value` back in edx:eax. L: eax = hidden return buffer,
// edx = ProcInstance*, same typedef as dmeow's abi_linux.cpp.
using ExecProcFn = Value(LINUX_REGPARM2 *)(ProcInstanceHead *);

extern "C" LINUX_REGPARM2 Value byond_tracy_exec_proc_hook(ProcInstanceHead *instance) {
	uint8_t kind = instance->context != nullptr ? KIND_RESUMED : KIND_INTERPRETED;
	ZoneScope zone(instance->proc_id, kind);
	return reinterpret_cast<ExecProcFn>(byond_tracy_exec_proc_original)(instance);
}

// A TimeLib timer callback. W returns an int nobody reads, L returns nothing.
#ifdef _WIN32
using ServerTickFn = int (*)();
extern "C" int byond_tracy_server_tick_hook() {
#else
using ServerTickFn = void (*)();
extern "C" void byond_tracy_server_tick_hook() {
#endif
	// Before the zone opens, so a capture can start here with nothing open.
	byond_tracy_tick_enter();
	ZoneScope zone(LOC_SERVER_TICK, KIND_ENGINE);
	return reinterpret_cast<ServerTickFn>(byond_tracy_server_tick_original)();
}

using SendMapsFn = void (*)();

#ifndef _WIN32
thread_local unsigned byond_tracy_send_maps_depth = 0;
extern "C" void byond_tracy_maps_subzone_cleanup(uint8_t unwinding);
#endif

extern "C" void byond_tracy_send_maps_hook() {
#ifndef _WIN32
	struct SendMapsScope {
		SendMapsScope() { ++byond_tracy_send_maps_depth; }
		~SendMapsScope() { --byond_tracy_send_maps_depth; }
	} scope;
#endif
	ZoneScope zone(LOC_SEND_MAPS, KIND_ENGINE);
#ifndef _WIN32
	// Destroyed before `zone`, so any open HUD subzone closes inside send_maps.
	struct SubzoneGuard {
		int exceptions_at_open = std::uncaught_exceptions();
		~SubzoneGuard() {
			byond_tracy_maps_subzone_cleanup(std::uncaught_exceptions() > exceptions_at_open);
		}
	} subzone_guard;
#endif
	reinterpret_cast<SendMapsFn>(byond_tracy_send_maps_original)();
}
