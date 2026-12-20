// Linux 516.1687 only. The register/stack splits are checked against both the
// callers and the entry loads, not Hex-Rays' guessed vector arguments.
#ifndef _WIN32
#include <cstdint>
#include <cstring>
#include <exception>
#include <sys/mman.h>
#include <unistd.h>

extern thread_local unsigned byond_tracy_send_maps_depth;
static thread_local unsigned client_depth = 0;
static thread_local uint64_t maps_subzone_token = 0;
static thread_local uint64_t client_subzone_token = 0;

extern "C" {
	uint64_t byond_tracy_map_begin(uint32_t loc);
	void byond_tracy_map_end(uint64_t token, uint8_t unwinding);
	void *byond_tracy_send_maps_client_original = nullptr;
	void *byond_tracy_send_client_atom_deltas_original = nullptr;
	void *byond_tracy_send_client_mob_changes_original = nullptr;
	void *byond_tracy_send_client_turfmap_original = nullptr;
	void *byond_tracy_send_client_animations_original = nullptr;
	void *byond_tracy_send_maps_thread_dispatch_original = nullptr;

	// Call-site targets inside send_maps and send_maps_client (Linux 516.1687).
	void *byond_tracy_map_changes_consume_target = nullptr;
	void *byond_tracy_map_deleted_images_target = nullptr;
	void *byond_tracy_map_hud_open_target = nullptr;
	void *byond_tracy_map_hud_close_target = nullptr;
	void *byond_tracy_map_statpanel_target = nullptr;
	void *byond_tracy_map_client_prep_target = nullptr;
	void *byond_tracy_map_worker_callbacks_target = nullptr;
	void *byond_tracy_map_update_chunks_target = nullptr;
	void *byond_tracy_map_changed_turfs_target = nullptr;
	void *byond_tracy_map_turf_chunk_info_target = nullptr;
	void *byond_tracy_map_vis_check_open_target = nullptr;
	void *byond_tracy_map_turf_loop_open_target = nullptr;
	void *byond_tracy_map_movables_close_target = nullptr;
}

extern "C" bool byond_tracy_patch_rel32(uintptr_t call_site, int32_t new_rel32) {
	long page = sysconf(_SC_PAGESIZE);
	if (page <= 0)
		return false;
	uintptr_t mask = static_cast<uintptr_t>(page) - 1;
	uintptr_t disp = call_site + 1;
	uintptr_t start = disp & ~mask;
	uintptr_t end = (disp + 4 + mask) & ~mask;
	if (mprotect(reinterpret_cast<void *>(start), end - start, PROT_READ | PROT_WRITE | PROT_EXEC) != 0)
		return false;
	std::memcpy(reinterpret_cast<void *>(disp), &new_rel32, sizeof(new_rel32));
	mprotect(reinterpret_cast<void *>(start), end - start, PROT_READ | PROT_EXEC);
	return true;
}

static void maps_subzone_open(uint32_t loc) {
	if (maps_subzone_token != 0) {
		byond_tracy_map_end(maps_subzone_token, 0);
		maps_subzone_token = 0;
	}
	maps_subzone_token = byond_tracy_map_begin(loc);
}

static void maps_subzone_close(uint8_t unwinding) {
	if (maps_subzone_token != 0) {
		uint64_t tok = maps_subzone_token;
		maps_subzone_token = 0;
		byond_tracy_map_end(tok, unwinding);
	}
}

extern "C" void byond_tracy_maps_subzone_cleanup(uint8_t unwinding) {
	maps_subzone_close(unwinding);
}

static void client_subzone_switch(uint32_t next_loc, uint8_t unwinding = 0) {
	if (client_subzone_token != 0) {
		uint64_t tok = client_subzone_token;
		client_subzone_token = 0;
		byond_tracy_map_end(tok, unwinding);
	}
	if (next_loc != 0)
		client_subzone_token = byond_tracy_map_begin(next_loc);
}

struct MapZone {
	bool active;
	uint64_t token;
	int exceptions_at_open;

	MapZone(uint32_t loc, bool active)
		: active(active), token(active ? byond_tracy_map_begin(loc) : 0),
		  exceptions_at_open(std::uncaught_exceptions()) {}
	~MapZone() {
		if (active)
			byond_tracy_map_end(token, std::uncaught_exceptions() > exceptions_at_open);
	}
	MapZone(const MapZone &) = delete;
	MapZone &operator=(const MapZone &) = delete;
};

using ClientFn = uint32_t(__attribute__((regparm(1))) *)(uint32_t);
extern "C" __attribute__((regparm(1))) uint32_t byond_tracy_send_maps_client_hook(uint32_t client) {
	struct ClientScope {
		ClientScope() { ++client_depth; }
		~ClientScope() { --client_depth; }
	} scope;
	MapZone zone(6, true);
	// Destroyed before `zone`, so any open vis/turf subzone closes inside map client send.
	struct ClientSubzoneGuard {
		uint64_t prev = client_subzone_token;
		int exceptions_at_open = std::uncaught_exceptions();
		ClientSubzoneGuard() { client_subzone_token = 0; }
		~ClientSubzoneGuard() {
			client_subzone_switch(0, std::uncaught_exceptions() > exceptions_at_open);
			client_subzone_token = prev;
		}
	} subzone_guard;
	return reinterpret_cast<ClientFn>(byond_tracy_send_maps_client_original)(client);
}

using AtomFn = uint32_t(__attribute__((regparm(3))) *)(uint32_t, void *, void *, uint8_t *);
extern "C" __attribute__((regparm(3))) uint32_t byond_tracy_send_client_atom_deltas_hook(
	uint32_t client, void *container, void *message, uint8_t *more_pending) {
	MapZone zone(7, client_depth != 0);
	return reinterpret_cast<AtomFn>(byond_tracy_send_client_atom_deltas_original)(
		client, container, message, more_pending);
}

// Five stack words follow eax/edx/ecx. Keeping them as words avoids GCC
// choosing a different ABI for the decompiler's made-up __m128i parameter.
using MobFn = uint32_t(__attribute__((regparm(3))) *)(
	uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t);
extern "C" __attribute__((regparm(3))) uint32_t byond_tracy_send_client_mob_changes_hook(
	uint32_t client, uint32_t tag, uint32_t id, uint32_t a, uint32_t b,
	uint32_t c, uint32_t d, uint32_t flags) {
	MapZone zone(8, client_depth != 0);
	return reinterpret_cast<MobFn>(byond_tracy_send_client_mob_changes_original)(
		client, tag, id, a, b, c, d, flags);
}

using TurfmapFn = uint32_t(__attribute__((regparm(2))) *)(void *, uint32_t);
extern "C" __attribute__((regparm(2))) uint32_t byond_tracy_send_client_turfmap_hook(
	void *message, uint32_t client) {
	MapZone zone(9, client_depth != 0);
	return reinterpret_cast<TurfmapFn>(byond_tracy_send_client_turfmap_original)(message, client);
}

using AnimationsFn = uint32_t (*)(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t);
extern "C" uint32_t byond_tracy_send_client_animations_hook(
	uint32_t client, uint32_t tag, uint32_t id, uint32_t pending, uint32_t flags) {
	MapZone zone(10, client_depth != 0);
	return reinterpret_cast<AnimationsFn>(byond_tracy_send_client_animations_original)(
		client, tag, id, pending, flags);
}

using DispatchFn = uint32_t (*)(void *, uint32_t, uint32_t, uint32_t, uint32_t);
extern "C" uint32_t byond_tracy_send_maps_thread_dispatch_hook(
	void *pool, uint32_t a, uint32_t b, uint32_t threads, uint32_t grain) {
	MapZone zone(11, byond_tracy_send_maps_depth != 0);
	return reinterpret_cast<DispatchFn>(byond_tracy_send_maps_thread_dispatch_original)(
		pool, a, b, threads, grain);
}

// Call-site wrappers inside send_maps (main thread).

using VoidFn = void (*)();
extern "C" void byond_tracy_map_changes_consume_call() {
	MapZone zone(30, true);
	reinterpret_cast<VoidFn>(byond_tracy_map_changes_consume_target)();
}

extern "C" __attribute__((regparm(1))) uint32_t byond_tracy_map_deleted_images_call(uint32_t client) {
	MapZone zone(31, true);
	return reinterpret_cast<ClientFn>(byond_tracy_map_deleted_images_target)(client);
}

using HudOpenFn = uint32_t (*)(void *, uint32_t, uint32_t);
extern "C" uint32_t byond_tracy_map_hud_open_call(void *list, uint32_t tag, uint32_t id) {
	maps_subzone_open(32);
	uint32_t has_hud = reinterpret_cast<HudOpenFn>(byond_tracy_map_hud_open_target)(list, tag, id);
	if (has_hud == 0)
		maps_subzone_close(0);
	return has_hud;
}

using MsgDestroyFn = void (*)(void *);
extern "C" void byond_tracy_map_hud_close_call(void *msg) {
	reinterpret_cast<MsgDestroyFn>(byond_tracy_map_hud_close_target)(msg);
	maps_subzone_close(0);
}

extern "C" __attribute__((regparm(1))) uint32_t byond_tracy_map_statpanel_call(uint32_t client) {
	MapZone zone(33, true);
	return reinterpret_cast<ClientFn>(byond_tracy_map_statpanel_target)(client);
}

using CdeclU32Fn = uint32_t (*)(uint32_t);
extern "C" uint32_t byond_tracy_map_client_prep_call(uint32_t client) {
	MapZone zone(34, true);
	return reinterpret_cast<CdeclU32Fn>(byond_tracy_map_client_prep_target)(client);
}

using ProcessCallbacksFn = uint32_t (*)(void *);
extern "C" uint32_t byond_tracy_map_worker_callbacks_call(void *mgr) {
	MapZone zone(35, true);
	return reinterpret_cast<ProcessCallbacksFn>(byond_tracy_map_worker_callbacks_target)(mgr);
}

// Call-site wrappers inside send_maps_client (worker threads or main thread).

using UpdateChunksFn = uint32_t (*)(uint32_t, void *);
extern "C" uint32_t byond_tracy_map_update_chunks_call(uint32_t client, void *coords) {
	MapZone zone(36, true);
	return reinterpret_cast<UpdateChunksFn>(byond_tracy_map_update_chunks_target)(client, coords);
}

extern "C" __attribute__((regparm(1))) uint32_t byond_tracy_map_changed_turfs_call(uint32_t client) {
	MapZone zone(37, true);
	return reinterpret_cast<ClientFn>(byond_tracy_map_changed_turfs_target)(client);
}

extern "C" __attribute__((regparm(1))) uint32_t byond_tracy_map_turf_chunk_info_call(uint32_t client) {
	MapZone zone(38, true);
	return reinterpret_cast<ClientFn>(byond_tracy_map_turf_chunk_info_target)(client);
}

using VisCheckOpenFn = uint32_t (*)(uint32_t, void *, void *, void *);
extern "C" uint32_t byond_tracy_map_vis_check_open_call(
	uint32_t client, void *a, void *b, void *c) {
	client_subzone_switch(39);
	return reinterpret_cast<VisCheckOpenFn>(byond_tracy_map_vis_check_open_target)(client, a, b, c);
}

// i386 SysV ABI returns an 8-byte struct via hidden sret pointer popped with `ret 4`,
// matching `locate_turf_at_xyz`.
struct ValueRet {
	uint32_t type;
	uint32_t data;
};
using LocateTurfFn = ValueRet (*)(uint32_t, uint32_t, uint32_t);
extern "C" ValueRet byond_tracy_map_turf_loop_open_call(uint32_t x, uint32_t y, uint32_t z) {
	client_subzone_switch(40);
	return reinterpret_cast<LocateTurfFn>(byond_tracy_map_turf_loop_open_target)(x, y, z);
}

using MsgInitFn = uint32_t (*)(void *);
extern "C" uint32_t byond_tracy_map_movables_close_call(void *msg) {
	client_subzone_switch(0);
	return reinterpret_cast<MsgInitFn>(byond_tracy_map_movables_close_target)(msg);
}
#endif
