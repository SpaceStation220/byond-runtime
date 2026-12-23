// Makes BYOND rebuild its string tree a few hundred times, then checks what
// byond-speedups did about it. Strings made in increasing order pile up as one
// long chain in the tree, which is what trips the rebuild.
//
// What proves the patch is the stats, not the lookups at the end. A rebuild
// that left a wrong tree is followed at once by another one (the lookup that
// asked for the first retries into the wrong tree and trips it again), so from
// DM the tree is never seen wrong. A patched rebuild that is wrong shows up as
// a fallback in `on` mode and as a mismatch in `check` mode.
//
// BYOND_SPEEDUPS_STRING_REBUILD picks the mode (on, check, off), the same as
// for the library. SPEEDUPS_TEST_STRINGS sets how many strings to make.
//
// The load, truth, turf var and icon patches return nothing to compare, so the
// world prints a digest of ref counts, var reads, truth answers, turf var reads
// and icon copy pixels that runs through the patched code. run_tests.sh fails unless every mode prints the same digest as
// the `off` run, which has those patches switched off too.

#define DEFAULT_STRING_COUNT 200000
#define REBOOT_MARKER "speedups_reboot.txt"

/world
	view = 7

/datum/speedups_probe
	var/stored = 5
	var/held

// DM numbers are 32-bit floats, so this overflows at run time
/proc/speedups_infinity()
	var/big = text2num("1e38")
	return big * big

/proc/speedups_digest()
	var/list/rows = list()
	var/datum/speedups_probe/probe = new
	var/list/anchor = list()
	anchor[++anchor.len] = probe
	var/list/box = list(1, 2)
	var/before = refcount(probe)
	probe.held = box
	var/copy = probe
	var/second = copy
	rows += "refs [before] [refcount(probe)] [refcount(box)]"
	copy = null
	second = null
	probe.held = null
	rows += "refs_after [refcount(probe)] [refcount(box)] [second]"
	probe.held = "text"
	rows += "vars [probe.stored] [probe.held] [probe.vars["held"]] [probe.vars["stored"]]"
	// built at run time so dm.exe cannot fold the tests away
	var/zero = text2num("0")
	var/inf = speedups_infinity()
	for(var/x in list(zero, -zero, text2num("1"), inf - inf, text2num("0.5"), -inf))
		var/branch = 0
		if(x)
			branch = 1
		rows += "truth [!x] [x ? 1 : 0] [branch]"
	return jointext(rows, ";")

// The view list index: a map crowded enough that every view-family list gets
// past 256 things, with objs and mobs whose bounds reach into the turfs around
// them, read from several centers and distances. Each row is the list's
// length and an md5 of its refs in order, so a wrong "already in the list"
// answer changes the digest.
#define VIEW_MAP_SIZE 31
#define VIEW_MAP_MIDDLE 16
#define VIEW_CROWD_RADIUS 10

/obj/speedups_thing
/mob/speedups_thing

/obj/speedups_big
	bound_width = 96
	bound_height = 96

/mob/speedups_big
	bound_width = 96
	bound_height = 96

// a band of rows; view() adds each turf's area once, so areas met after the
// list passes 256 things are the ones whose first visit misses
/area/speedups_band

/proc/speedups_view_row(name, list/things)
	var/list/refs = list()
	for(var/thing in things)
		refs += "\ref[thing]"
	return "[name] [length(things)] [md5(jointext(refs, ","))]"

/proc/speedups_views()
	world.maxx = VIEW_MAP_SIZE
	world.maxy = VIEW_MAP_SIZE
	world.maxz = 1
	var/list/bands = list()
	for(var/turf/T in block(locate(1, 1, 1), locate(VIEW_MAP_SIZE, VIEW_MAP_SIZE, 1)))
		var/band = round(T.y / 3) + 1
		while(length(bands) < band)
			bands += new /area/speedups_band
		var/area/A = bands[band]
		A.contents += T
		if(abs(T.x - VIEW_MAP_MIDDLE) > VIEW_CROWD_RADIUS || abs(T.y - VIEW_MAP_MIDDLE) > VIEW_CROWD_RADIUS)
			continue
		new /obj/speedups_thing(T)
		new /obj/speedups_thing(T)
		new /mob/speedups_thing(T)
	for(var/i in 0 to 39)
		var/turf/T = locate(8 + (i % 8) * 2, 8 + round(i / 8) * 3, 1)
		if(i % 2)
			new /mob/speedups_big(T)
		else
			new /obj/speedups_big(T)
	// eyes not on a turf: a mob in an obj, an obj in a mob. view() lists the
	// eye's own contents first, then looks for its container among them, so
	// the boxed mob carries more than 256 things.
	var/obj/box = new /obj/speedups_thing(locate(15, 17, 1))
	var/mob/boxed = new /mob/speedups_thing(box)
	for(var/i in 1 to 300)
		new /obj/speedups_thing(boxed)
	var/mob/holder = new /mob/speedups_thing(locate(17, 15, 1))
	var/obj/held = new /obj/speedups_thing(holder)
	var/list/rows = list()
	for(var/center in list(locate(16, 16, 1), locate(12, 14, 1), locate(20, 19, 1), boxed, held))
		for(var/dist in list(4, 7, 10))
			rows += speedups_view_row("view", view(dist, center))
			rows += speedups_view_row("oview", oview(dist, center))
			rows += speedups_view_row("range", range(dist, center))
			rows += speedups_view_row("orange", orange(dist, center))
			rows += speedups_view_row("hearers", hearers(dist, center))
			rows += speedups_view_row("ohearers", ohearers(dist, center))
			rows += speedups_view_row("viewers", viewers(dist, center))
			rows += speedups_view_row("oviewers", oviewers(dist, center))
	return jointext(rows, ";")

// Turf var records: set a var on every turf of a map that holds several
// records per bucket, grow the map (which relinks every chain) and set more,
// then read every turf back. Linking a record at the wrong end or into the
// wrong field loses or mixes up marks, which the digest shows.
#define TURF_MAP_SIZE 31

/turf/var/speedups_mark

/proc/speedups_turf_vars()
	world.maxx = TURF_MAP_SIZE
	world.maxy = TURF_MAP_SIZE
	world.maxz = 4
	for(var/turf/T in block(locate(1, 1, 1), locate(TURF_MAP_SIZE, TURF_MAP_SIZE, 4)))
		T.speedups_mark = "first [T.x] [T.y] [T.z]"
	world.maxz = 6
	for(var/turf/T in block(locate(1, 1, 5), locate(TURF_MAP_SIZE, TURF_MAP_SIZE, 6)))
		T.speedups_mark = "late [T.x] [T.y] [T.z]"
	for(var/turf/T in block(locate(1, 1, 2), locate(TURF_MAP_SIZE, 10, 3)))
		T.speedups_mark = "changed [T.x] [T.y] [T.z]"
	var/list/marks = list()
	for(var/turf/T in block(locate(1, 1, 1), locate(TURF_MAP_SIZE, TURF_MAP_SIZE, 6)))
		marks += T.speedups_mark
	return "turfs [length(marks)] [md5(jointext(marks, ","))]"

// Icon copies, which go through the frame loop the icon frame share patch
// rewrites. An icon with three states, four dirs and two frames each, built from
// speedups.dmi at run time (DM cannot draw on a blank icon), then every state and
// dir drawn out of it, a drawn copy that must change while a fresh copy and the
// source stay put, and a whole-icon copy with a state inserted.
/proc/speedups_icon_pixels(icon/I)
	var/list/pixels = list()
	for(var/y = 1, y <= I.Height(), y += 3)
		for(var/x = 1, x <= I.Width(), x += 3)
			pixels += "[I.GetPixel(x, y)]"
	return md5(jointext(pixels, ","))

/proc/speedups_icon_copies()
	var/list/dirs = list(SOUTH, NORTH, EAST, WEST)
	var/icon/built = new('speedups.dmi')
	for(var/s in 1 to 3)
		for(var/d in dirs)
			for(var/f in 1 to 2)
				var/icon/frame = new('speedups.dmi', "base")
				frame.DrawBox(rgb(s * 60, d * 10, f * 100), s, d, s + f * 4, d + 8)
				built.Insert(frame, "s[s]", d, f)
	var/list/rows = list()
	for(var/s in icon_states(built))
		for(var/d in dirs)
			for(var/f in 1 to 2)
				rows += speedups_icon_pixels(icon(built, s, d, f))
	var/icon/drawn = icon(built, "s2", EAST)
	var/before = speedups_icon_pixels(drawn)
	drawn.DrawBox("#ff00ff", 1, 1, 32, 32)
	rows += "drawn changed=[speedups_icon_pixels(drawn) != before] fresh same=[speedups_icon_pixels(icon(built, "s2", EAST)) == before]"
	var/icon/whole = new(built)
	whole.Insert(icon(built, "s1", NORTH, 2), "added")
	rows += "whole [length(icon_states(built))] [length(icon_states(whole))] [speedups_icon_pixels(icon(whole, "added"))] [speedups_icon_pixels(icon(built, "s3", WEST, 2))]"
	return "icons [length(rows)] [md5(jointext(rows, ";"))] [rows[length(rows) - 1]]"

// Proc lookups by name. The two types' proc names interleave, so (if string ids
// follow the order names first appear in) each type's map lacks names at the
// start, in the middle and at the end, and `hascall()` on those has to say no.
// The child overrides one proc and calls `..()`, and `world` is the one value
// type whose lookup goes through the dispatcher's tail jump. Three passes, so
// the second and third are answered from what the first remembered.
/datum/speedups_names_a
/datum/speedups_names_b
/datum/speedups_names_a/child

/datum/speedups_names_b/proc/name_00()
	return 0

/datum/speedups_names_a/proc/name_01()
	return 1

/datum/speedups_names_b/proc/name_02()
	return 2

/datum/speedups_names_a/proc/name_03()
	return 3

/datum/speedups_names_b/proc/name_04()
	return 4

/datum/speedups_names_a/proc/name_05()
	return 5

/datum/speedups_names_a/child/name_03()
	return ..() + 30

/world/proc/speedups_world_name()
	return 7

// For procshare, which keeps only a type's own names in its table: `shared_b`
// defines nothing, so its table is empty and `c`'s `..()` has to reach `a`
// through it. `d` inherits `c`'s override and `a`'s other proc without defining
// either, and adds a verb.
/datum/speedups_shared_a
/datum/speedups_shared_a/shared_b
/datum/speedups_shared_a/shared_b/shared_c
/datum/speedups_shared_a/shared_b/shared_c/shared_d

/datum/speedups_shared_a/proc/name_10()
	return 10

/datum/speedups_shared_a/proc/name_11()
	return 11

/datum/speedups_shared_a/shared_b/shared_c/name_10()
	return ..() + 100

/datum/speedups_shared_a/shared_b/shared_c/shared_d/verb/name_12()
	return 12

/proc/speedups_proc_names()
	var/list/things = list(new /datum/speedups_names_a, new /datum/speedups_names_b, new /datum/speedups_names_a/child, world, new /datum/speedups_shared_a, new /datum/speedups_shared_a/shared_b, new /datum/speedups_shared_a/shared_b/shared_c, new /datum/speedups_shared_a/shared_b/shared_c/shared_d)
	var/list/names = list("name_00", "name_01", "name_02", "name_03", "name_04", "name_05", "name_06", "name_10", "name_11", "name_12", "speedups_world_name", "speedups_never_defined")
	var/list/rows = list()
	for(var/pass in 1 to 3)
		for(var/i in 1 to length(things))
			var/thing = things[i]
			for(var/name in names)
				var/answer = "none"
				if(hascall(thing, name))
					answer = "[call(thing, name)()]"
				rows += "[pass] [i] [name] [answer]"
	return jointext(rows, ",")

// The turf slot probe, which every mode has since it patches nothing. A look no
// turf had before adds a slot, and dead slots wait for a rare GC, so 3,000
// fresh looks add exactly 3,000; that many over 1024 buckets means the probe
// has to follow the chain links to count them.
/proc/speedups_turf_slots()
	var/failures = 0
	var/list/lines = list()
	lines += call_ext(speedups_dll(), "byond_speedups_turf_slots")()
	var/list/turfs = block(locate(1, 1, 1), locate(world.maxx, world.maxy, 1))
	for(var/i in 1 to 3000)
		var/turf/T = turfs[(i - 1) % length(turfs) + 1]
		T.icon_state = "speedups_slot_[i]"
	lines += call_ext(speedups_dll(), "byond_speedups_turf_slots")()
	// the cell array and its count move, and the probe has to read them again
	world.maxz++
	lines += call_ext(speedups_dll(), "byond_speedups_turf_slots")()
	for(var/line in lines)
		world.log << "SPEEDUPS_TEST_TURF_SLOTS: [line]"
		for(var/key in list("turf_slots", "turf_slots_used", "turf_slot_cells", "turf_slot_chain_min", "turf_slot_chain_median", "turf_slot_chain_p90", "turf_slot_chain_max", "turf_slot_mean_walk", "turf_slot_probe_us"))
			failures += speedups_expect(isnum(speedups_stat(line, key)), "the turf slot probe gave no [key]")
		failures += speedups_expect(speedups_stat(line, "turf_slots_used") <= speedups_stat(line, "turf_slots"), "more turf slots in use than in the hash")
	var/grew = speedups_stat(lines[2], "turf_slots") - speedups_stat(lines[1], "turf_slots")
	failures += speedups_expect(grew == 3000, "3,000 new turf looks added [grew] turf slots")
	var/cells = world.maxx * world.maxy * world.maxz
	failures += speedups_expect(speedups_stat(lines[3], "turf_slot_cells") == cells, "the probe saw [speedups_stat(lines[3], "turf_slot_cells")] map cells, not [cells]")
	return failures

/proc/speedups_dll()
	var/static/cached
	if(!cached)
		cached = world.GetConfig("env", "BYOND_SPEEDUPS_DLL") || "./libbyond_speedups.so"
	return cached

// One value out of the stats line of `key=value` pairs.
/proc/speedups_stat(stats, key)
	for(var/pair in splittext(stats, " "))
		var/list/parts = splittext(pair, "=")
		if(parts[1] == key)
			return text2num(parts[2])
	return null

/turf/speedups_wall
	density = 1

/turf/speedups_open
	density = 0

/turf/speedups_opaque
	opacity = 1

/area/speedups_dark
	luminosity = 0

/area/speedups_lit
	luminosity = 1

/area/speedups_opaque_area
	opacity = 1
	luminosity = 0

/obj/speedups_blocker
	opacity = 1

/obj/speedups_lamp
	luminosity = 4

/obj/speedups_infra
	infra_luminosity = 3

/mob/speedups_seer
	see_infrared = 1

/proc/speedups_flush_view(turf/T)
	return length(view(1, T))

/proc/speedups_sight_cache(mode)
	var/z = world.maxz + 1
	world.maxz = z
	var/area/speedups_dark/dark_a = new
	var/area/speedups_lit/lit_a = new
	var/area/speedups_opaque_area/op_a = new
	for(var/x in 1 to 15)
		for(var/y in 1 to 15)
			var/turf/T = new /turf/speedups_open(locate(x, y, z))
			T.luminosity = 0
			dark_a.contents += T
	var/turf/center = locate(8, 8, z)
	var/turf/corner = locate(1, 1, z)
	var/turf/target_t = locate(8, 11, z)
	var/mob/speedups_thing/listener = new(target_t)
	var/mob/speedups_seer/seer = new(center)
	var/list/rows = list()

	// Baseline in dark area, then pure visual edits (filtered)
	rows += speedups_view_row("sc_dark_v", view(5, center))
	rows += speedups_view_row("sc_dark_h", hearers(5, center))
	center.icon_state = "noop_visual"
	center.dir = NORTH
	listener.name = "noop_mob"
	var/obj/speedups_thing/plain = new(locate(8, 9, z))
	plain.loc = locate(8, 10, z)
	del(plain)
	rows += speedups_view_row("sc_after_noop", view(5, center))

	// Lit obj enters, changes luminosity, leaves/deletes
	var/obj/speedups_lamp/lamp = new(locate(8, 9, z))
	rows += speedups_view_row("sc_lamp_on", view(5, center))
	lamp.luminosity = 0
	rows += speedups_view_row("sc_lamp_dim", view(5, center))
	lamp.luminosity = 4
	rows += speedups_view_row("sc_lamp_back", view(5, center))
	del(lamp)
	rows += speedups_view_row("sc_lamp_del", view(5, center))

	// Infrared obj with see_infrared mob vs plain turf viewer
	var/obj/speedups_infra/inf_o = new(locate(8, 10, z))
	rows += speedups_view_row("sc_infra_seer", view(5, seer))
	rows += speedups_view_row("sc_infra_plain", view(5, center))
	inf_o.infra_luminosity = 0
	rows += speedups_view_row("sc_infra_off", view(5, seer))
	del(inf_o)

	// Area luminosity and opacity edits (O(1) area_sight updates)
	dark_a.luminosity = 1
	rows += speedups_view_row("sc_area_lit", view(5, center))
	dark_a.opacity = 1
	speedups_flush_view(corner)
	rows += speedups_view_row("sc_area_op", hearers(5, center))
	dark_a.opacity = 0
	speedups_flush_view(corner)
	rows += speedups_view_row("sc_area_clear", hearers(5, center))

	// Opaque obj wall blocks and unblocks
	var/list/wall_objs = list()
	for(var/x in 3 to 13)
		wall_objs += new /obj/speedups_blocker(locate(x, 10, z))
	speedups_flush_view(corner)
	rows += speedups_view_row("sc_objwall_v", view(5, center))
	rows += speedups_view_row("sc_objwall_h", hearers(5, center))
	for(var/obj/O in wall_objs)
		O.opacity = 0
	speedups_flush_view(corner)
	rows += speedups_view_row("sc_objwall_op0", hearers(5, center))
	for(var/obj/O in wall_objs)
		del(O)

	// turf_replace with opaque turf then back to open
	for(var/x in 3 to 13)
		new /turf/speedups_opaque(locate(x, 10, z))
	speedups_flush_view(corner)
	rows += speedups_view_row("sc_trepl_wall", hearers(5, center))
	for(var/x in 3 to 13)
		var/turf/T = new /turf/speedups_open(locate(x, 10, z))
		dark_a.contents += T
	speedups_flush_view(corner)
	rows += speedups_view_row("sc_trepl_open", hearers(5, center))

	// turf_set_area + area_delete + area id reuse
	for(var/x in 3 to 13)
		op_a.contents += locate(x, 10, z)
	speedups_flush_view(corner)
	rows += speedups_view_row("sc_tsetarea", hearers(5, center))
	del(op_a)
	speedups_flush_view(corner)
	rows += speedups_view_row("sc_areadel", hearers(5, center))
	var/area/speedups_lit/reused_a = new
	reused_a.contents += locate(8, 10, z)
	rows += speedups_view_row("sc_areareuse", view(5, center))
	del(reused_a)
	del(lit_a)

	// Stale hearers() fix check (not in shared digest: stock off mode keeps the bug)
	if(mode != "off")
		speedups_flush_view(corner)
		var/list/before_wall = hearers(5, center)
		var/list/stale_wall = list()
		for(var/x in 3 to 13)
			stale_wall += new /obj/speedups_blocker(locate(x, 10, z))
		// Same center immediately, no intervening view from another turf:
		var/list/after_wall = hearers(5, center)
		if(!(listener in before_wall) || (listener in after_wall))
			world.log << "SPEEDUPS_TEST_FAILED: stale hearers() fix failed (before=[listener in before_wall] after=[listener in after_wall])"
			rows += "STALE_FAIL"
		for(var/obj/O in stale_wall)
			del(O)

	del(seer)
	del(listener)
	return jointext(rows, ";")

/mob/speedups_pf_dense
	density = 1

/mob/speedups_pf_nondense
	density = 0

/mob/speedups_pf_pixel
	density = 1
	step_size = 8

/proc/speedups_pathfind()
	var/z = world.maxz + 1
	world.maxz = z
	for(var/x in 1 to 20)
		for(var/y in 1 to 20)
			new /turf/speedups_open(locate(x, y, z))
	var/list/rows = list()
	var/mob/speedups_pf_dense/M = new(locate(3, 10, z))
	var/turf/T = locate(8, 10, z)
	for(var/m in list(0, 1, 3, 5, 32768))
		rows += "pf_min_[m]=[get_step_to(M, T, m) ? 1 : 0]/[length(get_steps_to(M, T, m))]"
	// Wall with a gap at y=13
	for(var/y in 1 to 20)
		if(y != 13)
			new /turf/speedups_wall(locate(6, y, z))
	rows += "pf_gap=[get_step_to(M, T, 0) ? 1 : 0]/[length(get_steps_to(M, T, 0))]"
	// Non-dense mob walks straight through the wall
	var/mob/speedups_pf_nondense/ND = new(locate(3, 10, z))
	rows += "pf_nondense=[length(get_steps_to(ND, T, 0))]"
	del(ND)
	// Seal the gap completely: unreachable fallback still steps up to the wall
	new /turf/speedups_wall(locate(6, 13, z))
	rows += "pf_sealed=[get_step_to(M, T, 0) ? 1 : 0]/[length(get_steps_to(M, T, 0))]"
	// Pixel mover falls back to stock
	var/mob/speedups_pf_pixel/PM = new(locate(3, 10, z))
	rows += "pf_pixel=[get_step_to(PM, T, 0) ? 1 : 0]/[length(get_steps_to(PM, T, 0))]"
	del(PM)
	// step_to on open tile
	var/ok = step_to(M, locate(5, 10, z), 0)
	rows += "pf_step=[ok]/[M.x]/[M.y]"
	del(M)
	return jointext(rows, ";")

/proc/speedups_fallbacks(stats)
	var/total = 0
	for(var/reason in list("bad_sentinel", "bad_id", "dead_node", "cap_hit", "null_text", "not_increasing", "count_mismatch", "no_walk"))
		total += speedups_stat(stats, reason)
	return total

/proc/speedups_expect(condition, message)
	if(condition)
		return 0
	world.log << "SPEEDUPS_TEST_FAILED: [message]"
	return 1

/world/New()
	. = ..()
	var/mode = world.GetConfig("env", "BYOND_SPEEDUPS_STRING_REBUILD") || "on"
	var/count = text2num(world.GetConfig("env", "SPEEDUPS_TEST_STRINGS")) || DEFAULT_STRING_COUNT

	var/init = call_ext(speedups_dll(), "byond_speedups_init")()
	if(init != "SUCCESS")
		world.log << "byond_speedups_init failed: [init]"
		world.log << "SPEEDUPS_TEST_RESULT: FAIL 1"
		del(src)
		return
	if(fexists(REBOOT_MARKER))
		speedups_after_reboot(mode)
		return

	var/prefix = "zzspeedups_"
	var/list/held = new
	for(var/i in 1 to count)
		held += "[prefix][num2text(1000000 + i, 8)]"

	// Every text again. A string the tree no longer finds gets a second id, and
	// `ref()` of a text is its id. Comparing the texts would not tell the two apart.
	var/misses = 0
	for(var/i in 1 to count)
		if(ref("[prefix][num2text(1000000 + i, 8)]") != ref(held[i]))
			misses++
	var/views = speedups_views()
	var/turf_vars = speedups_turf_vars()
	var/proc_names = speedups_proc_names()
	var/icons = speedups_icon_copies()
	var/pathfind = speedups_pathfind()
	var/sight_cache = speedups_sight_cache(mode)
	var/overlay_batch = speedups_overlay_batch()
	var/icon_blend = speedups_icon_blend()
	var/icon_color = speedups_icon_color()
	var/icon_extract = speedups_icon_extract()
	var/icon_rsc = speedups_icon_rsc()
	var/text_ci = speedups_text_ci()
	var/turf_slot_hash = speedups_turf_slot_hash()
	var/appearance_hash = speedups_appearance_hash()

	var/stats = call_ext(speedups_dll(), "byond_speedups_stats")()
	world.log << "SPEEDUPS_TEST_MODE: [mode]"
	world.log << "SPEEDUPS_TEST_STATS: [stats]"
	world.log << "SPEEDUPS_TEST_LOOKUPS: [count] strings, [misses] not found again"
	world.log << "SPEEDUPS_TEST_DIGEST: [speedups_digest()];[views];[turf_vars];[proc_names];[icons];[pathfind];[sight_cache];[overlay_batch];[icon_blend];[icon_color];[icon_extract];[icon_rsc];[text_ci];[turf_slot_hash];[appearance_hash]"

	var/failures = 0
	failures += speedups_expect(misses == 0, "[misses] of [count] strings were not found again")
	failures += speedups_expect(findtext(icons, "drawn changed=1 fresh same=1"), "drawing on an icon copy reached its source or did nothing: [icons]")
	var/inf = speedups_infinity()
	var/nan = inf - inf
	failures += speedups_expect(nan != nan, "the NaN row of the digest is not a NaN")
	var/patched = list("refcount_split_loads_inc_calls", "refcount_split_loads_dec_calls", "var_read_split_loads_calls", "integer_truth_test", "hub_socket_guard", "hub_socket_guard_sites", "turf_var_tail_insert", "icon_frame_share", "proc_name_lookup", "proc_name_lookup_sites")
	for(var/key in patched)
		if(mode == "off")
			failures += speedups_expect(speedups_stat(stats, key) == 0, "[key] is not 0 with the patches off")
		else
			failures += speedups_expect(speedups_stat(stats, key) > 0, "[key] is 0, so that patch is not in")
	failures += speedups_expect(speedups_stat(stats, "skipped_calls") == 0, "a call site was already changed by something else")
	// this world's sockets never share a number with a pending connect
	for(var/key in list("hub_socket_guard_registers_refused", "hub_socket_guard_closes_skipped"))
		failures += speedups_expect(speedups_stat(stats, key) == 0, "[key] is not 0")
	// with no client nothing reaches the map patches, so this only checks they install
	for(var/key in list("map_seen_sweep", "map_unchanged_check", "map_walk_starts", "map_turf_prefetch", "map_message_pool_reuse"))
		var/want = mode == "off" ? 0 : 1
		failures += speedups_expect(speedups_stat(stats, key) == want, "[key] is not [want]")
	failures += speedups_expect(speedups_stat(stats, "loc_list_index") == (mode == "off" ? 0 : 1), "loc_list_index is not [mode == "off" ? 0 : 1]")
	if(mode != "off")
		for(var/site in list("cell_objs", "cell_mobs", "cell_overlap_mobs", "cell_overlap_objs", "view_container", "view_area"))
			for(var/answer in list("found", "missing"))
				// an eye's container is never among the eye's own contents
				if(site == "view_container" && answer == "found")
					continue
				var/key = "loc_list_index_[site]_[answer]"
				failures += speedups_expect(speedups_stat(stats, key) > 0, "[key] is 0, so the set never answered that")
		failures += speedups_expect(speedups_stat(stats, "loc_list_index_tracked_grows") > 0, "no tracked list moved when it grew")
		failures += speedups_expect(speedups_stat(stats, "loc_list_index_mismatched") == 0, "the view list index disagreed with BYOND's scan")
		if(mode == "check")
			failures += speedups_expect(speedups_stat(stats, "loc_list_index_checked") > 0, "no view list scan was checked")
	if(mode != "off")
		// found and absent answers come from a slot, which only exists after a first search
		for(var/key in list("proc_name_lookup_found", "proc_name_lookup_absent", "proc_name_lookup_searched"))
			failures += speedups_expect(speedups_stat(stats, key) > 0, "[key] is 0, so that path never ran")
		failures += speedups_expect(speedups_stat(stats, "proc_name_lookup_mismatched") == 0, "the proc name lookup disagreed with BYOND's")
		if(mode == "check")
			failures += speedups_expect(speedups_stat(stats, "proc_name_lookup_checked") > 0, "no proc name lookup was checked")
	failures += speedups_procshare_stats(mode, stats)
	if(mode != "off")
		failures += speedups_expect(speedups_stat(stats, "pathfind_fast") > 0, "no pathfind call took the fast path")
		failures += speedups_expect(speedups_stat(stats, "pathfind_fallback_pixel") > 0, "pixel mover did not fall back to stock")
		failures += speedups_expect(speedups_stat(stats, "pathfind_check_mismatched") == 0, "pathfind disagreed with BYOND's")
		if(mode == "check")
			failures += speedups_expect(speedups_stat(stats, "pathfind_check_matched") > 0, "no pathfind call was checked")
	failures += speedups_expect(findtext(pathfind, "pf_min_0=1/5"), "pathfind open path wrong: [pathfind]")
	failures += speedups_expect(findtext(pathfind, "pf_nondense=5"), "pathfind non-dense path wrong: [pathfind]")
	failures += speedups_expect(findtext(pathfind, "pf_step=1/4/10"), "pathfind step_to wrong: [pathfind]")
	if(mode != "off")
		failures += speedups_expect(speedups_stat(stats, "sight_cache_hits") > 0, "sight_cache had 0 hits")
		failures += speedups_expect(speedups_stat(stats, "sight_cache_refills") > 0, "sight_cache had 0 refills")
		failures += speedups_expect(speedups_stat(stats, "sight_cache_invalidations") > 0, "sight_cache had 0 invalidations")
		failures += speedups_expect(speedups_stat(stats, "sight_cache_filtered") > 0, "sight_cache filtered 0 no-ops")
		failures += speedups_expect(speedups_stat(stats, "sight_cache_mismatches") == 0, "sight_cache disagreed with stock turf_sight_props")
		failures += speedups_expect(speedups_stat(stats, "sight_cache_unseen_skipped") > 0, "sight_cache skipped 0 unseen hearers_collect_turf calls")
		failures += speedups_expect(speedups_stat(stats, "sight_cache_scratch_reused") > 0, "sight_cache reused 0 wall-corner scratch buffers")
		failures += speedups_expect(!findtext(sight_cache, "STALE_FAIL"), "sight_cache stale hearers() fix failed")
		if(mode == "check")
			failures += speedups_expect(speedups_stat(stats, "sight_cache_checked") > 0, "sight_cache checked 0 cells in check mode")
	else
		failures += speedups_expect(speedups_stat(stats, "sight_cache_hits") == 0, "sight_cache counted hits when off")
		failures += speedups_expect(speedups_stat(stats, "sight_cache_unseen_skipped") == 0, "sight_cache skipped unseen calls when off")
		failures += speedups_expect(speedups_stat(stats, "sight_cache_scratch_reused") == 0, "sight_cache reused scratch when off")
	if(mode != "off")
		failures += speedups_expect(speedups_stat(stats, "overlay_batch_installed") == 1, "overlay_batch did not install")
		failures += speedups_expect(speedups_stat(stats, "overlay_batch_add_hits") > 0, "overlay_batch had 0 add hits")
		failures += speedups_expect(speedups_stat(stats, "overlay_batch_sub_hits") > 0, "overlay_batch had 0 sub hits")
		failures += speedups_expect(speedups_stat(stats, "overlay_batch_fallbacks") > 0, "overlay_batch had 0 fallbacks")
		failures += speedups_expect(speedups_stat(stats, "overlay_batch_mismatches") == 0, "overlay_batch disagreed with stock")
	else
		failures += speedups_expect(speedups_stat(stats, "overlay_batch_installed") == 0, "overlay_batch installed when off")
		failures += speedups_expect(speedups_stat(stats, "overlay_batch_add_hits") == 0, "overlay_batch counted add hits when off")
	if(mode != "off")
		failures += speedups_expect(speedups_stat(stats, "icon_blend_installed") == 1, "icon_blend did not install")
		failures += speedups_expect(speedups_stat(stats, "icon_blend_icon_hits") > 0, "icon_blend had 0 icon hits")
		failures += speedups_expect(speedups_stat(stats, "icon_blend_col_hits") > 0, "icon_blend had 0 col hits")
		failures += speedups_expect(speedups_stat(stats, "icon_blend_sorts_skipped") > 0, "icon_blend skipped 0 sorts")
		failures += speedups_expect(speedups_stat(stats, "icon_blend_clones_skipped") > 0, "icon_blend skipped 0 shared clones")
		failures += speedups_expect(speedups_stat(stats, "icon_blend_mismatches") == 0, "icon_blend disagreed with stock")
		failures += speedups_expect(speedups_stat(stats, "icon_color_installed") == 1, "icon_color did not install")
		failures += speedups_expect(speedups_stat(stats, "icon_color_map_hits") > 0, "icon_color had 0 map hits")
		failures += speedups_expect(speedups_stat(stats, "icon_color_swap_hits") > 0, "icon_color had 0 swap hits")
		failures += speedups_expect(speedups_stat(stats, "icon_color_intensity_hits") > 0, "icon_color had 0 intensity hits")
		failures += speedups_expect(speedups_stat(stats, "icon_color_clones_skipped") > 0, "icon_color skipped 0 shared clones")
		failures += speedups_expect(speedups_stat(stats, "icon_color_mismatches") == 0, "icon_color disagreed with stock")
		failures += speedups_expect(speedups_stat(stats, "icon_extract_installed") == 1, "icon_extract did not install")
		failures += speedups_expect(speedups_stat(stats, "icon_extract_direct_hits") > 0, "icon_extract had 0 direct hits")
		failures += speedups_expect(speedups_stat(stats, "icon_extract_lazy_head_hits") > 0, "icon_extract had 0 lazy_head hits")
		failures += speedups_expect(speedups_stat(stats, "icon_extract_lazy_slot_hits") > 0, "icon_extract had 0 lazy_slot hits")
		failures += speedups_expect(speedups_stat(stats, "icon_extract_mat_new_hits") > 0, "icon_extract had 0 mat_new hits")
		failures += speedups_expect(speedups_stat(stats, "icon_extract_states_skipped") > 0, "icon_extract skipped 0 states")
		failures += speedups_expect(speedups_stat(stats, "icon_extract_sorts_skipped") > 0, "icon_extract skipped 0 sorts")
		failures += speedups_expect(speedups_stat(stats, "icon_extract_mismatches") == 0, "icon_extract disagreed with stock")
		failures += speedups_expect(speedups_stat(stats, "icon_rsc_installed") == 1, "icon_rsc did not install")
		failures += speedups_expect(speedups_stat(stats, "icon_rsc_png_hits") > 0, "icon_rsc had 0 png hits")
		failures += speedups_expect(speedups_stat(stats, "icon_rsc_palette_hits") > 0, "icon_rsc had 0 palette hits")
		failures += speedups_expect(speedups_stat(stats, "icon_rsc_rgba_hits") > 0, "icon_rsc had 0 rgba hits")
		failures += speedups_expect(speedups_stat(stats, "icon_rsc_direct_frames") > 0, "icon_rsc had 0 direct frames")
		failures += speedups_expect(speedups_stat(stats, "icon_rsc_cache_hits") > 0, "icon_rsc had 0 cache hits")
		failures += speedups_expect(speedups_stat(stats, "icon_rsc_cache_misses") > 0, "icon_rsc had 0 cache misses")
		failures += speedups_expect(speedups_stat(stats, "icon_rsc_mismatches") == 0, "icon_rsc disagreed with stock")
		failures += speedups_expect(speedups_stat(stats, "text_ci_installed") == 1, "text_ci did not install")
		failures += speedups_expect(speedups_stat(stats, "text_ci_find_hits") > 0, "text_ci had 0 find hits")
		failures += speedups_expect(speedups_stat(stats, "text_ci_find_fallbacks") > 0, "text_ci had 0 find fallbacks")
		failures += speedups_expect(speedups_stat(stats, "text_ci_replace_hits") > 0, "text_ci had 0 replace hits")
		failures += speedups_expect(speedups_stat(stats, "text_ci_replace_noops") > 0, "text_ci had 0 replace noops")
		failures += speedups_expect(speedups_stat(stats, "text_ci_replace_fallbacks") > 0, "text_ci had 0 replace fallbacks")
		failures += speedups_expect(speedups_stat(stats, "text_ci_upper_hits") > 0, "text_ci had 0 upper hits")
		failures += speedups_expect(speedups_stat(stats, "text_ci_upper_noops") > 0, "text_ci had 0 upper noops")
		failures += speedups_expect(speedups_stat(stats, "text_ci_lower_hits") > 0, "text_ci had 0 lower hits")
		failures += speedups_expect(speedups_stat(stats, "text_ci_lower_noops") > 0, "text_ci had 0 lower noops")
		failures += speedups_expect(speedups_stat(stats, "text_ci_case_fallbacks") > 0, "text_ci had 0 case fallbacks")
		failures += speedups_expect(speedups_stat(stats, "text_ci_mismatches") == 0, "text_ci disagreed with stock")
		if(mode == "check")
			failures += speedups_expect(speedups_stat(stats, "text_ci_checked") > 0, "text_ci checked 0 calls in check mode")
		failures += speedups_expect(speedups_stat(stats, "turf_slot_hash_installed") == 1, "turf_slot_hash did not install")
		failures += speedups_expect(speedups_stat(stats, "turf_slot_hash_hits") > 0, "turf_slot_hash had 0 hits")
		failures += speedups_expect(speedups_stat(stats, "turf_slot_hash_misses") > 0, "turf_slot_hash had 0 misses")
		failures += speedups_expect(speedups_stat(stats, "turf_slot_hash_frees") > 0, "turf_slot_hash saw 0 GC frees")
		failures += speedups_expect(speedups_stat(stats, "turf_slot_hash_mismatched") == 0, "turf_slot_hash disagreed with stock")
		if(mode == "on")
			failures += speedups_expect(speedups_stat(stats, "turf_slot_hash_free_reused") > 0, "turf_slot_hash reused 0 freed slots")
		if(mode == "check")
			failures += speedups_expect(speedups_stat(stats, "turf_slot_hash_checked") > 0, "turf_slot_hash checked 0 calls in check mode")
		failures += speedups_expect(speedups_stat(stats, "appearance_hash_installed") == 1, "appearance_hash did not install")
		failures += speedups_expect(speedups_stat(stats, "appearance_hash_hits") > 0, "appearance_hash had 0 hits")
		failures += speedups_expect(speedups_stat(stats, "appearance_hash_misses") > 0, "appearance_hash had 0 misses")
		failures += speedups_expect(speedups_stat(stats, "appearance_hash_frees") > 0, "appearance_hash saw 0 frees")
		failures += speedups_expect(speedups_stat(stats, "appearance_hash_mismatched") == 0, "appearance_hash disagreed with stock")
		if(mode == "check")
			failures += speedups_expect(speedups_stat(stats, "appearance_hash_checked") > 0, "appearance_hash checked 0 calls in check mode")
		failures += speedups_expect(speedups_stat(stats, "client_notify_installed") == 1, "client_notify did not install")
		failures += speedups_expect(speedups_stat(stats, "client_notify_image_empty") > 0, "client_notify saw 0 empty image notifies")
		failures += speedups_expect(speedups_stat(stats, "client_notify_mismatched") == 0, "client_notify disagreed with stock")
	else
		failures += speedups_expect(speedups_stat(stats, "turf_slot_hash_installed") == 0, "turf_slot_hash installed when off")
		failures += speedups_expect(speedups_stat(stats, "turf_slot_hash_hits") == 0, "turf_slot_hash counted hits when off")
		failures += speedups_expect(speedups_stat(stats, "turf_slot_hash_misses") == 0, "turf_slot_hash counted misses when off")
		failures += speedups_expect(speedups_stat(stats, "appearance_hash_installed") == 0, "appearance_hash installed when off")
		failures += speedups_expect(speedups_stat(stats, "appearance_hash_hits") == 0, "appearance_hash counted hits when off")
		failures += speedups_expect(speedups_stat(stats, "client_notify_installed") == 0, "client_notify installed when off")
		failures += speedups_expect(speedups_stat(stats, "icon_blend_installed") == 0, "icon_blend installed when off")
		failures += speedups_expect(speedups_stat(stats, "icon_blend_icon_hits") == 0, "icon_blend counted icon hits when off")
		failures += speedups_expect(speedups_stat(stats, "icon_blend_col_hits") == 0, "icon_blend counted col hits when off")
		failures += speedups_expect(speedups_stat(stats, "icon_color_installed") == 0, "icon_color installed when off")
		failures += speedups_expect(speedups_stat(stats, "icon_color_map_hits") == 0, "icon_color counted map hits when off")
		failures += speedups_expect(speedups_stat(stats, "icon_color_swap_hits") == 0, "icon_color counted swap hits when off")
		failures += speedups_expect(speedups_stat(stats, "icon_color_intensity_hits") == 0, "icon_color counted intensity hits when off")
		failures += speedups_expect(speedups_stat(stats, "icon_extract_installed") == 0, "icon_extract installed when off")
		failures += speedups_expect(speedups_stat(stats, "icon_extract_direct_hits") == 0, "icon_extract counted direct hits when off")
		failures += speedups_expect(speedups_stat(stats, "icon_extract_lazy_head_hits") == 0, "icon_extract counted lazy_head hits when off")
		failures += speedups_expect(speedups_stat(stats, "icon_extract_mat_new_hits") == 0, "icon_extract counted mat_new hits when off")
		failures += speedups_expect(speedups_stat(stats, "icon_rsc_installed") == 0, "icon_rsc installed when off")
		failures += speedups_expect(speedups_stat(stats, "icon_rsc_png_hits") == 0, "icon_rsc counted png hits when off")
		failures += speedups_expect(speedups_stat(stats, "icon_rsc_cache_hits") == 0, "icon_rsc counted cache hits when off")
		failures += speedups_expect(speedups_stat(stats, "text_ci_installed") == 0, "text_ci installed when off")
		failures += speedups_expect(speedups_stat(stats, "text_ci_find_hits") == 0, "text_ci counted find hits when off")
		failures += speedups_expect(speedups_stat(stats, "text_ci_replace_hits") == 0, "text_ci counted replace hits when off")
		failures += speedups_expect(speedups_stat(stats, "text_ci_upper_hits") == 0, "text_ci counted upper hits when off")
		failures += speedups_expect(speedups_stat(stats, "text_ci_lower_hits") == 0, "text_ci counted lower hits when off")
	failures += speedups_turf_slots()
	var/rebuilds = speedups_stat(stats, "rebuilds")
	switch(mode)
		if("off")
			failures += speedups_expect(rebuilds == 0, "rebuilds were counted with the patch off")
		if("on")
			failures += speedups_expect(rebuilds > 0, "no rebuild ran, so nothing was tested")
			failures += speedups_expect(speedups_stat(stats, "fast") == rebuilds, "a rebuild did not take the walk's order")
			failures += speedups_expect(speedups_fallbacks(stats) == 0, "a rebuild fell back to the sort")
		if("check")
			failures += speedups_expect(rebuilds > 0, "no rebuild ran, so nothing was tested")
			failures += speedups_expect(speedups_stat(stats, "check_matched") == rebuilds, "a rebuild's walk did not match BYOND's sort")
			failures += speedups_expect(speedups_stat(stats, "check_mismatched") == 0, "the walk differed from BYOND's sort")
			failures += speedups_expect(speedups_fallbacks(stats) == 0, "a rebuild fell back to the sort")
		else
			failures += speedups_expect(FALSE, "unknown mode [mode]")

	if(failures)
		world.log << "SPEEDUPS_TEST_RESULT: FAIL [failures]"
		del(src)
		return
	// A reboot tears every proc name table down and builds them again, which
	// procshare follows through the builder's merge instead of its install.
	text2file(md5(proc_names), REBOOT_MARKER)
	world.log << "SPEEDUPS_TEST_FIRST_BOOT: PASS"
	world.Reboot()

/proc/speedups_after_reboot(mode)
	// the file comes back with a line break after it
	var/before = trimtext(file2text(REBOOT_MARKER))
	fdel(REBOOT_MARKER)
	var/proc_names = md5(speedups_proc_names())
	// Exercise sight cache and turf_slot_hash across a world reboot too
	world.maxx = 15
	world.maxy = 15
	world.maxz = 1
	var/turf/post_t = locate(8, 8, 1)
	post_t.icon_state = "post_reboot_slot"
	post_t.luminosity = 3
	post_t.luminosity = 0
	var/list/post_reboot_v = view(4, post_t)
	var/stats = call_ext(speedups_dll(), "byond_speedups_stats")()
	world.log << "SPEEDUPS_TEST_REBOOT_STATS: [stats]"
	var/failures = speedups_expect(proc_names == before, "proc lookups answered differently after the reboot")
	failures += speedups_expect(length(post_reboot_v) > 0, "view() empty after reboot")
	if(mode != "off")
		failures += speedups_expect(speedups_stat(stats, "sight_cache_mismatches") == 0, "sight_cache mismatched after reboot")
		failures += speedups_expect(speedups_stat(stats, "turf_slot_hash_resets") > 0, "turf_slot_hash did not reset on world teardown")
		failures += speedups_expect(speedups_stat(stats, "turf_slot_hash_mismatched") == 0, "turf_slot_hash mismatched after reboot")
		failures += speedups_expect(speedups_stat(stats, "appearance_hash_resets") > 0, "appearance_hash did not reset on world teardown")
		failures += speedups_expect(speedups_stat(stats, "appearance_hash_mismatched") == 0, "appearance_hash mismatched after reboot")
		failures += speedups_expect(speedups_stat(stats, "client_notify_mismatched") == 0, "client_notify mismatched after reboot")
	failures += speedups_procshare_stats(mode, stats)
	if(mode != "off")
		failures += speedups_expect(speedups_stat(stats, "procshare_merges") > 0, "no table was merged through procshare after the reboot")
		failures += speedups_expect(speedups_stat(stats, "procshare_frees") > 0, "the teardown freed no table through procshare")
	world.log << (failures ? "SPEEDUPS_TEST_RESULT: FAIL [failures]" : "SPEEDUPS_TEST_RESULT: PASS")
	del(world)

/proc/speedups_procshare_stats(mode, stats)
	. = speedups_expect(speedups_stat(stats, "procshare") == (mode == "off" ? 0 : 1), "procshare is not [mode == "off" ? 0 : 1]")
	if(mode == "off")
		return
	. += speedups_expect(speedups_stat(stats, "proc_name_lookup_sites") == 3, "the proc name lookup did not leave procshare its call")
	. += speedups_expect(speedups_stat(stats, "procshare_dropped") > 0, "procshare dropped no inherited entry")
	. += speedups_expect(speedups_stat(stats, "procshare_mismatched") == 0, "procshare disagreed with BYOND's table")
	if(mode == "on")
		for(var/key in list("procshare_remembered", "procshare_walked"))
			. += speedups_expect(speedups_stat(stats, key) > 0, "[key] is 0, so that path never ran")
	else
		. += speedups_expect(speedups_stat(stats, "procshare_checked") > 0, "no procshare lookup was checked")

/proc/speedups_overlay_digest_list(list/L)
	var/list/parts = list()
	for(var/i in 1 to length(L))
		var/mutable_appearance/M = L[i]
		if(isnull(M))
			parts += "null"
		else
			parts += "[M.icon_state]:[M.dir]:[M.layer]:[M.pixel_x]:[M.color]"
	return jointext(parts, ",")

/proc/speedups_overlay_batch()
	var/list/out = list()
	var/list/apps = list()
	for(var/i in 1 to 20)
		var/mutable_appearance/M = new()
		M.icon = 'speedups.dmi'
		M.icon_state = "s[(i % 3) + 1]"
		M.layer = 4 + i * 0.01
		M.pixel_x = (i % 5) - 2
		if(i % 4 == 0)
			M.dir = EAST
		if(i % 5 == 0)
			M.color = list(1,0,0, 0,0.8,0, 0,0,0.6)
		apps += M.appearance

	// Mix of tag 0x3A (appearance), plain image, cached/uncached MA, string, obj with dir, null
	var/image/plain_img = image('speedups.dmi', icon_state = "s1")
	var/mutable_appearance/uncached_ma = new()
	uncached_ma.icon = 'speedups.dmi'
	uncached_ma.icon_state = "s2"
	uncached_ma.pixel_y = 3
	var/obj/dir_obj = new()
	dir_obj.icon = 'speedups.dmi'
	dir_obj.icon_state = "s1"
	dir_obj.dir = WEST

	var/obj/O = new(locate(2, 2, 1))
	O.icon = 'speedups.dmi'
	O.color = list(0.9,0,0, 0,1,0, 0,0,0.9)
	var/mob/M = new(locate(2, 3, 1))
	M.icon = 'speedups.dmi'
	var/turf/T = locate(3, 3, 1)
	var/area/A = T.loc
	var/image/I = image('speedups.dmi', loc = O, icon_state = "s1")

	// Empty list no-op
	O.overlays += list()
	O.overlays -= list()
	O.underlays += list()
	O.underlays -= list()

	// 20-item batch add + duplicates + mixed types across all 5 owner kinds
	var/list/batch = apps.Copy()
	batch += list(apps[1], apps[4], plain_img, uncached_ma, "s3", dir_obj, null)
	O.overlays += batch
	M.overlays += batch
	T.overlays += batch
	A.overlays += list(apps[1], apps[2], apps[4])
	I.overlays += list(apps[1], apps[2], apps[3], apps[4])

	O.underlays += batch
	M.underlays += list(apps[1], apps[4], plain_img, apps[1])
	T.underlays += list(apps[2], apps[4], apps[6])
	A.underlays += list(apps[3], apps[4])
	I.underlays += list(apps[1], apps[4], apps[5])

	out += "add_o=[length(O.overlays)]/[length(O.underlays)]"
	out += "o_ov=[md5(speedups_overlay_digest_list(O.overlays))]"
	out += "o_un=[md5(speedups_overlay_digest_list(O.underlays))]"
	out += "m_ov=[md5(speedups_overlay_digest_list(M.overlays))]"
	out += "t_ov=[md5(speedups_overlay_digest_list(T.overlays))]"
	out += "a_ov=[md5(speedups_overlay_digest_list(A.overlays))]"
	out += "i_ov=[md5(speedups_overlay_digest_list(I.overlays))]"
	out += "i_un=[md5(speedups_overlay_digest_list(I.underlays))]"

	// Batch remove: duplicates, absent item, dir-normalized item, plain image, uncached MA, null
	var/mutable_appearance/absent = new()
	absent.icon = 'speedups.dmi'
	absent.icon_state = "absent_state"
	var/list/cut_list = list(apps[1], absent.appearance, apps[4], apps[1], plain_img, uncached_ma, dir_obj, null, apps[20])
	O.overlays -= cut_list
	O.underlays -= cut_list
	M.overlays -= cut_list
	M.underlays -= list(apps[1], apps[4], absent.appearance)
	T.overlays -= cut_list
	T.underlays -= list(apps[4])
	A.overlays -= list(apps[4], apps[1])
	A.underlays -= list(apps[3], apps[4])
	I.overlays -= list(apps[2], apps[4])
	I.underlays -= list(apps[1], apps[4], apps[5])

	out += "sub_o=[length(O.overlays)]/[length(O.underlays)]"
	out += "o_ov2=[md5(speedups_overlay_digest_list(O.overlays))]"
	out += "o_un2=[md5(speedups_overlay_digest_list(O.underlays))]"
	out += "m_un2=[md5(speedups_overlay_digest_list(M.underlays))]"
	out += "i_un2=[length(I.underlays)]"

	// Drain to empty via batch -=
	var/list/rest = O.overlays.Copy()
	O.overlays -= rest
	out += "drain=[length(O.overlays)]"

	// Fallback 1: non-/list rhs (other atom's overlays)
	O.overlays += A.overlays
	out += "fb_nonlist=[length(O.overlays)]"

	// Fallback 2: uncached MA with pending filters (valid + invalid throwing bad filter)
	var/mutable_appearance/filtered_ma = new()
	filtered_ma.icon = 'speedups.dmi'
	filtered_ma.icon_state = "s1"
	filtered_ma.filters = filter(type = "blur", size = 1)
	O.overlays += list(filtered_ma)
	out += "fb_filter=[length(O.overlays)]"

	var/caught_bad_filter = 0
	var/mutable_appearance/bad_ma = new()
	bad_ma.icon = 'speedups.dmi'
	bad_ma.filters = list("not_a_valid_filter")
	try
		O.overlays += list(bad_ma)
	catch(var/exception/E)
		if(E)
			caught_bad_filter = 1
	out += "fb_throw=[caught_bad_filter]"

	// Clean up test atoms
	T.overlays = null
	T.underlays = null
	A.overlays = null
	A.underlays = null
	del(O)
	del(M)
	del(dir_obj)
	return jointext(out, " ")

// /icon/Blend: exercises every icon-icon mode (add, subtract, multiply, or,
// and, overlay, underlay), every icon-color mode across opaque, translucent
// and transparent alphas, multi-state matching (> 8 states so the hash index
// runs) with exact, empty-name and default fallbacks, dir/frame expansion,
// shifted clipping, self-blend aliasing, and shared-frame transparent-source
// clone skipping.
/proc/speedups_icon_blend()
	var/list/rows = list()
	var/list/modes = list(ICON_ADD, ICON_SUBTRACT, ICON_MULTIPLY, ICON_OR, ICON_AND, ICON_OVERLAY, ICON_UNDERLAY)

	// Base 32x32 frame with transparent, translucent, and opaque regions
	var/icon/dst_base = new('speedups.dmi', "base")
	dst_base.DrawBox("#00000000", 1, 1, 32, 32)
	dst_base.DrawBox("#c04020ff", 2, 2, 18, 18)
	dst_base.DrawBox("#3080e080", 10, 10, 26, 26)
	dst_base.DrawBox("#ff00ff01", 20, 2, 30, 12)
	dst_base.GetPixel(1, 1)

	var/icon/src_base = new('speedups.dmi', "base")
	src_base.DrawBox("#00000000", 1, 1, 32, 32)
	src_base.DrawBox("#40c080ff", 6, 6, 16, 16)
	src_base.DrawBox("#e05010a0", 12, 12, 28, 28)
	src_base.DrawBox("#102030fe", 22, 4, 31, 14)
	src_base.GetPixel(1, 1)

	// All 7 icon-icon modes at (1, 1) and shifted (+5, -4) and (-7, +6)
	for(var/m in modes)
		var/icon/a = new(dst_base)
		a.GetPixel(1, 1)
		a.Blend(src_base, m)
		rows += "ii_[m]=[speedups_icon_pixels(a)]"

		var/icon/b = new(dst_base)
		b.GetPixel(1, 1)
		b.Blend(src_base, m, 5, -4)
		rows += "iis1_[m]=[speedups_icon_pixels(b)]"

		var/icon/c = new(dst_base)
		c.GetPixel(1, 1)
		c.Blend(src_base, m, -7, 6)
		rows += "iis2_[m]=[speedups_icon_pixels(c)]"

	// Out-of-bounds shift (no overlap)
	var/icon/oob = new(dst_base)
	oob.GetPixel(1, 1)
	oob.Blend(src_base, ICON_OVERLAY, 40, 40)
	oob.Blend(src_base, ICON_OVERLAY, -40, -40)
	rows += "oob=[speedups_icon_pixels(oob)]"

	// Self-blend with non-zero shift (aliasing order test)
	var/icon/self_i = new(dst_base)
	self_i.GetPixel(1, 1)
	self_i.Blend(self_i, ICON_OVERLAY, 3, -2)
	rows += "self=[speedups_icon_pixels(self_i)]"

	// Shared-frame dst with all-transparent src (triggers CLONES_SKIPPED;
	// 20 DrawBox ops overflow the 255-byte DDMI buffer so `shared_owner`
	// materializes and `new(shared_owner)` shares its PixBits at refcount 2)
	var/icon/empty_src = new('speedups.dmi', "base")
	empty_src.DrawBox("#00000000", 1, 1, 32, 32)
	empty_src.GetPixel(1, 1)
	var/icon/shared_owner = new('speedups.dmi', "base")
	for(var/k in 1 to 20)
		shared_owner.DrawBox("#112233ff", 1, 1, k, k)
	var/icon/shared_copy = new(shared_owner)
	shared_copy.Blend(empty_src, ICON_OVERLAY)
	rows += "skipclone=[speedups_icon_pixels(shared_copy)]"

	// All 6 icon-color modes across opaque, semi-transparent, zero-alpha, and no-op colors
	var/list/col_modes = list(ICON_ADD, ICON_SUBTRACT, ICON_OR, ICON_MULTIPLY, ICON_OVERLAY, ICON_UNDERLAY)
	var/list/colors = list("#8040c0ff", "#8040c07f", "#8040c000", "#ffffffff", "#000000ff")
	for(var/m in col_modes)
		for(var/col in colors)
			var/icon/ci = new(dst_base)
			ci.GetPixel(1, 1)
			ci.Blend(col, m)
			rows += "ic_[m]_[col]=[speedups_icon_pixels(ci)]"

	// Multi-state (> 8 states) with matching states, empty-state fallback, dir & frame expansion
	var/list/dirs = list(SOUTH, NORTH, EAST, WEST)
	var/icon/multi_dst = new('speedups.dmi')
	var/icon/multi_src = new('speedups.dmi')
	for(var/s in 1 to 12)
		var/icon/fd = new(dst_base)
		fd.DrawBox(rgb(s * 20, 40, 120, 200), s, 2, s + 10, 20)
		multi_dst.Insert(fd, "st_[s]", SOUTH, 1)
		for(var/d in dirs)
			for(var/f in 1 to 2)
				var/icon/fs = new(src_base)
				fs.DrawBox(rgb(40, s * 18, d * 15 + f * 30, 180), 4, f * 3, 22, 24)
				multi_src.Insert(fs, "st_[s]", d, f)
	// Extra unmatched state in dst to test empty-name/default fallback
	var/icon/unmatched = new(dst_base)
	multi_dst.Insert(unmatched, "only_in_dst", SOUTH, 1)
	multi_dst.GetPixel(1, 1)
	multi_src.GetPixel(1, 1)
	multi_dst.Blend(multi_src, ICON_OVERLAY)
	for(var/st in list("st_1", "st_7", "st_12", "only_in_dst"))
		for(var/d in list(SOUTH, EAST))
			rows += "ms_[st]_[d]=[speedups_icon_pixels(icon(multi_dst, st, d, 2))]"

	return "icon_blend [length(rows)] [md5(jointext(rows, ","))]"

// /icon/MapColors, /icon/SwapColor, and /icon/SetIntensity across 12-float RGB
// and 20-float RGBA matrices, RGBA/RGB/transparent swaps, uniform and
// per-channel intensity (including the 0.01 SSE2-vs-x87 boundary), small
// cropped frames (< 17 pixels), lazy op-buffer replay, and shared-frame clone
// skipping.
/proc/speedups_icon_color()
	var/list/rows = list()

	var/icon/base = new('speedups.dmi', "base")
	base.DrawBox("#00000000", 1, 1, 32, 32)
	base.DrawBox("#323232ff", 1, 1, 32, 32)
	base.DrawBox("#c04020ff", 2, 2, 16, 16)
	base.DrawBox("#3080e080", 10, 10, 26, 26)
	base.DrawBox("#3080e0ff", 18, 2, 28, 12)
	base.DrawBox("#00000000", 28, 28, 32, 32)
	base.GetPixel(1, 1)

	// Small (< 17 px) frame to cover the scalar-only path too
	var/icon/tiny = new(base)
	tiny.Crop(1, 1, 3, 3)
	tiny.GetPixel(1, 1)

	// Materialized shared owner (overflow 255-byte op buffer so `new(shared)`
	// shares PixBits at refcount 2)
	var/icon/shared = new('speedups.dmi', "base")
	for(var/k in 1 to 20)
		shared.DrawBox("#3080e0ff", 1, 1, k, k)

	// 1. /icon/MapColors: 12-float RGB (grayscale, negative+offset, 0.01 boundary)
	var/icon/m12_gray = new(base)
	m12_gray.GetPixel(1, 1)
	m12_gray.MapColors(0.3, 0.3, 0.3, 0.59, 0.59, 0.59, 0.11, 0.11, 0.11, 0, 0, 0)
	rows += "m12_gray=[speedups_icon_pixels(m12_gray)]"

	var/icon/m12_neg = new(base)
	m12_neg.GetPixel(1, 1)
	m12_neg.MapColors(-1, 0.1, 0, 0.2, -0.5, 0.3, 0, 0.4, -0.8, 1, -0.1, 0.5)
	rows += "m12_neg=[speedups_icon_pixels(m12_neg)]"

	var/icon/m12_b = new(base)
	m12_b.GetPixel(1, 1)
	m12_b.MapColors(0.01, 0, 0, 0, 0.01, 0, 0, 0, 0.01, 0, 0, 0)
	rows += "m12_b=[speedups_icon_pixels(m12_b)]"

	var/icon/m12_tiny = new(tiny)
	m12_tiny.GetPixel(1, 1)
	m12_tiny.MapColors(0.3, 0.3, 0.3, 0.59, 0.59, 0.59, 0.11, 0.11, 0.11, 0.05, -0.05, 0.1)
	rows += "m12_tiny=[speedups_icon_pixels(m12_tiny)]"

	// Lazy MapColors replay via opcode 0x4A
	var/icon/m12_lazy = new('speedups.dmi', "base")
	m12_lazy.MapColors(0.393, 0.349, 0.272, 0.769, 0.686, 0.534, 0.189, 0.168, 0.131, 0, 0, 0)
	rows += "m12_lazy=[speedups_icon_pixels(m12_lazy)]"

	// 2. /icon/MapColors: 20-float RGBA (alpha-identity, general RGBA, identity no-op)
	var/icon/m20_a1 = new(base)
	m20_a1.GetPixel(1, 1)
	m20_a1.MapColors(0.3, 0.3, 0.3, 0, 0.59, 0.59, 0.59, 0, 0.11, 0.11, 0.11, 0, 0, 0, 0, 1, 0, 0, 0, 0)
	rows += "m20_a1=[speedups_icon_pixels(m20_a1)]"

	var/icon/m20_full = new(base)
	m20_full.GetPixel(1, 1)
	m20_full.MapColors(0.8, 0.1, 0.05, 0.2, 0.05, 0.7, 0.1, -0.1, 0.1, 0.05, 0.9, 0.3, 0.25, -0.25, 0.5, 0.6, 0.1, -0.05, 0.2, 0.04)
	rows += "m20_full=[speedups_icon_pixels(m20_full)]"

	var/icon/m20_lazy = new('speedups.dmi', "base")
	m20_lazy.MapColors(0.5, 0, 0, 0, 0, 0.5, 0, 0, 0, 0, 0.5, 0, 0, 0, 0, 0.5, 0.2, 0.1, 0, 0.25)
	rows += "m20_lazy=[speedups_icon_pixels(m20_lazy)]"

	var/icon/m_id = new(shared)
	m_id.MapColors(1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0)
	m_id.MapColors(1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0)
	rows += "m_id=[speedups_icon_pixels(m_id)]"

	// 3. /icon/SwapColor: exact RGBA, RGB keep-alpha, to/from transparent, miss skip-clone, lazy
	var/icon/sw_rgba = new(base)
	sw_rgba.GetPixel(1, 1)
	sw_rgba.SwapColor("#3080e080", "#112233cc")
	rows += "sw_rgba=[speedups_icon_pixels(sw_rgba)]"

	var/icon/sw_rgb = new(base)
	sw_rgb.GetPixel(1, 1)
	sw_rgb.SwapColor("#3080e0", "#abcdef")
	rows += "sw_rgb=[speedups_icon_pixels(sw_rgb)]"

	var/icon/sw_to_tr = new(base)
	sw_to_tr.GetPixel(1, 1)
	sw_to_tr.SwapColor("#c04020", null)
	rows += "sw_to_tr=[speedups_icon_pixels(sw_to_tr)]"

	var/icon/sw_from_tr = new(base)
	sw_from_tr.GetPixel(1, 1)
	sw_from_tr.SwapColor(null, "#102030aa")
	rows += "sw_from_tr=[speedups_icon_pixels(sw_from_tr)]"

	var/icon/sw_miss = new(shared)
	sw_miss.SwapColor("#deadbeff", "#123456ff")
	rows += "sw_miss=[speedups_icon_pixels(sw_miss)]"

	var/icon/sw_lazy = new('speedups.dmi', "base")
	sw_lazy.SwapColor("#00000000", "#445566ff")
	rows += "sw_lazy=[speedups_icon_pixels(sw_lazy)]"

	// 4. /icon/SetIntensity: uniform, per-channel, 0.01 boundary, 0 blackout, 1 no-op,
	//    negative, tiny frame, Blend(num, ICON_MULTIPLY), lazy
	var/icon/si_uni = new(base)
	si_uni.GetPixel(1, 1)
	si_uni.SetIntensity(0.01)
	rows += "si_001=[speedups_icon_pixels(si_uni)]"

	var/icon/si_rgb = new(base)
	si_rgb.GetPixel(1, 1)
	si_rgb.SetIntensity(0.4, 1.3, 2.2)
	rows += "si_rgb=[speedups_icon_pixels(si_rgb)]"

	var/icon/si_zero = new(base)
	si_zero.GetPixel(1, 1)
	si_zero.SetIntensity(0)
	rows += "si_zero=[speedups_icon_pixels(si_zero)]"

	var/icon/si_id = new(shared)
	si_id.SetIntensity(1, 1, 1)
	rows += "si_id=[speedups_icon_pixels(si_id)]"

	var/icon/si_neg = new(base)
	si_neg.GetPixel(1, 1)
	si_neg.SetIntensity(-0.5)
	si_neg.SetIntensity(0.75, -1, -1)
	rows += "si_neg=[speedups_icon_pixels(si_neg)]"

	var/icon/si_tiny = new(tiny)
	si_tiny.GetPixel(1, 1)
	si_tiny.SetIntensity(0.01)
	rows += "si_tiny=[speedups_icon_pixels(si_tiny)]"

	var/icon/si_blend = new(base)
	si_blend.GetPixel(1, 1)
	si_blend.Blend(0.65, ICON_MULTIPLY)
	rows += "si_blend=[speedups_icon_pixels(si_blend)]"

	var/icon/si_lazy = new('speedups.dmi', "base")
	si_lazy.SetIntensity(0.5, 1.25, 0.75)
	rows += "si_lazy=[speedups_icon_pixels(si_lazy)]"

	return "icon_color [length(rows)] [md5(jointext(rows, ","))]"

// Exercises `icon_extract` across all four hook paths: materialized `new /icon`
// (`mat_new`), lazy op-buffer leading extract (`lazy_head`), nested lazy slot
// extract (`lazy_slot`), and direct in-place `extractIcon` (`direct`).
/proc/speedups_icon_extract()
	var/list/rows = list()
	var/list/dirs = list(SOUTH, NORTH, EAST, WEST)

	// 1. Materialized multi-state icon with dirs, frames, moving flag, and empty state (`mat_new`)
	var/icon/multi = new('speedups.dmi')
	for(var/s in 1 to 20)
		for(var/d in dirs)
			for(var/f in 1 to 2)
				var/icon/tile = new('speedups.dmi', "base")
				tile.DrawBox(rgb(s * 11, d * 25, f * 90, 220), 2, 2, 12 + (s % 10), 18)
				multi.Insert(tile, "s_[s]", d, f)
	for(var/mv in list(0, 1))
		for(var/d in list(SOUTH, NORTH))
			var/icon/mt = new('speedups.dmi', "base")
			mt.DrawBox(rgb(200, mv * 180, d * 40, 255), 5, 5, 20, 20)
			multi.Insert(mt, "mv", d, 1, mv)
	var/icon/empty_tile = new('speedups.dmi', "base")
	empty_tile.DrawBox("#44aa66ff", 1, 1, 16, 16)
	multi.Insert(empty_tile, "", SOUTH, 1)
	multi.GetPixel(1, 1)

	var/icon/m1 = new(multi, "s_12", EAST, 2)
	rows += "m1=[length(icon_states(m1))]:[speedups_icon_pixels(m1)]"
	var/icon/m2 = new(multi, "mv", NORTH, 1, 1)
	rows += "m2=[length(icon_states(m2))]:[speedups_icon_pixels(m2)]"
	var/icon/m3 = new(multi, "mv", NORTH, 1, 0)
	rows += "m3=[length(icon_states(m3))]:[speedups_icon_pixels(m3)]"
	var/icon/m4 = new(multi, "s_5")
	rows += "m4=[length(icon_states(m4))]:[speedups_icon_pixels(icon(m4, "", WEST, 2))]"
	var/icon/m5 = new(multi, null, WEST)
	rows += "m5=[length(icon_states(m5))]:[speedups_icon_pixels(icon(m5, "s_3", SOUTH, 2))]"
	var/icon/m6 = new(multi, null, null, 2)
	rows += "m6=[length(icon_states(m6))]:[speedups_icon_pixels(icon(m6, "s_19", NORTH, 1))]"
	var/icon/m7 = new(multi, null, null, null, 1)
	rows += "m7=[length(icon_states(m7))]:[speedups_icon_pixels(icon(m7, "mv", SOUTH, 1))]"
	var/icon/m_miss = new(multi, "does_not_exist")
	rows += "mmiss=[length(icon_states(m_miss))]:[speedups_icon_pixels(icon(m_miss, "s_1", SOUTH, 1))]"
	var/icon/m_oob = new(multi, "s_1", SOUTHEAST)
	rows += "moob=[length(icon_states(m_oob))]"
	var/icon/m_empty = new(multi, "")
	rows += "mempty=[length(icon_states(m_empty))]:[speedups_icon_pixels(m_empty)]"

	// 2. Warm the `.dmi` cache so lazy ops hit `IconContext::Check` (`lazy_head`)
	var/icon/warm = new('speedups.dmi')
	warm.GetPixel(1, 1)

	var/icon/lh1 = new('speedups.dmi', "base", SOUTH, 1)
	rows += "lh1=[speedups_icon_pixels(lh1)]"
	var/icon/lh2 = new('speedups.dmi', "base", SOUTH)
	lh2.Blend("#336699cc", ICON_MULTIPLY)
	rows += "lh2=[speedups_icon_pixels(lh2)]"
	var/icon/lh3 = new('speedups.dmi', null, SOUTH)
	rows += "lh3=[length(icon_states(lh3))]:[speedups_icon_pixels(lh3)]"
	var/icon/lh_miss = new('speedups.dmi', "nope")
	rows += "lhmiss=[length(icon_states(lh_miss))]:[speedups_icon_pixels(lh_miss)]"
	// Chained self-blend immediately after extract (guards the `0x06` dup opcode)
	var/icon/lh_dup = new('speedups.dmi', "base")
	lh_dup.Blend(lh_dup, ICON_ADD)
	rows += "lhdup=[speedups_icon_pixels(lh_dup)]"

	// 3. Nested lazy extract as Blend source (`lazy_slot` at `0x574561`)
	var/icon/ls_base = new('speedups.dmi', "base", SOUTH)
	var/icon/ls_ov = new('speedups.dmi', "base", SOUTH)
	ls_base.Blend(ls_ov, ICON_OVERLAY, 4, 4)
	rows += "ls=[speedups_icon_pixels(ls_base)]"

	// 4. Direct in-place `extractIcon` on an already-owned op-stack icon (`direct`)
	var/icon/d_base = new('speedups.dmi')
	d_base.Blend("#204060ff", ICON_ADD)
	var/icon/d_ext = new(d_base, "base", SOUTH, 1)
	rows += "dir=[length(icon_states(d_ext))]:[speedups_icon_pixels(d_ext)]"

	return "icon_extract [length(rows)] [md5(jointext(rows, ","))]"

/proc/speedups_replace_cb(matched)
	return "\[[matched]\]"

// Exercises `text_ci` across findtext, findtext_char, replacetext,
// replacetext_char, uppertext, and lowertext: short/SSE2/AVX2/scratch lengths,
// no-op fast paths, bounds edge cases, auto-case adjustment, text macros,
// non-string inputs, UTF-8 fallbacks, Ex fallbacks, and proc callbacks.
/proc/speedups_text_ci()
	var/list/rows = list()
	var/inf = speedups_infinity()
	var/nan = inf - inf

	// Long ASCII strings (> 64 bytes for AVX2/SSE2, > 512 bytes for scratch buffer)
	var/chunk = "The quick Brown Fox jumps over 13 lazy Dogs! @`\[\]_0123456789 "
	var/long_hay = "[chunk][chunk][chunk]TARGET_Needle_Here[chunk][chunk]"
	var/big_upper = ""
	var/big_lower = ""
	for(var/i in 1 to 12)
		big_upper += "ALPHA_BETA_GAMMA_0123456789_!@#$%^&*()_+-= "
		big_lower += "alpha_beta_gamma_0123456789_!@#$%^&*()_+-= "
	var/big_mixed = "[big_upper]z[big_lower]A"

	// 1. findtext & findtext_char (ASCII fast path, 1-byte, 2-byte, multi-byte, miss, bounds)
	rows += "f1=[findtext(long_hay, "target_needle_here")]"
	rows += "f2=[findtext(long_hay, "Z")]"
	rows += "f3=[findtext(long_hay, "@")]"
	rows += "f4=[findtext(long_hay, "`")]"
	rows += "f5=[findtext(long_hay, "jU")]"
	rows += "f6=[findtext(long_hay, "nope_not_here")]"
	rows += "f7=[findtext_char(long_hay, "TARGET_NEEDLE_HERE")]"
	rows += "f_bounds=[findtext("Banana", "na", 1, 0)]/[findtext("Banana", "na", 1, 4)]/[findtext("Banana", "na", 4, 0)]/[findtext("Banana", "na", -3, 0)]/[findtext("Banana", "na", -50, 0)]/[findtext("Banana", "na", 1, -2)]/[findtext("Banana", "na", 1, -50)]/[findtext("Banana", "na", 0, 0)]/[findtext("Banana", "na", 5, 3)]/[findtext("Banana", "na", nan, 0)]/[findtext("Banana", "na", 1, nan)]"
	rows += "f_null=[findtext(null, "a")]/[findtext("", "a")]/[findtext("abc", "")]/[findtext("abc", "", 2, 0)]"
	rows += "f_macro=[findtext("\proper Hello", "hello")]"
	// Fallbacks: findtextEx, UTF-8 haystack/needle
	var/utf8_hay = "Café İstanbul ΑΒΓ"
	rows += "f_fb=[findtextEx(long_hay, "TARGET_Needle_Here")]/[findtextEx(long_hay, "target_needle_here")]/[findtext(utf8_hay, "café")]/[findtext(utf8_hay, "i")]/[findtext_char(utf8_hay, "β")]"

	// 2. replacetext & replacetext_char (hits, no-ops, auto-case, bounds, macros, UTF-8)
	rows += "r1=[replacetext("foo Foo FOO FOo fOO", "foo", "bAr")]"
	rows += "r2=[replacetext("FOO Foo foo", "Foo", "bar")]"
	rows += "r3=[replacetext("A a B b", "a", "xyz")]"
	rows += "r4=[replacetext("A a", "a", "x")]"
	rows += "r5=[replacetext("A a", "a", "")]"
	rows += "r6=[replacetext(long_hay, "target_needle_here", "REPLACED_OK")]"
	rows += "r7=[replacetext(long_hay, "does_not_exist", "X")]"
	rows += "r8=[replacetext_char("Banana", "NA", "zo", 1, 5)]"
	rows += "r_bounds=[replacetext("Banana", "na", "X", 4, 0)]/[replacetext("Banana", "na", "X", 1, 4)]/[replacetext("Banana", "na", "X", -3, 0)]/[replacetext("Banana", "na", "X", 0, 0)]/[replacetext("Banana", "na", "X", 1, -2)]/[replacetext("Banana", "na", "X", nan, 0)]/[replacetext("Banana", "na", "X", 1, nan)]"
	rows += "r_null=[isnull(replacetext(null, "a", "b"))]/[replacetext("", "a", "b") == ""]"
	rows += "r_macro=[replacetext("\proper Hello", "hello", "world")]"
	// UTF-8 haystack + ASCII needle (byte-indexed replacetext still takes non-UTF8 path!)
	rows += "r_utf8hay=[replacetext(utf8_hay, "caf", "tea")]/[replacetext(utf8_hay, "i", "X")]"
	// Fallbacks: replacetextEx, UTF-8 needle, empty needle, proc callback, non-string repl, utf8 char_mode
	rows += "r_fb=[replacetextEx("Foo foo", "foo", "bar")]/[replacetext(utf8_hay, "café", "tea")]/[replacetext("ab", "", "-")]/[replacetext("aBa", "a", /proc/speedups_replace_cb)]/[replacetext("aBa", "a", 42)]/[replacetext_char(utf8_hay, "a", "Z", 2, 0)]"

	// 3. uppertext & lowertext (short, long >512B, already-cased no-ops, empty, null, non-string, macros, UTF-8)
	rows += "u_short=[uppertext("Hello World 123!@`")]/[uppertext("ALREADY UPPER 123!")]"
	rows += "l_short=[lowertext("Hello World 123!@`")]/[lowertext("already lower 123!")]"
	rows += "u_big=[md5(uppertext(big_upper))]/[md5(uppertext(big_mixed))]"
	rows += "l_big=[md5(lowertext(big_lower))]/[md5(lowertext(big_mixed))]"
	rows += "ul_edge=[uppertext("") == ""]/[lowertext("") == ""]/[isnull(uppertext(null))]/[isnull(lowertext(null))]/[uppertext(42)]/[lowertext(42)]"
	rows += "ul_macro=[uppertext("\proper hello")]/[lowertext("\proper HELLO")]"
	rows += "ul_utf8=[uppertext("wöw αβγ")]/[lowertext("WÖW ΑΒΓ")]"

	return "text_ci [length(rows)] [md5(jointext(rows, ";"))]"

// Exercises `turf_slot_hash` across misses, periodic `turf_slot_gc(1)` at the
// 32,768 capacity boundary (requires tick >= 1 so `server_tick_counter > 0`),
// freed-slot reuse, repeated hits, underlays, luminosity, turf type swaps, and
// area reassignment.
/proc/speedups_turf_slot_hash()
	sleep(1)
	var/turf/T = locate(2, 2, 1)
	var/list/rows = list()

	// Create > 32,768 distinct turf appearances on one turf so GC fires at the
	// 0x8000 capacity boundary, frees ~32k slots, and later iterations reuse them.
	for(var/y in 0 to 130)
		T.pixel_y = y
		for(var/x in 0 to 255)
			T.pixel_x = x

	// Repeated hits over existing appearances + underlays + luminosity + area + type
	var/mutable_appearance/light = new()
	light.icon = 'speedups.dmi'
	light.icon_state = "base"
	light.color = list(0.5, 0, 0, 0,  0, 0.75, 0, 0,  0, 0, 0.25, 0,  0, 0, 0, 1,  0, 0, 0, 0)
	var/area/a1 = new /area/speedups_band
	var/area/a2 = new /area/speedups_band
	var/list/sample_turfs = list(locate(3, 3, 1), locate(4, 3, 1), locate(5, 3, 1), locate(6, 3, 1))
	for(var/pass in 1 to 3)
		for(var/turf/S in sample_turfs)
			S.underlays += light
			S.luminosity = 4
			S.luminosity = 0
			S.underlays -= light
			a1.contents += S
			a2.contents += S
	var/turf/swapped = locate(7, 3, 1)
	swapped = new /turf/speedups_wall(swapped)
	swapped.underlays += light
	rows += "swap=[swapped.type]/[length(swapped.underlays)]/[swapped.luminosity]"
	swapped = new /turf/speedups_open(swapped)
	rows += "open=[swapped.type]/[length(swapped.underlays)]/[swapped.luminosity]"

	for(var/turf/S in sample_turfs)
		rows += "s=[S.x],[S.y]:[S.type]/[S.loc.type]/[length(S.underlays)]/[S.luminosity]"
	rows += "end=[T.pixel_x],[T.pixel_y]"
	return "turf_slot_hash [length(rows)] [md5(jointext(rows, ";"))]"

// Exercises `icon_rsc` across palette (1/2/4/8-bit, opaque and transparent),
// RGBA (semi-transparent and >256 colors), multi-state/multi-dir/escaped-name
// DMI round-trips, empty icons, and >1,000 unique lazy DDMI icons triggering
// LRU eviction and cache hits.
/proc/speedups_icon_rsc()
	var/list/rows = list()

	// 1. Single-frame 1-bit palette (opaque color + transparent)
	var/icon/pal1 = new('speedups.dmi', "base")
	pal1.DrawBox(null, 1, 1, 32, 32)
	for(var/k in 1 to 28)
		pal1.DrawBox("#ff0000", 1, 1, 16, 16)
	var/icon/pal1_rt = new(pal1.RscFile())
	rows += "pal1=[pal1_rt.Width()]x[pal1_rt.Height()]:[pal1_rt.GetPixel(1, 1)],[pal1_rt.GetPixel(32, 32)]"

	// 1b. Single-frame 2-bit opaque-only palette (no tRNS chunk)
	var/icon/pal2 = new('speedups.dmi', "base")
	pal2.DrawBox("#112233", 1, 1, 32, 32)
	for(var/k in 1 to 28)
		pal2.DrawBox(k & 1 ? "#445566" : "#778899", 1, 1, 16, 16)
	var/icon/pal2_rt = new(pal2.RscFile())
	rows += "pal2=[pal2_rt.GetPixel(1, 1)],[pal2_rt.GetPixel(32, 32)]"

	// 2. Single-frame 4-bit palette (10 colors + transparency)
	var/icon/pal4 = new('speedups.dmi', "base")
	pal4.DrawBox(null, 1, 1, 32, 32)
	for(var/k in 1 to 28)
		var/c = (k % 9) + 1
		pal4.DrawBox(rgb(c * 25, c * 17, 200 - c * 15), c, 1, c + 1, 16)
	var/icon/pal4_rt = new(pal4.RscFile())
	rows += "pal4=[pal4_rt.GetPixel(1, 1)],[pal4_rt.GetPixel(5, 5)],[pal4_rt.GetPixel(9, 10)],[pal4_rt.GetPixel(30, 30)]"

	// 3. Single-frame 8-bit palette (>16 and <=256 colors)
	var/icon/pal8 = new('speedups.dmi', "base")
	pal8.DrawBox(null, 1, 1, 32, 32)
	for(var/k in 1 to 28)
		pal8.DrawBox(rgb(k * 9, (k * 17) & 255, (k * 29) & 255), k, 1, k + 1, 24)
	var/icon/pal8_rt = new(pal8.RscFile())
	rows += "pal8=[pal8_rt.GetPixel(1, 1)],[pal8_rt.GetPixel(15, 12)],[pal8_rt.GetPixel(28, 20)],[pal8_rt.GetPixel(32, 32)]"

	// 4. Semi-transparent RGBA (color type 6)
	var/icon/rgba_semi = new('speedups.dmi', "alpha")
	for(var/k in 1 to 28)
		rgba_semi.DrawBox(rgb(k * 8, 120, 255 - k * 8, 128), k, 1, k + 1, 32)
	var/icon/rgba_semi_rt = new(rgba_semi.RscFile())
	rows += "semi=[rgba_semi_rt.GetPixel(1, 1)],[rgba_semi_rt.GetPixel(14, 16)],[rgba_semi_rt.GetPixel(28, 32)]"

	// 5. >256 unique opaque colors -> RGBA fallback
	var/icon/rgba_many = new('speedups.dmi', "alpha")
	rgba_many.DrawBox("#000000", 1, 1, 32, 32)
	for(var/y in 1 to 10)
		for(var/x in 1 to 30)
			var/idx = (y - 1) * 30 + x
			rgba_many.DrawBox(rgb(idx & 255, (idx >> 8) * 80, (idx * 7) & 255), x, y)
	var/icon/rgba_many_rt = new(rgba_many.RscFile())
	rows += "many=[rgba_many_rt.GetPixel(1, 1)],[rgba_many_rt.GetPixel(15, 5)],[rgba_many_rt.GetPixel(30, 10)],[rgba_many_rt.GetPixel(32, 32)]"

	// 6. Multi-state + multi-dir + escaped state name round-trip
	var/icon/multi = new('speedups.dmi')
	multi.Insert(pal4_rt, "quote\"and\\slash")
	for(var/k in 1 to 28)
		multi.DrawBox(rgb(k * 7, 90, 180), k, 1, k, 4)
	var/icon/multi_rt = new(multi.RscFile())
	var/list/states = icon_states(multi_rt)
	rows += "multi=[length(states)]:[jointext(states, ",")]:[multi_rt.GetPixel(1, 1, "base", SOUTH)],[multi_rt.GetPixel(5, 5, "quote\"and\\slash")]"

	// 7. Empty 0-state icon
	var/icon/empty = new()
	var/icon/empty_rt = new(empty.RscFile())
	rows += "empty=[empty_rt.Width()]x[empty_rt.Height()]:[length(icon_states(empty_rt))]"

	// 8. Lazy DDMI cache: >1,000 unique icons to trigger LRU eviction, then
	// repeat recent keys to exercise cache hits.
	var/list/ddmi_samples = list()
	for(var/i in 1 to 1050)
		var/icon/L = new('speedups.dmi', "alpha")
		L.Blend(rgb(i & 255, (i >> 8) & 255, (i * 5) & 255), ICON_MULTIPLY)
		var/f = L.RscFile()
		if(i == 1040 || i == 1050)
			var/icon/LR = new(f)
			ddmi_samples += "[i]:[LR.GetPixel(16, 16)]"
	for(var/i in 1020 to 1050)
		var/icon/L2 = new('speedups.dmi', "alpha")
		L2.Blend(rgb(i & 255, (i >> 8) & 255, (i * 5) & 255), ICON_MULTIPLY)
		var/f2 = L2.RscFile()
		if(i == 1040 || i == 1050)
			var/icon/LR2 = new(f2)
			ddmi_samples += "hit[i]:[LR2.GetPixel(16, 16)]"
	rows += "ddmi=[jointext(ddmi_samples, ",")]"

	return "icon_rsc [length(rows)] [md5(jointext(rows, ";"))]"

// Exercises `appearance_hash` across all field types compared by
// `appearance_compare`: strings, signed zero & fractional floats, transform
// matrices on/off, color string vs color matrix vs null, overlays/underlays/
// filters, vis_flags, mouse_*_pointer Values (number/string/icon), and freeing
// + reusing appearance ids. Also writes to an unowned `/image` so
// `client_notify_image_empty` runs even headless.
/proc/speedups_appearance_hash()
	var/list/rows = list()
	var/turf/T = locate(3, 3, 1)
	var/obj/a = new /obj/speedups_thing(T)
	var/obj/b = new /obj/speedups_thing(T)
	var/zero = text2num("0")

	// Signed zero float canonicalization (+0.0 vs -0.0) on layer/plane
	a.layer = zero
	b.layer = -zero
	a.plane = zero
	b.plane = -zero
	a.layer = 4.25
	b.layer = 4.25
	a.plane = -1.5
	b.plane = -1.5

	// Strings & screen_loc & vis_flags
	a.name = "probe_app"
	b.name = "probe_app"
	a.maptext = "hello"
	b.maptext = "hello"
	a.vis_flags = VIS_INHERIT_ID | VIS_INHERIT_LAYER
	b.vis_flags = VIS_INHERIT_ID | VIS_INHERIT_LAYER

	// Transform matrix on/off
	var/matrix/M = matrix()
	M.Scale(1.5, 0.75)
	M.Turn(30)
	a.transform = M
	b.transform = M
	rows += "xf=[a.layer]/[a.plane]/[a.vis_flags]"

	// Color string vs color matrix vs null
	var/list/cm = list(1,0,0,0, 0,0.8,0,0, 0,0,0.6,0, 0,0,0,1, 0.1,0,0,0)
	a.color = "#ff8844"
	b.color = "#ff8844"
	a.color = cm
	b.color = cm
	a.color = null
	b.color = null

	// Overlays, underlays, filters
	var/image/ov = image('speedups.dmi', icon_state = "base")
	ov.alpha = 200
	ov.pixel_x = 3
	a.overlays += ov
	b.overlays += ov
	a.underlays += ov
	b.underlays += ov
	a.filters = filter(type = "drop_shadow", x = 1, y = 1, size = 2, color = "#000000")
	b.filters = filter(type = "drop_shadow", x = 1, y = 1, size = 2, color = "#000000")

	// mouse_*_pointer Values (number, string, icon) at +116/+124/+132
	a.mouse_over_pointer = MOUSE_HAND_POINTER
	b.mouse_over_pointer = MOUSE_HAND_POINTER
	a.mouse_drag_pointer = 'speedups.dmi'
	b.mouse_drag_pointer = 'speedups.dmi'
	a.mouse_drop_pointer = MOUSE_DROP_POINTER
	b.mouse_drop_pointer = MOUSE_DROP_POINTER
	rows += "ptr=[a.mouse_over_pointer]/[b.mouse_over_pointer]"

	// Free and reuse appearance ids via churn + repeat
	var/list/churn = list()
	for(var/i in 1 to 200)
		var/obj/c = new /obj/speedups_thing(T)
		c.maptext = "churn_[i]"
		c.pixel_x = i
		churn += c
	for(var/obj/c as anything in churn)
		del(c)
	churn.Cut()
	for(var/i in 1 to 200)
		a.maptext = "churn_[i]"
		a.pixel_x = i
		b.maptext = "churn_[i]"
		b.pixel_x = i
	rows += "reuse=[a.maptext]/[b.pixel_x]"

	del(a)
	del(b)
	return "appearance_hash [length(rows)] [md5(jointext(rows, ";"))]"
