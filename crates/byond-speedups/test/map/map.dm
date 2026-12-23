// Gives map sending something to send, with clients connected, then checks
// byond-speedups' map patches from their stats. The headless world in ../ has
// no client, so none of the patched map code runs there.
//
// A 31x15 map and a view of 5, so objs can leave and enter view. About 200
// objs, most of them still, and every tick a few of them each change one of
// the things a client is sent: loc, dir, alpha, pixel_x, bounds, step_x,
// vis_contents, particles. Some leave view, some are deleted, some made.
//
// SPEEDUPS_MAP_CLIENTS is how many logins to wait for (default 1). With two,
// BYOND sends from its map worker threads, the only way message pools get
// built at all. SPEEDUPS_MAP_MODE is the mode all five patches run in.

#define SEND_TICKS 200
#define STILL_OBJS 180
#define DEFAULT_SCREEN_OBJS 500
#define DEFAULT_CLIENT_IMAGES 1200

/world
	maxx = 31
	maxy = 15
	maxz = 1
	view = 5
	fps = 20
	mob = /mob/player

/obj/thing
	maptext = "x"

/obj/hud_item
	screen_loc = "1,1"
	maptext = "h"

/obj/thing/mover/proc/act(tick)
	return

/obj/thing/mover/walker/act(tick)
	step(src, pick(NORTH, SOUTH, EAST, WEST))

/obj/thing/mover/turner/act(tick)
	dir = turn(dir, 90)

/obj/thing/mover/fader/act(tick)
	alpha = alpha == 255 ? 128 : 255

/obj/thing/mover/shifter/act(tick)
	pixel_x = (pixel_x + 4) % 32

/obj/thing/mover/bounder/act(tick)
	bound_width = bound_width == 32 ? 16 : 32

/obj/thing/mover/stepper/act(tick)
	step_x = (step_x + 2) % 16

/obj/thing/mover/holder
	var/obj/thing/held

/obj/thing/mover/holder/act(tick)
	if(!held)
		held = new /obj/thing
	if(held in vis_contents)
		vis_contents -= held
	else
		vis_contents += held

/obj/thing/mover/sparkler/act(tick)
	particles = particles ? null : new /particles

// out of view and back, every 10 ticks
/obj/thing/mover/leaver/act(tick)
	if(tick % 10)
		return
	x = x > 15 ? x - 12 : x + 12

/mob/player
	var/list/obj/hud_item/hud_items
	var/list/image/hud_images

/mob/player/Login()
	..()
	loc = locate(8, 8, 1)
	if(!hud_items)
		var/screen_n = text2num(world.GetConfig("env", "SPEEDUPS_MAP_SCREEN_OBJS") || "[DEFAULT_SCREEN_OBJS]")
		var/images_n = text2num(world.GetConfig("env", "SPEEDUPS_MAP_IMAGES") || "[DEFAULT_CLIENT_IMAGES]")
		hud_items = list()
		for(var/i in 1 to screen_n)
			var/obj/hud_item/H = new /obj/hud_item
			H.screen_loc = "[((i - 1) % 15) + 1],[((i - 1) / 15) + 1]"
			hud_items += H
		client.screen += hud_items
		hud_images = list()
		var/turf/anchor = locate(8, 8, 1)
		for(var/i in 1 to images_n)
			hud_images += image(loc = anchor)
		client.images += hud_images
	var/static/logins = 0
	logins++
	world.log << "MAP_TEST login [logins] ([key])"

/proc/speedups_dll()
	return world.GetConfig("env", "BYOND_SPEEDUPS_DLL") || "./libbyond_speedups.so"

/proc/map_stat(stats, key)
	for(var/pair in splittext(stats, " "))
		var/list/parts = splittext(pair, "=")
		if(parts[1] == key)
			return text2num(parts[2])
	return null

/proc/map_expect(condition, message)
	if(condition)
		return 0
	world.log << "MAP_TEST_FAILED: [message]"
	return 1

/proc/connected_clients()
	. = 0
	for(var/client/C)
		.++

/proc/random_turf()
	return locate(rand(1, 20), rand(1, 15), 1)

/world/New()
	..()
	var/init = call_ext(speedups_dll(), "byond_speedups_init")()
	if(init != "SUCCESS")
		world.log << "MAP_TEST byond_speedups_init failed: [init]"
		world.log << "MAP_TEST_RESULT: FAIL"
		shutdown()
		return
	spawn(0)
		run_map_test()

/proc/run_map_test()
	var/wanted = text2num(world.GetConfig("env", "SPEEDUPS_MAP_CLIENTS") || "1")
	var/mode = world.GetConfig("env", "SPEEDUPS_MAP_MODE") || "on"
	for(var/i in 1 to STILL_OBJS)
		new /obj/thing(random_turf())
	var/list/movers = list()
	for(var/kind in typesof(/obj/thing/mover) - /obj/thing/mover)
		for(var/i in 1 to 3)
			movers += new kind(random_turf())
	world.log << "MAP_TEST waiting for [wanted] clients"
	while(connected_clients() < wanted)
		sleep(world.tick_lag)
	world.log << "MAP_TEST sending"
	var/list/made = list()
	var/obj/thing/hud_vis_child = new /obj/thing
	var/obj/thing/img_vis_child = new /obj/thing
	var/obj/hud_item/temp_hud = new /obj/hud_item
	var/list/image/global_vis_images = list()
	var/turf/vis_anchor = locate(8, 8, 1)
	for(var/tick in 1 to SEND_TICKS)
		for(var/obj/thing/mover/M as anything in movers)
			M.act(tick)
		if(tick % 5 == 0)
			made += new /obj/thing(random_turf())
		if(tick % 7 == 0 && length(made))
			var/obj/gone = made[1]
			made.Cut(1, 2)
			del(gone)

		// Exercise HUD sync: quiet stretches (periodic 1-in-16 sweeps), in-place
		// appearance and vis_contents changes, and structural adds/removes/reorders.
		for(var/client/C)
			var/mob/player/P = C.mob
			if(!istype(P))
				continue
			if(length(P.hud_items) >= 3)
				if(tick == 40 || tick == 45 || tick == 130)
					var/obj/hud_item/H1 = P.hud_items[1]
					H1.alpha = H1.alpha == 255 ? 200 : 255
				if(tick == 50 || tick == 135)
					var/obj/hud_item/H2 = P.hud_items[2]
					H2.vis_contents += hud_vis_child
				if(tick == 60 || tick == 145)
					var/obj/hud_item/H2 = P.hud_items[2]
					H2.vis_contents -= hud_vis_child
				if(tick == 70)
					// Remove from the middle to leave a hole (triggers compaction)
					C.screen -= P.hud_items[2]
				if(tick == 75)
					// Re-insert out of original order at the tail + add a brand new item
					C.screen += P.hud_items[2]
					C.screen += temp_hud
				if(tick == 85)
					C.screen -= temp_hud
				if(tick == 90)
					// Exercise unattached screen_loc write + del(screen_obj) + image write + del(image)
					var/obj/hud_item/unattached = new /obj/hud_item
					unattached.alpha = 180
					var/obj/hud_item/doomed_hud = new /obj/hud_item
					C.screen += doomed_hud
					doomed_hud.alpha = 150
					del(doomed_hud)
					del(unattached)
					var/image/unowned_img = image(loc = vis_anchor)
					unowned_img.alpha = 180
					var/image/doomed_img = image(loc = vis_anchor)
					C.images += doomed_img
					doomed_img.alpha = 150
					del(doomed_img)
					del(unowned_img)
			// Exercise client.images vis_contents skip:
			// - ticks 1..99 and 185..200: 0 active images (skip stub)
			// - ticks 100..149: 1 active image per client (targeted RB-tree walk)
			// - ticks 150..184: 100+ active images (bitset pool scan, with a hole
			//   removed from the middle of client.images on tick 160)
			if(length(P.hud_images) >= 4)
				if(tick == 100)
					var/image/I1 = P.hud_images[1]
					I1.vis_contents += img_vis_child
				if(tick == 150)
					var/image/I2 = P.hud_images[3]
					I2.vis_contents += img_vis_child
				if(tick == 160)
					C.images -= P.hud_images[2]
				if(tick == 185)
					var/image/I1 = P.hud_images[1]
					var/image/I2 = P.hud_images[3]
					I1.vis_contents -= img_vis_child
					I2.vis_contents -= img_vis_child
					C.images += P.hud_images[2]
		if(tick == 150)
			for(var/i in 1 to 100)
				var/image/G = image(loc = vis_anchor)
				G.vis_contents += img_vis_child
				global_vis_images += G
		if(tick == 185)
			for(var/image/G as anything in global_vis_images)
				G.vis_contents -= img_vis_child
			global_vis_images.Cut()
		sleep(world.tick_lag)

	var/stats = call_ext(speedups_dll(), "byond_speedups_stats")()
	var/clients = connected_clients()
	world.log << "MAP_TEST_MODE: [mode], [clients] of [wanted] clients still connected"
	world.log << "MAP_TEST_STATS: [stats]"
	var/failures = map_expect(clients == wanted, "a client dropped")
	var/list/patches = list("map_seen_sweep", "map_unchanged_check", "map_track_index", "map_walk_starts", "map_turf_prefetch", "map_message_pool_reuse", "map_hud_sync", "map_image_vis_skip")
	for(var/patch in patches)
		failures += map_expect(map_stat(stats, patch) == (mode == "off" ? 0 : 1), "[patch] installed is not right for [mode]")
	if(mode == "check")
		for(var/patch in patches)
			failures += map_expect(map_stat(stats, "[patch]_mismatched") == 0, "[patch] mismatched")
		failures += map_expect(map_stat(stats, "map_seen_sweep_checked") > 0, "no seen sweep was checked")
		failures += map_expect(map_stat(stats, "map_unchanged_check_unchanged") > 0, "no unchanged atom was checked")
		failures += map_expect(map_stat(stats, "map_track_index_checked") > 0, "no track index lookup was checked")
		failures += map_expect(map_stat(stats, "map_track_index_hits") > 0, "no track index lookup hit")
		failures += map_expect(map_stat(stats, "map_walk_starts_late") > 0, "no walk started late")
		failures += map_expect(map_stat(stats, "map_turf_prefetch_followed") > 0, "no turf call followed the one before")
		failures += map_expect(map_stat(stats, "map_hud_sync_checked") > 0, "no hud sync was checked")
		failures += map_expect(map_stat(stats, "map_hud_sync_unchanged") > 0, "no unchanged hud sync hit")
		failures += map_expect(map_stat(stats, "map_hud_sync_in_place") > 0, "no in-place hud sync hit")
		failures += map_expect(map_stat(stats, "map_hud_sync_fallback") > 0, "no hud sync fallback ran")
		failures += map_expect(map_stat(stats, "map_image_vis_skip_checked") > 0, "no image vis check ran")
		failures += map_expect(map_stat(stats, "map_image_vis_skip_skipped") > 0, "no empty image vis walk was skipped")
		failures += map_expect(map_stat(stats, "map_image_vis_skip_targeted") > 0, "no targeted image vis walk ran")
		failures += map_expect(map_stat(stats, "map_image_vis_skip_bitset") > 0, "no bitset image vis walk ran")
		if(wanted > 1)
			// the pool keep and hud sync run on the game thread, so they have no worker count
			for(var/patch in patches - list("map_message_pool_reuse", "map_hud_sync"))
				failures += map_expect(map_stat(stats, "[patch]_worker_checks") > 0, "[patch] never ran on a map worker thread")
			failures += map_expect(map_stat(stats, "map_message_pool_reuse_checked") > 0, "no message pool was kept")
	if(mode != "off" && wanted > 1)
		failures += map_expect(map_stat(stats, "map_message_pool_reuse_reused") > 0, "no message pool was reused")
	if(mode != "off")
		failures += map_expect(map_stat(stats, "map_hud_sync_unchanged") > 0, "no unchanged hud sync hit")
		failures += map_expect(map_stat(stats, "map_hud_sync_in_place") > 0, "no in-place hud sync hit")
		failures += map_expect(map_stat(stats, "map_image_vis_skip_max_active") >= 100, "expected >=100 active vis_contents images recorded")
		failures += map_expect(map_stat(stats, "appearance_hash_installed") == 1, "appearance_hash did not install")
		failures += map_expect(map_stat(stats, "appearance_hash_mismatched") == 0, "appearance_hash mismatched")
		failures += map_expect(map_stat(stats, "client_notify_installed") == 1, "client_notify did not install")
		failures += map_expect(map_stat(stats, "client_notify_screen_empty") > 0, "client_notify saw 0 empty screen notifies")
		failures += map_expect(map_stat(stats, "client_notify_screen_hit") > 0, "client_notify saw 0 screen hits")
		failures += map_expect(map_stat(stats, "client_notify_image_empty") > 0, "client_notify saw 0 empty image notifies")
		failures += map_expect(map_stat(stats, "client_notify_image_hit") > 0, "client_notify saw 0 image hits")
		failures += map_expect(map_stat(stats, "client_notify_mismatched") == 0, "client_notify mismatched")
	world.log << "MAP_TEST_RESULT: [failures ? "FAIL [failures]" : "PASS"]"
	shutdown()
