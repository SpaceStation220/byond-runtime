/world/New()
	. = ..()

	var/err = refscanner_init()
	if(err)
		world.log << "refscanner_init failed: [err]"
		world.log << "REFSCANNER_TEST_RESULT: FAIL 1"
		del(src)
		return

	// Both catalogs are complete on Windows 516.1669..=1690 and Linux
	// 516.1659..=1690 (crates/datum-refscanner/README.md), so incomplete
	// coverage here means a real regression, not an expected partial build.
	var/list/coverage = refscanner_coverage()
	if(!coverage || !coverage["complete"])
		var/list/unavailable = coverage ? coverage["unavailable"] : null
		var/skipped = islist(unavailable) ? jointext(unavailable, ", ") : "?"
		world.log << "refscanner coverage incomplete on build [coverage ? coverage["build"] : "?"] - unavailable: [skipped]"
		world.log << "REFSCANNER_TEST_RESULT: FAIL 1"
		del(src)
		return

	// Turf scenario needs a real map cell to hang a var on.
	world.maxx = 2
	world.maxy = 2
	world.maxz = 1

	run_tests()

	del(src)
