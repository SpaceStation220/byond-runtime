// SPDX-License-Identifier: MPL-2.0

//! Optional `byond-runtime.toml` loader for `[speedups]` patch switches.
//!
//! Precedence is environment variable > `byond-runtime.toml` > default (`on`).
//! A missing file is ignored; a malformed file or unknown key is an error.

use crate::code::Mode;
use serde::{
	Deserialize, Deserializer,
	de::{self, Visitor},
};
use std::{fmt, fs, io, path::Path, sync::OnceLock};

const FILE_NAME: &str = "byond-runtime.toml";

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct RuntimeConfig {
	#[serde(default)]
	speedups: SpeedupsConfig,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct SpeedupsConfig {
	refcount_split_loads: Option<SwitchValue>,
	var_read_split_loads: Option<SwitchValue>,
	integer_truth_test: Option<SwitchValue>,
	hub_socket_guard: Option<SwitchValue>,
	turf_var_tail_insert: Option<SwitchValue>,
	icon_frame_share: Option<SwitchValue>,
	string_rebuild: Option<ModeValue>,
	map_seen_sweep: Option<ModeValue>,
	map_unchanged_check: Option<ModeValue>,
	map_track_index: Option<ModeValue>,
	map_walk_starts: Option<ModeValue>,
	map_turf_prefetch: Option<ModeValue>,
	map_message_pool_reuse: Option<ModeValue>,
	map_hud_sync: Option<ModeValue>,
	map_image_vis_skip: Option<ModeValue>,
	loc_list_index: Option<ModeValue>,
	proc_name_lookup: Option<ModeValue>,
	procshare: Option<ModeValue>,
	pathfind: Option<ModeValue>,
	sight_cache: Option<ModeValue>,
	overlay_batch: Option<ModeValue>,
	icon_blend: Option<ModeValue>,
	icon_color: Option<ModeValue>,
	icon_extract: Option<ModeValue>,
	icon_rsc: Option<ModeValue>,
	text_ci: Option<ModeValue>,
	turf_slot_hash: Option<ModeValue>,
	appearance_hash: Option<ModeValue>,
	client_notify: Option<ModeValue>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SwitchValue(bool);

impl<'de> Deserialize<'de> for SwitchValue {
	fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
		struct SwitchVisitor;

		impl Visitor<'_> for SwitchVisitor {
			type Value = SwitchValue;

			fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
				f.write_str("a boolean or \"on\" / \"off\"")
			}

			fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
				Ok(SwitchValue(value))
			}

			fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
				match value {
					"on" => Ok(SwitchValue(true)),
					"off" => Ok(SwitchValue(false)),
					other => Err(E::invalid_value(de::Unexpected::Str(other), &self)),
				}
			}
		}

		deserializer.deserialize_any(SwitchVisitor)
	}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ModeValue(Mode);

impl<'de> Deserialize<'de> for ModeValue {
	fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
		struct ModeVisitor;

		impl Visitor<'_> for ModeVisitor {
			type Value = ModeValue;

			fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
				f.write_str("a boolean or \"on\" / \"check\" / \"off\"")
			}

			fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
				Ok(ModeValue(if value { Mode::On } else { Mode::Off }))
			}

			fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
				match value {
					"on" => Ok(ModeValue(Mode::On)),
					"check" => Ok(ModeValue(Mode::Check)),
					"off" => Ok(ModeValue(Mode::Off)),
					other => Err(E::invalid_value(de::Unexpected::Str(other), &self)),
				}
			}
		}

		deserializer.deserialize_any(ModeVisitor)
	}
}

impl SpeedupsConfig {
	pub(crate) fn switch_on(&self, env_var: &str) -> Option<bool> {
		let value = match env_var {
			"BYOND_SPEEDUPS_REFCOUNT_SPLIT_LOADS" => self.refcount_split_loads,
			"BYOND_SPEEDUPS_VAR_READ_SPLIT_LOADS" => self.var_read_split_loads,
			"BYOND_SPEEDUPS_INTEGER_TRUTH_TEST" => self.integer_truth_test,
			"BYOND_SPEEDUPS_HUB_SOCKET_GUARD" => self.hub_socket_guard,
			"BYOND_SPEEDUPS_TURF_VAR_TAIL_INSERT" => self.turf_var_tail_insert,
			"BYOND_SPEEDUPS_ICON_FRAME_SHARE" => self.icon_frame_share,
			_ => None,
		};
		value.map(|v| v.0)
	}

	pub(crate) fn mode(&self, env_var: &str) -> Option<Mode> {
		let value = match env_var {
			"BYOND_SPEEDUPS_STRING_REBUILD" => self.string_rebuild,
			"BYOND_SPEEDUPS_MAP_SEEN_SWEEP" => self.map_seen_sweep,
			"BYOND_SPEEDUPS_MAP_UNCHANGED_CHECK" => self.map_unchanged_check,
			"BYOND_SPEEDUPS_MAP_TRACK_INDEX" => self.map_track_index,
			"BYOND_SPEEDUPS_MAP_WALK_STARTS" => self.map_walk_starts,
			"BYOND_SPEEDUPS_MAP_TURF_PREFETCH" => self.map_turf_prefetch,
			"BYOND_SPEEDUPS_MAP_MESSAGE_POOL_REUSE" => self.map_message_pool_reuse,
			"BYOND_SPEEDUPS_MAP_HUD_SYNC" => self.map_hud_sync,
			"BYOND_SPEEDUPS_MAP_IMAGE_VIS_SKIP" => self.map_image_vis_skip,
			"BYOND_SPEEDUPS_LOC_LIST_INDEX" => self.loc_list_index,
			"BYOND_SPEEDUPS_PROC_NAME_LOOKUP" => self.proc_name_lookup,
			"BYOND_SPEEDUPS_PROCSHARE" => self.procshare,
			"BYOND_SPEEDUPS_PATHFIND" => self.pathfind,
			"BYOND_SPEEDUPS_SIGHT_CACHE" => self.sight_cache,
			"BYOND_SPEEDUPS_OVERLAY_BATCH" => self.overlay_batch,
			"BYOND_SPEEDUPS_ICON_BLEND" => self.icon_blend,
			"BYOND_SPEEDUPS_ICON_COLOR" => self.icon_color,
			"BYOND_SPEEDUPS_ICON_EXTRACT" => self.icon_extract,
			"BYOND_SPEEDUPS_ICON_RSC" => self.icon_rsc,
			"BYOND_SPEEDUPS_TEXT_CI" => self.text_ci,
			"BYOND_SPEEDUPS_TURF_SLOT_HASH" => self.turf_slot_hash,
			"BYOND_SPEEDUPS_APPEARANCE_HASH" => self.appearance_hash,
			"BYOND_SPEEDUPS_CLIENT_NOTIFY" => self.client_notify,
			_ => None,
		};
		value.map(|v| v.0)
	}
}

pub(crate) fn load() -> Result<&'static SpeedupsConfig, String> {
	static CONFIG: OnceLock<Result<SpeedupsConfig, String>> = OnceLock::new();
	match CONFIG.get_or_init(|| load_from_path(Path::new(FILE_NAME))) {
		Ok(cfg) => Ok(cfg),
		Err(err) => Err(err.clone()),
	}
}

fn load_from_path(path: &Path) -> Result<SpeedupsConfig, String> {
	let text = match fs::read_to_string(path) {
		Ok(text) => text,
		Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(SpeedupsConfig::default()),
		Err(err) => return Err(format!("{}: {err}", path.display())),
	};
	parse_toml(&text).map_err(|err| format!("{}: {err}", path.display()))
}

fn parse_toml(text: &str) -> Result<SpeedupsConfig, toml::de::Error> {
	let root: RuntimeConfig = toml::from_str(text)?;
	Ok(root.speedups)
}

pub(crate) fn resolve_switch_on(
	var: &str,
	env_val: Option<&str>,
	cfg: &SpeedupsConfig,
) -> Result<bool, String> {
	match env_val {
		Some("on") => Ok(true),
		Some("off") => Ok(false),
		Some("") | None => Ok(cfg.switch_on(var).unwrap_or(true)),
		Some(other) => Err(format!("{var} must be on or off, not {other:?}")),
	}
}

pub(crate) fn resolve_mode(
	var: &str,
	env_val: Option<&str>,
	cfg: &SpeedupsConfig,
) -> Result<Mode, String> {
	match env_val {
		Some("on") => Ok(Mode::On),
		Some("check") => Ok(Mode::Check),
		Some("off") => Ok(Mode::Off),
		Some("") | None => Ok(cfg.mode(var).unwrap_or(Mode::On)),
		Some(other) => Err(format!("{var} must be on, check or off, not {other:?}")),
	}
}

#[cfg(test)]
mod tests {
	use super::{SpeedupsConfig, load_from_path, parse_toml, resolve_mode, resolve_switch_on};
	use crate::code::Mode;
	use std::path::Path;

	#[test]
	fn missing_file_uses_defaults() {
		let cfg = load_from_path(Path::new("nonexistent-byond-runtime-config.toml")).unwrap();
		assert!(resolve_switch_on("BYOND_SPEEDUPS_HUB_SOCKET_GUARD", None, &cfg).unwrap());
		assert_eq!(
			resolve_mode("BYOND_SPEEDUPS_PROCSHARE", None, &cfg).unwrap(),
			Mode::On
		);
	}

	#[test]
	fn parses_kebab_case_switches_and_ignores_tracy_section() {
		let cfg = parse_toml(
			r#"
			[tracy]
			clock = "os"

			[speedups]
			hub-socket-guard = false
			refcount-split-loads = "off"
			integer-truth-test = true
			procshare = "off"
			map-track-index = "check"
			turf-slot-hash = false
			sight-cache = true
			"#,
		)
		.unwrap();

		assert!(!resolve_switch_on("BYOND_SPEEDUPS_HUB_SOCKET_GUARD", None, &cfg).unwrap());
		assert!(!resolve_switch_on("BYOND_SPEEDUPS_REFCOUNT_SPLIT_LOADS", None, &cfg).unwrap());
		assert!(resolve_switch_on("BYOND_SPEEDUPS_INTEGER_TRUTH_TEST", None, &cfg).unwrap());
		assert_eq!(
			resolve_mode("BYOND_SPEEDUPS_PROCSHARE", None, &cfg).unwrap(),
			Mode::Off
		);
		assert_eq!(
			resolve_mode("BYOND_SPEEDUPS_MAP_TRACK_INDEX", None, &cfg).unwrap(),
			Mode::Check
		);
		assert_eq!(
			resolve_mode("BYOND_SPEEDUPS_TURF_SLOT_HASH", None, &cfg).unwrap(),
			Mode::Off
		);
		assert_eq!(
			resolve_mode("BYOND_SPEEDUPS_SIGHT_CACHE", None, &cfg).unwrap(),
			Mode::On
		);
	}

	#[test]
	fn env_overrides_toml() {
		let cfg = parse_toml(
			r#"
			[speedups]
			hub-socket-guard = false
			procshare = "off"
			"#,
		)
		.unwrap();

		assert!(resolve_switch_on("BYOND_SPEEDUPS_HUB_SOCKET_GUARD", Some("on"), &cfg).unwrap());
		assert_eq!(
			resolve_mode("BYOND_SPEEDUPS_PROCSHARE", Some("check"), &cfg).unwrap(),
			Mode::Check
		);
		// empty env falls back to toml
		assert!(!resolve_switch_on("BYOND_SPEEDUPS_HUB_SOCKET_GUARD", Some(""), &cfg).unwrap());
		assert_eq!(
			resolve_mode("BYOND_SPEEDUPS_PROCSHARE", Some(""), &cfg).unwrap(),
			Mode::Off
		);
	}

	#[test]
	fn ignores_unknown_keys_and_rejects_bad_values() {
		let cfg =
			parse_toml("[speedup]\nprocshare = false\n[speedups]\nfuture-flag = true\n").unwrap();
		assert_eq!(
			resolve_mode("BYOND_SPEEDUPS_PROCSHARE", None, &cfg).unwrap(),
			Mode::On
		);
		assert!(parse_toml("[speedups]\nhub-socket-guard = \"check\"\n").is_err());
		assert!(parse_toml("[speedups]\nprocshare = \"maybe\"\n").is_err());
		assert!(
			resolve_mode(
				"BYOND_SPEEDUPS_PROCSHARE",
				Some("bogus"),
				&SpeedupsConfig::default()
			)
			.is_err()
		);
	}

	#[test]
	fn parses_all_speedups_keys() {
		let cfg = parse_toml(
			r#"
			[speedups]
			refcount-split-loads = false
			var-read-split-loads = "off"
			integer-truth-test = true
			hub-socket-guard = "on"
			turf-var-tail-insert = false
			icon-frame-share = "off"
			string-rebuild = "check"
			map-seen-sweep = "check"
			map-unchanged-check = "check"
			map-track-index = "check"
			map-walk-starts = "check"
			map-turf-prefetch = "check"
			map-message-pool-reuse = "check"
			map-hud-sync = "check"
			map-image-vis-skip = "check"
			loc-list-index = "check"
			proc-name-lookup = "check"
			procshare = "off"
			pathfind = "check"
			sight-cache = "check"
			overlay-batch = "check"
			icon-blend = "check"
			icon-color = "check"
			icon-extract = "check"
			icon-rsc = "check"
			text-ci = "check"
			turf-slot-hash = "check"
			appearance-hash = "check"
			client-notify = "check"
			"#,
		)
		.unwrap();

		for (var, expected) in [
			("BYOND_SPEEDUPS_REFCOUNT_SPLIT_LOADS", false),
			("BYOND_SPEEDUPS_VAR_READ_SPLIT_LOADS", false),
			("BYOND_SPEEDUPS_INTEGER_TRUTH_TEST", true),
			("BYOND_SPEEDUPS_HUB_SOCKET_GUARD", true),
			("BYOND_SPEEDUPS_TURF_VAR_TAIL_INSERT", false),
			("BYOND_SPEEDUPS_ICON_FRAME_SHARE", false),
		] {
			assert_eq!(
				resolve_switch_on(var, None, &cfg).unwrap(),
				expected,
				"{var}"
			);
		}
		for (var, expected) in [
			("BYOND_SPEEDUPS_STRING_REBUILD", Mode::Check),
			("BYOND_SPEEDUPS_MAP_SEEN_SWEEP", Mode::Check),
			("BYOND_SPEEDUPS_MAP_UNCHANGED_CHECK", Mode::Check),
			("BYOND_SPEEDUPS_MAP_TRACK_INDEX", Mode::Check),
			("BYOND_SPEEDUPS_MAP_WALK_STARTS", Mode::Check),
			("BYOND_SPEEDUPS_MAP_TURF_PREFETCH", Mode::Check),
			("BYOND_SPEEDUPS_MAP_MESSAGE_POOL_REUSE", Mode::Check),
			("BYOND_SPEEDUPS_MAP_HUD_SYNC", Mode::Check),
			("BYOND_SPEEDUPS_MAP_IMAGE_VIS_SKIP", Mode::Check),
			("BYOND_SPEEDUPS_LOC_LIST_INDEX", Mode::Check),
			("BYOND_SPEEDUPS_PROC_NAME_LOOKUP", Mode::Check),
			("BYOND_SPEEDUPS_PROCSHARE", Mode::Off),
			("BYOND_SPEEDUPS_PATHFIND", Mode::Check),
			("BYOND_SPEEDUPS_SIGHT_CACHE", Mode::Check),
			("BYOND_SPEEDUPS_OVERLAY_BATCH", Mode::Check),
			("BYOND_SPEEDUPS_ICON_BLEND", Mode::Check),
			("BYOND_SPEEDUPS_ICON_COLOR", Mode::Check),
			("BYOND_SPEEDUPS_ICON_EXTRACT", Mode::Check),
			("BYOND_SPEEDUPS_ICON_RSC", Mode::Check),
			("BYOND_SPEEDUPS_TEXT_CI", Mode::Check),
			("BYOND_SPEEDUPS_TURF_SLOT_HASH", Mode::Check),
			("BYOND_SPEEDUPS_APPEARANCE_HASH", Mode::Check),
			("BYOND_SPEEDUPS_CLIENT_NOTIFY", Mode::Check),
		] {
			assert_eq!(resolve_mode(var, None, &cfg).unwrap(), expected, "{var}");
		}
	}
}
