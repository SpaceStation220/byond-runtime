// SPDX-License-Identifier: MPL-2.0

use super::{Breakdown, NONE};
use crate::{
	bytes::APPEARANCE_BASE,
	census::Census,
	json::{Jsonl, exact},
	report::{DEFAULT_LIMIT, human},
	resolve::{Resolver, type_name},
};
use serde::Serialize;
use std::io::{self, Write};

#[derive(Debug, Clone, Serialize)]
struct Icon {
	#[serde(serialize_with = "exact::serialize_u32")]
	icon_id: u32,
	icon: String,
}

fn icon(id: u32, resolver: &impl Resolver) -> Icon {
	let name = if id == NONE {
		"<no icon>".to_owned()
	} else {
		resolver.icon(id).unwrap_or_else(|| format!("icon #{id}"))
	};
	Icon {
		icon_id: id,
		icon: name,
	}
}

#[derive(Debug, Clone, Serialize)]
struct Looks {
	#[serde(flatten)]
	icon: Icon,
	#[serde(skip_serializing_if = "Option::is_none")]
	state: Option<String>,
	#[serde(serialize_with = "exact::serialize_u64")]
	count: u64,
	#[serde(serialize_with = "exact::serialize_u64")]
	bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
struct Holder {
	#[serde(flatten)]
	icon: Icon,
	typepath: String,
	#[serde(serialize_with = "exact::serialize_u64")]
	direct: u64,
	#[serde(serialize_with = "exact::serialize_u64")]
	overlays: u64,
	#[serde(serialize_with = "exact::serialize_u64")]
	underlays: u64,
}

impl Breakdown {
	fn icons<'a>(&'a self, resolver: &'a impl Resolver) -> impl Iterator<Item = Looks> + 'a {
		self.icons.iter().map(move |&(id, count)| Looks {
			icon: icon(id, resolver),
			state: None,
			count,
			bytes: count * APPEARANCE_BASE,
		})
	}

	fn states<'a>(&'a self, resolver: &'a impl Resolver) -> impl Iterator<Item = Looks> + 'a {
		self.states.iter().map(move |&((id, state), count)| {
			let state = match state {
				NONE | 0 => String::new(),
				_ => resolver
					.string(state)
					.unwrap_or_else(|| format!("?state_{state}")),
			};
			Looks {
				icon: icon(id, resolver),
				state: Some(state),
				count,
				bytes: count * APPEARANCE_BASE,
			}
		})
	}

	fn holders<'a>(&'a self, resolver: &'a impl Resolver) -> impl Iterator<Item = Holder> + 'a {
		self.holders.iter().map(move |&((id, ty), uses)| Holder {
			icon: icon(id, resolver),
			typepath: type_name(ty, resolver),
			direct: uses.direct,
			overlays: uses.overlays,
			underlays: uses.underlays,
		})
	}
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct Summary {
	#[serde(skip_serializing_if = "Option::is_none")]
	unavailable: Option<&'static str>,
	#[serde(serialize_with = "exact::serialize_u64")]
	unlisted: u64,
	icons: Vec<Looks>,
	states: Vec<Looks>,
	holders: Vec<Holder>,
	icons_truncated: bool,
	states_truncated: bool,
	holders_truncated: bool,
	holders_skipped: Vec<&'static str>,
}

pub(crate) fn summary(census: &Census, resolver: &impl Resolver) -> Option<Summary> {
	Some(match census.appearance_details.as_ref()? {
		Err(reason) => Summary {
			unavailable: Some(reason),
			..Summary::default()
		},
		Ok(data) => Summary {
			unavailable: None,
			unlisted: census.appearances?.live.saturating_sub(data.listed),
			icons: data.icons(resolver).take(DEFAULT_LIMIT).collect(),
			states: data.states(resolver).take(DEFAULT_LIMIT).collect(),
			holders: data.holders(resolver).take(DEFAULT_LIMIT).collect(),
			icons_truncated: data.icons.len() > DEFAULT_LIMIT,
			states_truncated: data.states.len() > DEFAULT_LIMIT,
			holders_truncated: data.holders.len() > DEFAULT_LIMIT,
			holders_skipped: data.skipped.clone(),
		},
	})
}

pub(crate) fn write(
	out: &mut impl Write,
	census: &Census,
	resolver: &impl Resolver,
) -> io::Result<()> {
	let Some(details) = summary(census, resolver) else {
		return Ok(());
	};
	if let Some(reason) = details.unavailable {
		return writeln!(out, "appearance details unavailable: {reason}");
	}
	if details.unlisted > 0 {
		writeln!(
			out,
			"\tlive records without a public appearance id: {}",
			details.unlisted
		)?;
	}
	for (heading, rows, truncated) in [
		("icon", details.icons, details.icons_truncated),
		("icon and state", details.states, details.states_truncated),
	] {
		writeln!(out, "\nlive appearances by {heading}{}:", top(truncated))?;
		for row in rows {
			write!(out, "\t{}", row.icon.icon)?;
			if let Some(state) = row.state {
				write!(out, " {state:?}")?;
			}
			writeln!(out, "  {} distinct  {}", row.count, human(row.bytes))?;
		}
	}
	writeln!(
		out,
		"\nappearance uses by type and icon{}:",
		top(details.holders_truncated)
	)?;
	if !details.holders_skipped.is_empty() {
		writeln!(out, "\tnot counted: {}", details.holders_skipped.join(", "))?;
	}
	for row in details.holders {
		writeln!(
			out,
			"\t{}  {}  direct {}  overlays {}  underlays {}",
			row.typepath, row.icon.icon, row.direct, row.overlays, row.underlays
		)?;
	}
	Ok(())
}

fn top(truncated: bool) -> String {
	if truncated {
		format!(" (top {DEFAULT_LIMIT})")
	} else {
		String::new()
	}
}

pub(crate) fn dump<W: Write>(
	file: &mut Jsonl<'_, W>,
	census: &Census,
	resolver: &impl Resolver,
) -> io::Result<()> {
	let Some(Ok(data)) = &census.appearance_details else {
		return Ok(());
	};
	for row in data.icons(resolver) {
		file.row("appearance_icon", &row)?;
	}
	for row in data.states(resolver) {
		file.row("appearance_state", &row)?;
	}
	for row in data.holders(resolver) {
		file.row("appearance_holder", &row)?;
	}
	Ok(())
}
