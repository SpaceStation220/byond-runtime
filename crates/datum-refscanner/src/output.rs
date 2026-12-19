use crate::resolve::ResolvedRow;
use std::fmt::Write as _;

/// Text findings report, one line per row.
///
/// datum/atom/global lines:
///   holder_kind=datum holder_id=N typepath=/foo/bar var_name=held_ref
/// list and alist entry lines:
///   holder_kind=list list_id=N index=M length=L ref_count=R
///   holder_kind=alist_value alist_id=N length=L ref_count=R
/// owner lines, ending in `list_id=L` or `alist_id=L` for what they hold:
///   list_owner holder_kind=datum holder_id=N typepath=/foo/bar
///   var_name=held_list list_id=L
///   list_owner holder_kind=list holder_id=N index=M list_id=L
///   list_owner holder_kind=alist holder_id=N assoc_value key=... alist_id=L
///   list_owner holder_kind=alist holder_id=N key list_id=L
/// suspended proc lines:
///   holder_kind=suspended_proc proc_id=N proc_name=/proc/foo filename=a.dm
///   line=L field=src
///   holder_kind=suspended_proc_list_owner proc_id=N proc_name=/proc/foo
///   filename=a.dm line=L field=local index=I list_id=L
pub fn format_text(rows: &[ResolvedRow]) -> String {
	let mut out = String::new();
	for row in rows {
		match row {
			ResolvedRow::Finding {
				holder_kind,
				holder_id,
				typepath,
				var_name,
			} => match typepath {
				Some(tp) => {
					let _ = writeln!(
						out,
						"holder_kind={} holder_id={} typepath={} var_name={}",
						holder_kind.as_str(),
						holder_id,
						tp,
						var_name
					);
				}
				None => {
					let _ = writeln!(
						out,
						"holder_kind={} holder_id={} var_name={}",
						holder_kind.as_str(),
						holder_id,
						var_name
					);
				}
			},
			ResolvedRow::ListVector {
				holder_kind: _,
				list_id,
				index,
				length,
				ref_count,
			} => {
				let _ = writeln!(
					out,
					"holder_kind=list list_id={list_id} index={index} length={length} \
					 ref_count={ref_count}"
				);
			}
			ResolvedRow::ListAssocValue {
				holder_kind: _,
				list_id,
				length,
				ref_count,
			} => {
				let _ = writeln!(
					out,
					"holder_kind=list_assoc_value list_id={list_id} length={length} \
					 ref_count={ref_count}"
				);
			}
			ResolvedRow::ListKey {
				holder_kind: _,
				list_id,
				length,
				ref_count,
				folded_vector_rows,
			} => {
				let _ = writeln!(
					out,
					"holder_kind=list_key list_id={list_id} length={length} ref_count={ref_count} \
					 folded_vector_rows={folded_vector_rows}"
				);
			}
			ResolvedRow::AlistEntry {
				holder_kind,
				alist_id,
				length,
				ref_count,
			} => {
				let _ = writeln!(
					out,
					"holder_kind={holder_kind} alist_id={alist_id} length={length} \
					 ref_count={ref_count}"
				);
			}
			ResolvedRow::ListOwnerVar {
				holder_kind: _,
				owner_kind,
				holder_id,
				typepath,
				var_name,
				held,
			} => match typepath {
				Some(tp) => {
					let _ = writeln!(
						out,
						"list_owner holder_kind={} holder_id={} typepath={} var_name={} {}",
						owner_kind.as_str(),
						holder_id,
						tp,
						var_name,
						held
					);
				}
				None => {
					let _ = writeln!(
						out,
						"list_owner holder_kind={} holder_id={} var_name={} {}",
						owner_kind.as_str(),
						holder_id,
						var_name,
						held
					);
				}
			},
			ResolvedRow::ListOwnerVector {
				holder_kind: _,
				owner_kind: _,
				holder_id,
				index,
				held,
			} => {
				let _ = writeln!(
					out,
					"list_owner holder_kind=list holder_id={holder_id} index={index} {held}"
				);
			}
			ResolvedRow::ListOwnerAssoc {
				holder_kind: _,
				owner_kind,
				holder_id,
				slot: _,
				key,
				key_tag,
				key_data,
				held,
			} => {
				let key_str = match key {
					Some(k) => format!(r#""{k}""#),
					None => format!("tag=0x{key_tag:X} data={key_data}"),
				};
				let _ = writeln!(
					out,
					"list_owner holder_kind={owner_kind} holder_id={holder_id} assoc_value \
					 key={key_str} {held}"
				);
			}
			ResolvedRow::ListOwnerAlistKey {
				holder_kind: _,
				owner_kind: _,
				holder_id,
				slot: _,
				held,
			} => {
				let _ = writeln!(
					out,
					"list_owner holder_kind=alist holder_id={holder_id} key {held}"
				);
			}
			ResolvedRow::SuspendedProc {
				holder_kind: _,
				proc_id,
				proc_name,
				filename,
				line,
				field,
				index,
			} => match index {
				Some(idx) => {
					let _ = writeln!(
						out,
						"holder_kind=suspended_proc proc_id={proc_id} proc_name={proc_name} \
						 filename={filename} line={line} field={} index={idx}",
						field.as_str()
					);
				}
				None => {
					let _ = writeln!(
						out,
						"holder_kind=suspended_proc proc_id={proc_id} proc_name={proc_name} \
						 filename={filename} line={line} field={}",
						field.as_str()
					);
				}
			},
			ResolvedRow::SuspendedProcListOwner {
				holder_kind: _,
				proc_id,
				proc_name,
				filename,
				line,
				field,
				index,
				held,
			} => match index {
				Some(idx) => {
					let _ = writeln!(
						out,
						"holder_kind=suspended_proc_list_owner proc_id={proc_id} \
						 proc_name={proc_name} filename={filename} line={line} field={} \
						 index={idx} {held}",
						field.as_str()
					);
				}
				None => {
					let _ = writeln!(
						out,
						"holder_kind=suspended_proc_list_owner proc_id={proc_id} \
						 proc_name={proc_name} filename={filename} line={line} field={} {held}",
						field.as_str()
					);
				}
			},
		}
	}
	out
}

/// JSON findings report - a plain array of finding objects, one per row.
/// Consumed by `refscanner.dm:_refscanner_fmt_entry` via `json_decode`; the
/// exact key names below are a contract with that proc, not just a format
/// choice. See `tests::json_output_matches_dm_shim_contract` for the keys
/// each `holder_kind` shape is required to carry.
pub fn format_json(rows: &[ResolvedRow]) -> String {
	serde_json::to_string(rows).expect("resolved rows must always serialize")
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::scanner::{Container, HolderKind, ProcField};
	use serde_json::Value;

	fn sample_rows() -> Vec<ResolvedRow> {
		vec![
			ResolvedRow::Finding {
				holder_kind: HolderKind::Datum,
				holder_id: 42,
				typepath: Some("/datum/reagents".into()),
				var_name: "reagent_list".into(),
			},
			ResolvedRow::Finding {
				holder_kind: HolderKind::GlobalVar,
				holder_id: 7,
				typepath: None,
				var_name: "GLOB.foo".into(),
			},
			ResolvedRow::ListVector {
				holder_kind: "list",
				list_id: 88,
				index: 2,
				length: 5,
				ref_count: 3,
			},
			ResolvedRow::ListAssocValue {
				holder_kind: "list_assoc_value",
				list_id: 90,
				length: 1,
				ref_count: 1,
			},
			ResolvedRow::ListOwnerVar {
				holder_kind: "list_owner",
				owner_kind: HolderKind::Datum,
				holder_id: 42,
				typepath: Some("/datum/reagents".into()),
				var_name: "reagent_list".into(),
				held: Container::List(88),
			},
			ResolvedRow::ListOwnerVector {
				holder_kind: "list_owner",
				owner_kind: "list",
				holder_id: 88,
				index: 0,
				held: Container::List(90),
			},
			ResolvedRow::ListOwnerAssoc {
				holder_kind: "list_owner",
				owner_kind: "list",
				holder_id: 88,
				slot: "assoc_value",
				key: Some("roomnumber".into()),
				key_tag: 6,
				key_data: 123,
				held: Container::List(91),
			},
			ResolvedRow::ListOwnerAssoc {
				holder_kind: "list_owner",
				owner_kind: "list",
				holder_id: 88,
				slot: "assoc_value",
				key: None,
				key_tag: 2,
				key_data: 456,
				held: Container::List(92),
			},
			ResolvedRow::SuspendedProc {
				holder_kind: "suspended_proc",
				proc_id: 5,
				proc_name: "/proc/foo".into(),
				filename: "foo.dm".into(),
				line: 12,
				field: ProcField::Src,
				index: None,
			},
			ResolvedRow::SuspendedProc {
				holder_kind: "suspended_proc",
				proc_id: 6,
				proc_name: "/proc/bar".into(),
				filename: "bar.dm".into(),
				line: 3,
				field: ProcField::Arg,
				index: Some(2),
			},
			// Appended rather than slotted in beside the other list rows, so
			// the index assertions below keep pointing at what their comments
			// say.
			ResolvedRow::ListKey {
				holder_kind: "list_key",
				list_id: 93,
				length: 5,
				ref_count: 3,
				folded_vector_rows: 2,
			},
			ResolvedRow::AlistEntry {
				holder_kind: "alist_key",
				alist_id: 7,
				length: 2,
				ref_count: 1,
			},
			ResolvedRow::SuspendedProcListOwner {
				holder_kind: "suspended_proc_list_owner",
				proc_id: 6,
				proc_name: "/proc/bar".into(),
				filename: "bar.dm".into(),
				line: 3,
				field: ProcField::Local,
				index: Some(2),
				held: Container::List(88),
			},
			ResolvedRow::SuspendedProcListOwner {
				holder_kind: "suspended_proc_list_owner",
				proc_id: 5,
				proc_name: "/proc/foo".into(),
				filename: "foo.dm".into(),
				line: 12,
				field: ProcField::Src,
				index: None,
				held: Container::Alist(9),
			},
			ResolvedRow::AlistEntry {
				holder_kind: "alist_value",
				alist_id: 9,
				length: 4,
				ref_count: 2,
			},
			ResolvedRow::ListOwnerVar {
				holder_kind: "list_owner",
				owner_kind: HolderKind::GlobalVar,
				holder_id: 3,
				typepath: None,
				var_name: "GLOB.cache".into(),
				held: Container::Alist(9),
			},
			ResolvedRow::ListOwnerAssoc {
				holder_kind: "list_owner",
				owner_kind: "alist",
				holder_id: 9,
				slot: "assoc_value",
				key: Some("roomnumber".into()),
				key_tag: 6,
				key_data: 123,
				held: Container::List(88),
			},
			ResolvedRow::ListOwnerAlistKey {
				holder_kind: "list_owner",
				owner_kind: "alist",
				holder_id: 9,
				slot: "key",
				held: Container::Alist(7),
			},
		]
	}

	#[test]
	fn text_output_matches_wire_contract() {
		assert_eq!(
			format_text(&sample_rows()),
			concat!(
				"holder_kind=datum holder_id=42 typepath=/datum/reagents var_name=reagent_list\n",
				"holder_kind=global_var holder_id=7 var_name=GLOB.foo\n",
				"holder_kind=list list_id=88 index=2 length=5 ref_count=3\n",
				"holder_kind=list_assoc_value list_id=90 length=1 ref_count=1\n",
				"list_owner holder_kind=datum holder_id=42 typepath=/datum/reagents ",
				"var_name=reagent_list list_id=88\n",
				"list_owner holder_kind=list holder_id=88 index=0 list_id=90\n",
				"list_owner holder_kind=list holder_id=88 assoc_value ",
				"key=\"roomnumber\" list_id=91\n",
				"list_owner holder_kind=list holder_id=88 assoc_value ",
				"key=tag=0x2 data=456 list_id=92\n",
				"holder_kind=suspended_proc proc_id=5 proc_name=/proc/foo filename=foo.dm ",
				"line=12 field=src\n",
				"holder_kind=suspended_proc proc_id=6 proc_name=/proc/bar filename=bar.dm ",
				"line=3 field=arg index=2\n",
				"holder_kind=list_key list_id=93 length=5 ref_count=3 folded_vector_rows=2\n",
				"holder_kind=alist_key alist_id=7 length=2 ref_count=1\n",
				"holder_kind=suspended_proc_list_owner proc_id=6 proc_name=/proc/bar ",
				"filename=bar.dm line=3 field=local index=2 list_id=88\n",
				"holder_kind=suspended_proc_list_owner proc_id=5 proc_name=/proc/foo ",
				"filename=foo.dm line=12 field=src alist_id=9\n",
				"holder_kind=alist_value alist_id=9 length=4 ref_count=2\n",
				"list_owner holder_kind=global_var holder_id=3 var_name=GLOB.cache alist_id=9\n",
				"list_owner holder_kind=alist holder_id=9 assoc_value key=\"roomnumber\" ",
				"list_id=88\n",
				"list_owner holder_kind=alist holder_id=9 key alist_id=7\n",
			)
		);
	}

	#[test]
	fn json_output_matches_dm_shim_contract() {
		let rows = sample_rows();
		let json = format_json(&rows);
		let parsed: Value = serde_json::from_str(&json).expect("format_json must emit valid json");
		let arr = parsed.as_array().expect("top level must be an array");
		assert_eq!(arr.len(), rows.len());

		assert_eq!(arr[0]["holder_kind"], "datum");
		assert_eq!(arr[0]["holder_id"], 42);
		assert_eq!(arr[0]["typepath"], "/datum/reagents");
		assert_eq!(arr[0]["var_name"], "reagent_list");

		assert_eq!(arr[1]["holder_kind"], "global_var");
		assert!(
			arr[1].get("typepath").is_none(),
			"typepath must be absent, not null"
		);

		assert_eq!(arr[2]["holder_kind"], "list");
		assert_eq!(arr[2]["list_id"], 88);
		assert_eq!(arr[2]["index"], 2);
		assert_eq!(arr[2]["length"], 5);
		assert_eq!(arr[2]["ref_count"], 3);

		assert_eq!(arr[3]["holder_kind"], "list_assoc_value");
		assert_eq!(arr[3]["list_id"], 90);

		assert_eq!(arr[4]["holder_kind"], "list_owner");
		assert_eq!(arr[4]["owner_kind"], "datum");
		assert_eq!(arr[4]["typepath"], "/datum/reagents");
		assert_eq!(arr[4]["list_id"], 88);

		assert_eq!(arr[5]["holder_kind"], "list_owner");
		assert_eq!(arr[5]["owner_kind"], "list");
		assert_eq!(arr[5]["index"], 0);

		assert_eq!(arr[6]["holder_kind"], "list_owner");
		assert_eq!(arr[6]["owner_kind"], "list");
		assert_eq!(arr[6]["slot"], "assoc_value");
		assert_eq!(arr[6]["key"], "roomnumber");
		assert_eq!(arr[6]["key_tag"], 6);
		assert_eq!(arr[6]["key_data"], 123);

		assert_eq!(arr[7]["slot"], "assoc_value");
		assert!(
			arr[7].get("key").is_none(),
			"unresolved key must be absent, not null"
		);
		assert_eq!(arr[7]["key_tag"], 2);

		assert_eq!(arr[8]["holder_kind"], "suspended_proc");
		assert_eq!(arr[8]["field"], "src");
		assert!(arr[8].get("index").is_none());

		assert_eq!(arr[9]["field"], "arg");
		assert_eq!(arr[9]["index"], 2);

		// `_refscanner_fmt_entry` switches on these two strings and reads
		// `folded_vector_rows` to decide whether to mention the element slots.
		assert_eq!(arr[10]["holder_kind"], "list_key");
		assert_eq!(arr[10]["list_id"], 93);
		assert_eq!(arr[10]["length"], 5);
		assert_eq!(arr[10]["ref_count"], 3);
		assert_eq!(arr[10]["folded_vector_rows"], 2);

		assert_eq!(arr[11]["holder_kind"], "alist_key");
		assert_eq!(arr[11]["alist_id"], 7);
		assert_eq!(arr[11]["length"], 2);
		assert_eq!(arr[11]["ref_count"], 1);
		assert!(
			arr[11].get("list_id").is_none(),
			"an alist id is not a list id - the shim must not be able to confuse them"
		);

		// Its own holder_kind, not a `list_owner` variant: the shim's
		// list_owner branch has no idea what a proc frame is.
		assert_eq!(arr[12]["holder_kind"], "suspended_proc_list_owner");
		assert_eq!(arr[12]["proc_name"], "/proc/bar");
		assert_eq!(arr[12]["filename"], "bar.dm");
		assert_eq!(arr[12]["line"], 3);
		assert_eq!(arr[12]["field"], "local");
		assert_eq!(arr[12]["index"], 2);
		assert_eq!(arr[12]["list_id"], 88);

		assert_eq!(arr[13]["field"], "src");
		assert!(
			arr[13].get("index").is_none(),
			"a field with no index must omit it, not send u32::MAX"
		);
		// Every row that names a held container carries exactly one of the two
		// keys, so the shim can never read alist 9 as list 9.
		assert_eq!(arr[13]["alist_id"], 9);
		assert!(arr[13].get("list_id").is_none());

		assert_eq!(arr[14]["holder_kind"], "alist_value");
		assert_eq!(arr[14]["alist_id"], 9);
		assert_eq!(arr[14]["length"], 4);
		assert_eq!(arr[14]["ref_count"], 2);

		assert_eq!(arr[15]["holder_kind"], "list_owner");
		assert_eq!(arr[15]["owner_kind"], "global_var");
		assert_eq!(arr[15]["alist_id"], 9);
		assert!(arr[15].get("list_id").is_none());

		assert_eq!(arr[16]["owner_kind"], "alist");
		assert_eq!(arr[16]["holder_id"], 9);
		assert_eq!(arr[16]["slot"], "assoc_value");
		assert_eq!(arr[16]["key"], "roomnumber");
		assert_eq!(arr[16]["list_id"], 88);
		assert!(arr[16].get("alist_id").is_none());

		assert_eq!(arr[17]["owner_kind"], "alist");
		assert_eq!(arr[17]["slot"], "key");
		assert_eq!(arr[17]["alist_id"], 7);
	}

	#[test]
	fn json_escapes_control_characters() {
		// Bug fixed by moving to serde_json: hand-rolled escaping only handled
		// backslash and quote, so a var name containing a newline produced
		// invalid JSON that crashed json_decode on the DM side.
		let rows = vec![ResolvedRow::Finding {
			holder_kind: HolderKind::Datum,
			holder_id: 1,
			typepath: None,
			var_name: "line1\nline2\ttabbed\r\x01ctrl\"quote".into(),
		}];
		let json = format_json(&rows);
		let parsed: Value = serde_json::from_str(&json)
			.expect("must round-trip through json_decode-equivalent parsing");
		assert_eq!(
			parsed[0]["var_name"],
			"line1\nline2\ttabbed\r\x01ctrl\"quote"
		);
	}
}
