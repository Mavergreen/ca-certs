#!/bin/sh
# platform: host-agnostic -- portable C99 core, built with the host cc
set -eu
R="$(cd "$(dirname "$0")/.." && pwd)"
. "$R/tests/lib/assert.sh"
T="$(mktemp -d "${TMPDIR:-/tmp}/cacompile.XXXXXX")"
trap 'rm -rf "$T"' EXIT
S="$R/src/compile"
set --
for f in "$S"/*.c; do
  case "$(basename "$f")" in main.c|macos_*.c) continue ;; esac
  set -- "$@" "$f"
done
${CC:-cc} -std=c99 -Wall -Werror -o "$T/unit" "$R/tests/compile/unit.c" "$@" || fail "unit driver did not build"
"$T/unit" "$R/tests/fixtures/compile" > "$T/out" || { cat "$T/out"; fail "unit driver reported failures"; }
cat "$T/out"
for name in sha_vectors der_fields_selfsigned der_fields_intermediate der_garbage pem_crlf_and_trailer parse_minimal parse_empty_array parse_missing_and_unparseable parse_absolute_cert_paths parse_signed_allowederror parse_domain_fails parse_rejects_unknown_key ssl_result_rules \
    user_definitive_beats_admin user_unspecified_falls_through system_is_trustroot trustroot_anchors_any trustasroot_anchors_either deny_unparseable_by_sha256 deny_missing_by_sha1 \
    deny_removes_from_both ca_deny_adds same_subject_only_denied_dropped domain_fails_keeps_others system_output_ignores_user deny_has_both_hashes bad_bundle_empty \
    dup_entries_first_definitive missing_user_trustroot_over_admin_deny missing_user_deny_over_admin_trustroot system_deny_dict_still_trustroot \
    entries_add_in_memory unread_settings_unspecified \
    plist_xml_subset plist_parse_export_fixture plist_policy_oid_ssl policystring_host plist_policystring_skips plist_result_nonnumber_voids \
    plist_result_real_whole_is_numeric plist_lossy_result_voids \
    plist_empty_and_missing_settings_trustroot plist_nondict_element_voids_domain plist_void_drops_other_denies plist_missing_moddate_voids plist_version_0_voids plist_version_2_voids plist_nonhex_key_ignored candidate_sha1_match_wrong_issuer_ignored \
    candidate_sha1_match_wrong_serial_ignored candidate_issuer_prefix_rejected candidate_serial_leading_zero_rejected candidate_match_gives_bytes no_candidate_deny_is_sha1 plist_rejects_garbage plist_node_cap plist_many_keys_fast \
    duplicate_key_last_wins entries_truncate_keeps_head user_plist_filename_filter orphan_user_plist_ignored alias_uuid_ignored mapper_error_fails_listing prune_keeps_on_error_and_late_plist unreadable_user_plist_decision \
    remove_uid_removes_dir system_record_rules default_root_record result_out_of_range_decides plist_lowercase_key_ignored plist_default_root_record plist_result_out_of_range keychain_file_owned_regular watchdog_exits remove_uid_if_error_one_line der_rejects_malformed \
    der_rejects_nonminimal_length pem_callback_stop_and_empty_block parse_tabs_and_crlf parse_failure_after_dicts parse_line_limits \
    prune_strays_and_no_needless_listing default_root_after_key_only_record is_root_cert_normalizes default_root_uses_is_root_cert keychain_dir_owned_real invalid_record_anchors trusted_result_anchors_any default_root_reaches_ber_root keychain_copy_bounded keychain_tmp_cleared keychain_budget keychain_tmp_open_quiet resolve_many_candidates_fast run_limited watchdog_kills_child discard_partial child_result watchdog_left current_build \
    standalone_path_rule standalone_tree_of standalone_tree_check standalone_export_action; do
  grep -qx "ok $name" "$T/out" || fail "missing: ok $name"
done
