from pathlib import Path

from inventory_source_availability import (
    FAMILY_POINTS,
    POINTS,
    POINT_BY_KEY,
    detail_matrix_rows,
    WIDE_IDENTITY_FIELDS,
    classify_file,
    nontraining_category_summary,
    wide_matrix_rows,
)


def test_zeek_x509_has_a_dedicated_inventory_point():
    assert classify_file(Path("participant/zeek/x509.log")) == "zeek_x509"
    assert "zeek_x509" in POINT_BY_KEY


def test_compressed_video_is_classified_as_video():
    assert classify_file(Path("participant/recording.ogv.gz")) == "screen_video"


def test_rotated_compressed_uat_file_is_classified_as_uat():
    assert classify_file(Path("participant/UAT-actions.tsv.2.gz")) == "operator_uat"


def test_wide_matrix_groups_points_and_exposes_recovery_status():
    identity = {
        "dataset": "P050_COMPLETE",
        "participant": "user1025",
        "participant_variant": "canonical",
        "scenario": "ckc1c",
        "run": "1",
        "run_variant": "canonical",
        "run_path": "P050/user1025/ckc1c/1",
    }
    rows = []
    for point in POINTS:
        rows.append({
            **identity,
            "data_point": point.key,
            "presence": "absent",
            "file_count": "0",
            "recoverability_if_missing": point.recovery,
        })
    rows[1]["presence"] = "present"
    rows[1]["file_count"] = "1"
    second_run = [
        {
            **row,
            "scenario": "ckc2c",
            "run_path": "P050/user1025/ckc2c/1",
        }
        for row in rows
    ]
    rows.extend(second_run)

    [wide] = wide_matrix_rows(rows)

    assert tuple(field for field in wide if field in WIDE_IDENTITY_FIELDS) == WIDE_IDENTITY_FIELDS
    assert wide["canonical_run_count"] == "2"
    assert wide["scenarios_included"] == "ckc1c; ckc2c"
    assert wide["zeek__family_presence"] == "present"
    assert wide["zeek__conn__presence"] == "present"
    assert wide["zeek__conn__file_count"] == "2"
    assert wide["zeek__conn__if_missing"] == "regenerable_from_pcap"
    assert wide["background_telemetry__family_presence"] == "absent"
    assert set(FAMILY_POINTS) <= {name.split("__")[0] for name in wide if "__family_presence" in name}


def test_detail_matrix_has_one_canonical_user_row_and_checks_pcap_per_run():
    rows = []
    run_specs = (
        ("ckc1", "1", {"pcap_capture": ("present", 1), "zeek_conn": ("present", 1)}),
        ("ckc2", "1", {"suricata_eve": ("present", 1)}),
    )
    for scenario, run, overrides in run_specs:
        identity = {
            "dataset": "P050_COMPLETE",
            "participant": "user1025",
            "participant_variant": "canonical",
            "scenario": scenario,
            "run": run,
            "run_variant": "canonical",
            "run_path": f"P050/user1025/{scenario}/{run}",
        }
        for point in POINTS:
            presence, count = overrides.get(point.key, ("absent", 0))
            rows.append({
                **identity,
                "data_point": point.key,
                "presence": presence,
                "file_count": str(count),
                "nonempty_file_count": str(count),
                "zero_byte_file_count": "0",
                "compressed_file_count": "0",
                "example_files": f"{scenario}/{point.key}.log" if count else "",
                "recoverability_if_missing": point.recovery,
                "recovery_notes": point.recovery_notes,
            })
    canonical_rows = list(rows)
    rows.extend({**row, "participant_variant": "alternate_snapshot"} for row in canonical_rows)

    [detail] = detail_matrix_rows(rows)

    assert detail["participant"] == "user1025"
    assert detail["canonical_run_count"] == "2"
    assert detail["scenarios_included"] == "ckc1; ckc2"
    assert detail["zeek_conn__presence"] == "present_in_some_runs"
    assert detail["zeek_conn__run_count_present"] == "1"
    assert detail["zeek_conn__run_count_missing"] == "1"
    assert detail["zeek_conn__regeneratability_if_missing"] == "not_regeneratable_from_available_data"
    assert detail["zeek_dns__regeneratability_if_missing"] == "partially_regeneratable_from_available_data"
    assert detail["suricata_eve__presence"] == "present_in_some_runs"
    assert detail["suricata_eve__regeneratability_if_missing"] == "regeneratable_from_available_pcap"
    assert detail["zeek__family_presence"] == "present"
    assert "zeek_conn" in detail["zeek__data_points_present"]
    assert "zeek_dns" in detail["zeek__missing_data_points"]


def test_nontraining_category_summary_lists_only_unavailable_cases():
    rows = []
    for scenario in ("ckc1", "ckc2", "training"):
        for point in POINTS:
            presence = "absent"
            if scenario == "ckc2" and point.key in {"zeek_conn", "background_bt_jsonl"}:
                presence = "present"
            if scenario == "ckc1" and point.key == "sensor_packet_log":
                presence = "empty_only"
            if scenario == "training":
                presence = "present"
            rows.append({
                "dataset": "P050_COMPLETE",
                "participant": "user1025",
                "participant_variant": "canonical",
                "scenario": scenario,
                "run": "1",
                "run_variant": "canonical",
                "data_point": point.key,
                "presence": presence,
            })

    summary = nontraining_category_summary(rows)
    assert len(summary) == len(FAMILY_POINTS)
    assert all("available_participants" not in row for row in summary)
    assert all("empty_only" not in row for row in summary)
    by_category = {row["category"]: row for row in summary}

    assert by_category["zeek"]["not_available_participants"] == "0"
    assert by_category["zeek"]["unavailable_datasets"] == ""
    assert by_category["uat"]["not_available_participants"] == "1"
    assert by_category["uat"]["unavailable_datasets"] == "P050_COMPLETE"
    assert by_category["uat"]["unavailable_users"] == "user1025"
    assert by_category["uat"]["unavailable_scenarios"] == "ckc1; ckc2"
    assert by_category["sensor"]["not_available_participants"] == "1"
    assert by_category["sensor"]["unavailable_scenarios"] == "ckc1; ckc2"

