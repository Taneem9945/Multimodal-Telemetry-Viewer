import csv
import importlib.util
from pathlib import Path


SCRIPT = (
    Path(__file__).resolve().parents[2]
    / "dataset_pipeline"
    / "tools"
    / "split_event_csvs.py"
)
SPEC = importlib.util.spec_from_file_location("split_event_csvs", SCRIPT)
splitter = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(splitter)


def _write_csv(path: Path, rows: list[list[str]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(["event_id", "detail"])
        writer.writerows(rows)


def _read_rows(path: Path) -> tuple[list[str], list[list[str]]]:
    with path.open("r", encoding="utf-8-sig", newline="") as file:
        reader = csv.reader(file)
        return next(reader), list(reader)


def test_splits_at_limit_and_preserves_quoted_multiline_values(tmp_path: Path) -> None:
    output_root = tmp_path / "outputs"
    run_dir = output_root / "P999" / "user0001"
    run_dir.mkdir(parents=True)
    source = run_dir / "p999_user0001_training_1_experiment3_events.csv"
    original_rows = [[str(index), f'value, "quoted"\nline {index}'] for index in range(5)]
    _write_csv(source, original_rows)

    summary = splitter.split_all(output_root, rows_per_part=2)

    assert summary[0]["parts"] == 3
    assert summary[0]["rows"] == 5
    part_paths = sorted(run_dir.glob("*_experiment3_events_part*.csv"))
    assert [len(_read_rows(path)[1]) for path in part_paths] == [2, 2, 1]
    assert all(_read_rows(path)[0] == ["event_id", "detail"] for path in part_paths)
    assert [row for path in part_paths for row in _read_rows(path)[1]] == original_rows
    assert _read_rows(source)[1] == original_rows


def test_replaces_existing_csv_parts_without_touching_other_formats(tmp_path: Path) -> None:
    output_root = tmp_path / "outputs"
    run_dir = output_root / "P050" / "user3025"
    run_dir.mkdir(parents=True)
    source = run_dir / "p050_user3025_experiment3_events.csv"
    _write_csv(source, [[str(index), "value"] for index in range(3)])
    old_part = run_dir / "p050_user3025_experiment3_events_part1.csv"
    old_slice = run_dir / "p050_user3025_experiment3_events_part1_rows_000001-000002.csv"
    xlsx = run_dir / "p050_user3025_experiment3_events_part1.xlsx"
    old_part.write_text("old part", encoding="utf-8")
    old_slice.write_text("old slice", encoding="utf-8")
    xlsx.write_bytes(b"keep")

    splitter.split_all(output_root, rows_per_part=2)

    assert not old_slice.exists()
    assert _read_rows(old_part)[1] == [["0", "value"], ["1", "value"]]
    assert _read_rows(run_dir / "p050_user3025_experiment3_events_part2.csv")[1] == [["2", "value"]]
    assert xlsx.read_bytes() == b"keep"


def test_rejects_mismatched_schemas_before_writing_parts(tmp_path: Path) -> None:
    output_root = tmp_path / "outputs"
    first = output_root / "P001" / "u1" / "one_experiment3_events.csv"
    second = output_root / "P002" / "u2" / "two_experiment3_events.csv"
    first.parent.mkdir(parents=True)
    second.parent.mkdir(parents=True)
    _write_csv(first, [["1", "a"]])
    with second.open("w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(["event_id", "other"])
        writer.writerow(["2", "b"])

    try:
        splitter.split_all(output_root, rows_per_part=1)
    except ValueError as exc:
        assert "schema differs" in str(exc)
    else:
        raise AssertionError("expected schema mismatch to fail")

    assert not list(output_root.rglob("*_part*.csv"))
