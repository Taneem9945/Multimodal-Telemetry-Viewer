"""Dataset-specific paths and capabilities used by the shared build command."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from dataset_pipeline.workspace_paths import EXPERIMENT3_ROOT, WATCHER_DATA_ROOT


@dataclass(frozen=True)
class DatasetProfile:
    name: str
    data_root: Path
    output_root: Path
    schema_path: Path
    pcap_fallback: bool = False
    dictionary_path: Path = EXPERIMENT3_ROOT / "notes" / "data_dictionary.csv"


def profile_for(
    dataset_name: str,
    *,
    data_root: Path | None = None,
    output_root: Path | None = None,
) -> DatasetProfile:
    name = dataset_name.upper()
    default_data_root = (
        WATCHER_DATA_ROOT / "P050_COMPLETE" / "P050"
        if name == "P050"
        else WATCHER_DATA_ROOT / f"{name}_COMPLETE" / name
    )
    schema_name = "p050_event_csv_schema.json" if name == "P050" else f"{name.lower()}_event_csv_schema.json"
    return DatasetProfile(
        name=name,
        data_root=(data_root or default_data_root).resolve(),
        output_root=(output_root or EXPERIMENT3_ROOT / "outputs" / name).resolve(),
        schema_path=EXPERIMENT3_ROOT / "schemas" / schema_name,
        pcap_fallback=name == "P050",
    )
