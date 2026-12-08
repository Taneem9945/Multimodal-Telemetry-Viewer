"""Orchestrate dataset builds using the selected dataset profile."""

from __future__ import annotations

import sys
from collections.abc import Sequence

from dataset_pipeline.profiles import DatasetProfile


def run_build(profile: DatasetProfile, arguments: Sequence[str]) -> int:
    """Select the profile's existing processing capabilities behind one build API."""
    if profile.pcap_fallback:
        from dataset_pipeline import event_builder

        unsupported = {"--data-root", "--output-root", "--data-dictionary"}.intersection(arguments)
        if unsupported:
            raise ValueError(
                "P050 currently uses its checked-in paths/schema; unsupported options: "
                + ", ".join(sorted(unsupported))
            )
        module = event_builder
        args = []
        skip_next = False
        for arg in arguments:
            if skip_next:
                skip_next = False
            elif arg == "--dataset-name":
                skip_next = True
            elif arg.startswith("--dataset-name="):
                continue
            else:
                args.append(arg)
    else:
        from dataset_pipeline import dataset_normalizer

        module = dataset_normalizer
        args = list(arguments)
        if "--dataset-name" not in args and not any(arg.startswith("--dataset-name=") for arg in args):
            args[:0] = ["--dataset-name", profile.name]
        if "--data-root" not in args and not any(arg.startswith("--data-root=") for arg in args):
            args.extend(["--data-root", str(profile.data_root)])
        if "--output-root" not in args and not any(arg.startswith("--output-root=") for arg in args):
            args.extend(["--output-root", str(profile.output_root)])
        if "--data-dictionary" not in args and not any(arg.startswith("--data-dictionary=") for arg in args):
            args.extend(["--data-dictionary", str(profile.dictionary_path)])

    old_argv = sys.argv
    sys.argv = ["python -m dataset_pipeline build", *args]
    try:
        result = module.main()
    finally:
        sys.argv = old_argv
    return result if isinstance(result, int) else 0
