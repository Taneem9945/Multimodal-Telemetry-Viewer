from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from dataset_pipeline import heuristic_inference as SANN


def test_sann_command_rule_assigns_phase_tactic_and_technique():
    assert SANN.classify_phase("nmap -sV 10.0.0.2", "", "terminal", "") == (
        "reconnaissance", "TA0043", "T1046"
    )


def test_sann_action_rule_uses_raw_evidence_for_ids_alert():
    assert SANN.classify_phase("", "ids_alert", "suricata", '{"proto":"ssh"}') == (
        "lateral_movement", "TA0008", "T1021"
    )


def test_sann_classifier_returns_unknown_for_unmatched_activity():
    assert SANN.classify_phase("", "routine_event", "", "") == ("unknown", "", "")


def test_availability_code_distinguishes_absent_raw_and_generated():
    assert SANN.availability_code(0, 0) == 0
    assert SANN.availability_code(7, 0) == 1
    assert SANN.availability_code(7, 2) == 2


def test_csv_row_enrichment_preserves_supplied_labels_and_infers_missing_ones():
    row = {
        "source_type": "terminal_recording",
        "event_type": "terminal_command",
        "command": "nmap -sV 10.0.0.2",
        "tool": "terminal",
        "attack_phase": "",
        "mitre_tactic": "",
        "mitre_technique": "",
    }
    enriched = SANN.enrich_csv_row(row)
    assert (enriched["attack_phase"], enriched["mitre_tactic"], enriched["mitre_technique"]) == (
        "reconnaissance", "TA0043", "T1595"
    )
    assert SANN.enrich_csv_row({**row, "attack_phase": "existing"})["attack_phase"] == "existing"
