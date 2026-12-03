"""Compare scanfuse with golden files written from the raw scanner output (see tests/corpus.py).

The golden files in tests/golden were not produced by scanfuse: every value was read from the
scanner file. A difference is either a scanfuse bug (marked xfail in tests/corpus.py) or a
golden file that needs to be checked against the raw file again.
"""
import pytest
from corpus import BUGS, COUNT_BUGS, FIXTURES, NAMES, canonical, cases, load, project

from scanfuse.engine import ScanfuseEngine
from scanfuse.utils import deduplicate_findings


def test_every_golden_file_names_its_sample_and_generator():
    assert len(NAMES) == 20
    assert set(BUGS) <= set(NAMES)
    for name in NAMES:
        golden = load(name)
        assert (FIXTURES / golden["sample"]).is_file(), name
        assert golden["generator"], name
        assert len(golden["findings"]) == golden["merged_count"] <= golden["finding_count"], name


@pytest.mark.parametrize("name", cases(COUNT_BUGS))
def test_parser_returns_one_finding_per_raw_record(name, tmp_path):
    golden = load(name)
    findings = ScanfuseEngine(str(tmp_path)).process_file(str(FIXTURES / golden["sample"]), golden["format"])
    assert len(findings) == golden["finding_count"]


@pytest.mark.parametrize("name", cases(BUGS))
def test_merged_findings_match_golden(name, tmp_path):
    golden = load(name)
    findings = ScanfuseEngine(str(tmp_path)).process_file(str(FIXTURES / golden["sample"]), golden["format"])
    merged = [project(finding.model_dump(mode="json")) for finding in deduplicate_findings(findings)]
    assert canonical(merged) == canonical(golden["findings"])
