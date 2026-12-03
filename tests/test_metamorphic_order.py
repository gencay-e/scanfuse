"""Metamorphic property: the order of the input records and input files does not matter.

Each example writes raw scanner files (see tests/scan_inputs.py), then writes them again with
the records of every file permuted and the files passed to the CLI in a permuted order. Both
JSON reports must hold the same findings with the same fields (lists compared as multisets),
the same merges (`sources`, `merge`) and the same counts. Each file keeps its name, so
`input_file` values stay attached to the same records.
"""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st
from scan_inputs import (
    FORMATS,
    ScanFile,
    canonical,
    examples,
    read_report,
    run_cli,
    scan_files,
    write_files,
)


def _permuted(data: st.DataObject, files: list[ScanFile]) -> tuple[list[ScanFile], list[int]]:
    shuffled = [f.with_records(data.draw(st.permutations(f.records), label=f"records {i}")) for i, f in enumerate(files)]
    order = data.draw(st.permutations(range(len(files))), label="file order")
    return shuffled, list(order)


def _assert_order_invariant(data: st.DataObject, files: list[ScanFile]) -> None:
    shuffled, order = _permuted(data, files)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        run_cli(write_files(root / "a", files), root / "out_a", "--format-out", "json")
        run_cli(write_files(root / "b", shuffled, order), root / "out_b", "--format-out", "json")
        first, second = read_report(root / "out_a"), read_report(root / "out_b")
    assert len(first["findings"]) == len(second["findings"])
    assert sorted(len(f["sources"]) for f in first["findings"]) == sorted(len(f["sources"]) for f in second["findings"])
    assert canonical(first) == canonical(second)


@pytest.mark.parametrize("fmt", FORMATS)
@given(data=st.data())
@examples(25)
def test_record_and_file_order_do_not_change_the_report(fmt: str, data: st.DataObject) -> None:
    _assert_order_invariant(data, data.draw(scan_files((fmt,)), label="files"))


@given(data=st.data())
@examples(50)
def test_order_of_files_of_different_formats_does_not_change_the_report(data: st.DataObject) -> None:
    _assert_order_invariant(data, data.draw(scan_files(FORMATS, max_files=4), label="files"))
