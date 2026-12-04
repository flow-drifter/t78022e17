"""Check the identities of tests executed across each native ARM shard layout."""

import sys
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path


def read_report(path):
    report = ET.parse(path).getroot()
    cases = report.findall("./testsuite/testcase")
    if not cases or len(cases) != int(report.attrib["tests"]):
        raise ValueError(f"{path} has an empty or incomplete report")
    if any(int(report.attrib[key]) for key in ("errors", "failures", "skipped")):
        raise ValueError(f"{path} contains unsuccessful or skipped tests")
    return Counter((case.attrib["classname"], case.attrib["name"]) for case in cases)


def verify(directory):
    reference = read_report(directory / "arm-report-1-1-of-1" / "arm-regular.xml")
    duplicates = [test for test, count in reference.items() if count != 1]
    if duplicates:
        raise ValueError(f"Duplicate baseline tests: {duplicates}")
    for trial in (1, 2, 3):
        for width in (1, 2, 4, 8):
            combined = Counter()
            for shard in range(1, width + 1):
                name = f"arm-report-{trial}-{shard}-of-{width}"
                combined.update(read_report(directory / name / "arm-regular.xml"))
            if combined != reference:
                raise ValueError(
                    f"Trial {trial}, {width} shards: missing {reference - combined}, "
                    f"extra {combined - reference}"
                )
            print(f"- Trial {trial}, {width} runner(s) executed all {len(reference)} tests exactly once.")


if __name__ == "__main__":
    verify(Path(sys.argv[1]))
