#!/usr/bin/env python3
# Makes `vulnerability.db` from the unpacked real data: python3 make.py <folder>/6/vulnerability.db
"""Copies whole rows of a few vulnerabilities, so that the real Grype answers as with all data.

A new version of the data can have other rows, so the tests name the values of the data of 2026-12-30."""
import json
import pathlib
import sqlite3
import sys

# The vulnerability, its source package, and the releases: name, major and minor version, and channel.
UBUNTU_24 = ("ubuntu", "24", "4", "")
UBUNTU_22 = [("ubuntu", "22", "4", ""), ("ubuntu", "22", "4", "esm")]
# Two releases that ended, of which Ubuntu still has a channel.
UBUNTU_20 = [("ubuntu", "20", "4", ""), ("ubuntu", "20", "4", "esm")]
DEBIAN_11 = ("debian", "11", "", "")
DEBIAN_12, DEBIAN_13 = ("debian", "12", "", ""), ("debian", "13", "", "")
RHEL_9 = [("redhat", "9", "", ""), ("redhat", "9", "4", ""), ("redhat", "9", "4", "eus")]
AMAZON = ("amazonlinux", "2023", "", "")
# More of one severity than a page has. The fix of each one is in 6.8.0-38.38 or 6.8.0-40.40.
KERNEL = """CVE-2023-52882 CVE-2024-26922 CVE-2024-26926 CVE-2024-26981 CVE-2024-26984 CVE-2024-26985 CVE-2024-26986
    CVE-2024-26987 CVE-2024-26990 CVE-2024-26991 CVE-2024-26992 CVE-2024-26995 CVE-2024-26997 CVE-2024-26998 CVE-2024-27000
    CVE-2024-27001 CVE-2024-27003 CVE-2024-27006 CVE-2024-27007 CVE-2024-27008 CVE-2024-27014 CVE-2024-27015 CVE-2024-27016
    CVE-2024-27018 CVE-2024-27019 CVE-2024-27021 CVE-2024-27394"""
WANTED = [
    *[(name, "linux", [UBUNTU_24]) for name in KERNEL.split()],
    # The vendor will not fix it.
    ("CVE-2016-2781", "coreutils", [UBUNTU_24]),
    ("CVE-2023-0286", "openssl", [DEBIAN_11, *UBUNTU_20]),
    ("CVE-2025-15467", "openssl", [UBUNTU_24, *UBUNTU_22, DEBIAN_12, DEBIAN_13, *RHEL_9]),
    ("CVE-2022-24834", "redis", UBUNTU_22),
    ("CVE-2024-7347", "nginx", RHEL_9),
    ("CVE-2024-28085", "util-linux", [DEBIAN_12]),
    ("CVE-2024-53104", "linux", [UBUNTU_24, DEBIAN_13]),
    ("CVE-2024-53104", "kernel", RHEL_9),
    ("ALAS2023-2023-181", "openssl", [AMAZON]),
]
ROWS = """SELECT affected.id, affected.vulnerability_id, affected.operating_system_id, affected.package_id, affected.blob_id,
        one.blob_id
    FROM {table} AS affected
    JOIN vulnerability_handles AS one ON one.id = affected.vulnerability_id
    JOIN packages AS package ON package.id = affected.package_id
    JOIN operating_systems AS system ON system.id = affected.operating_system_id
    WHERE one.name = ? AND package.name = ?
        AND (system.name, system.major_version, system.minor_version, system.channel) = (?, ?, ?, ?)"""

real = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
place = pathlib.Path(__file__).with_name("vulnerability.db")
place.unlink(missing_ok=True)
small = sqlite3.connect(place)
for (statement,) in real.execute("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%'"):
    small.execute(statement)


def copy(table, where="true", values=()):
    rows = real.execute(f"SELECT * FROM {table} WHERE {where}", values).fetchall()
    if rows:
        marks = ", ".join("?" * len(rows[0]))
        small.executemany(f"INSERT OR IGNORE INTO {table} VALUES ({marks})", rows)
    return rows


cves = set()
for name, package, releases in WANTED:
    cves.add(name)
    for release in releases:
        found = 0
        for table in ("affected_package_handles", "unaffected_package_handles"):
            for row in real.execute(ROWS.format(table=table), (name, package, *release)).fetchall():
                found += 1
                copy(table, "id = ?", (row[0],))
                copy("vulnerability_handles", "id = ?", (row[1],))
                copy("packages", "id = ?", (row[3],))
                for blob in (row[4], row[5]):
                    copy("blobs", "id = ?", (blob,))
                (value,) = real.execute("SELECT value FROM blobs WHERE id = ?", (row[4],)).fetchone()
                cves.update(json.loads(value).get("cves", []))
        copy("operating_systems", "(name, major_version, minor_version, channel) = (?, ?, ?, ?)", release)
        print(name, package, *release, "rows:", found)
for name in sorted(cves):
    # The CVE itself, for its CVSS score.
    for row in copy("vulnerability_handles", "name = ? AND provider_id = 'nvd'", (name,)):
        copy("blobs", "id = ?", (row[-1],))
    for row in copy("known_exploited_vulnerability_handles", "cve = ?", (name,)):
        copy("blobs", "id = ?", (row[-1],))
    copy("vulnerability_aliases", "name = ? OR alias = ?", (name, name))
for (provider,) in small.execute("SELECT DISTINCT provider_id FROM vulnerability_handles").fetchall():
    copy("providers", "id = ?", (provider,))
for table in ("db_metadata", "operating_system_specifier_overrides", "architecture_aliases", "package_specifier_overrides"):
    copy(table)
small.commit()
small.execute("VACUUM")
small.close()
print(place, place.stat().st_size, "bytes")
