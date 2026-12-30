#!/usr/bin/env python3
# Makes the short package lists of this folder from the ones of the real repositories: python3 make.py <folder of the lists>
"""A line has the name, the architecture, the version, the source and its version. The lowest version comes first.

`=` stands for the name in the source, and for the version without its epoch in the source version."""
import collections
import pathlib
import re
import sys

SYSTEMS = {"ubuntu-24.04": "deb", "debian-13": "deb", "rocky-9.9": "rpm", "amzn-2023": "rpm"}
MOST_VERSIONS, MOST_KERNELS = 3, 8


def order(version):
    epoch, _, rest = version.rpartition(":")
    return int(epoch or 0), [(part.isdigit(), int(part) if part.isdigit() else part) for part in re.split(r"(\d+)", rest) if part]


def some(items, most):
    """The first one, the last one, and others with the same distance."""
    if len(items) <= most:
        return items
    return [items[round(place * (len(items) - 1) / (most - 1))] for place in range(most)]


def is_kernel(name, source):
    return source == "kernel" or re.match(r"linux-(image|modules)-\d", name)


for system, kind in SYSTEMS.items():
    versions, kernels = collections.defaultdict(set), collections.defaultdict(list)
    for file in pathlib.Path(sys.argv[1]).glob(f"{system}*.tsv"):
        if file.name not in (f"{system}.tsv", f"{system}.kernels.tsv"):
            continue
        for line in file.read_text().splitlines():
            name, architecture, version, source, rest = line.split("\t")[:5]
            if kind == "rpm":
                source, *source_version = source.removesuffix(".src.rpm").rsplit("-", 2)
                rest = "-".join(source_version)
            if is_kernel(name, source):
                kernels[version].append((name, architecture, version, source, rest))
            else:
                versions[name, architecture].add((version, source, rest))
    lines = [line for version in some(sorted(kernels, key=order), MOST_KERNELS) for line in sorted(set(kernels[version]))]
    for package, all_versions in sorted(versions.items()):
        for one in some(sorted(all_versions, key=lambda one: order(one[0])), MOST_VERSIONS):
            lines.append((*package, *one))
    with pathlib.Path(__file__).with_name(f"{system}.tsv").open("w") as file:
        for name, architecture, version, source, rest in lines:
            source = "=" if source == name else source
            rest = "=" if rest == version.split(":")[-1] else rest
            print(name, architecture, version, source, rest, sep="\t", file=file)
