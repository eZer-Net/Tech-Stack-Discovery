"""Syft adapter: argument shaping and result parsing."""

from pathlib import Path

from techfingerprint.services.analysis.analyzers.base import category


def prepare_args(exe: str, path: Path, output: Path) -> list[str]:
    return [exe, 'scan', f'dir:{path}', '-o', f'syft-json={output}']


def _locations(row, package_ids):
    locations = row.get('locations')
    if not isinstance(locations, list):
        return
    for location in locations:
        if not isinstance(location, dict):
            continue
        for field in ('path', 'accessPath', 'realPath'):
            value = location.get(field)
            if isinstance(value, str):
                yield from (part for part in Path(value).parts if part in package_ids)


def parse(data, package_ids: set[str], endpoint, emit) -> None:
    rows = data.get('artifacts') if isinstance(data, dict) else None
    for row in rows if isinstance(rows, list) else ():
        if not isinstance(row, dict) or not isinstance(row.get('name'), str):
            continue
        name = row['name']
        version = row.get('version')
        if not isinstance(version, str):
            version = None
        for aid in dict.fromkeys(_locations(row, package_ids)) or (None,):
            emit(endpoint, name, version, 'likely', 'Syft local package inventory', category(name, 'library'), aid)
