"""Retire.js adapter: argument shaping and result parsing."""

from pathlib import Path

from techfingerprint.services.analysis.analyzers.base import category


def prepare_args(exe: str, path: Path, output: Path) -> list[str]:
    return [exe, '--verbose', '--path', str(path), '--outputformat', 'json', '--outputpath', str(output), '--exitwith', '0']


def parse(data, js_ids: dict[str, str], endpoint, emit) -> None:
    rows = data.get('data', []) if isinstance(data, dict) else data
    for row in rows if isinstance(rows, list) else ():
        if not isinstance(row, dict) or not isinstance(row.get('results'), list):
            continue
        aid = js_ids.get(Path(str(row.get('file', ''))).name)
        for item in row['results']:
            if not isinstance(item, dict) or not isinstance(item.get('component'), str):
                continue
            version = item.get('version')
            if version is not None and not isinstance(version, str):
                continue
            name = item['component']
            emit(endpoint, name, version, 'likely', 'Retire.js local library identification', category(name, 'library'), aid)
