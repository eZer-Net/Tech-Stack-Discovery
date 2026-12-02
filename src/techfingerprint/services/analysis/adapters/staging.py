"""Local staging of eligible artifacts for external scanners."""
import shutil
from pathlib import Path
from urllib.parse import urlsplit

from techfingerprint.services.analysis.analyzers import PackageAnalyzer
from techfingerprint.shared.urls import is_dependency_content


def stage_artifacts(root: Path, items):
    """Copy eligible artifacts into ``js/`` and ``packages/`` staging folders.

    Returns (js_dir, pkg_dir, js_ids, packages_flag, package_ids): the id maps
    let each scanner's results be traced back to the originating artifacts.
    """
    js = root / 'js'
    pkg = root / 'packages'
    js.mkdir()
    pkg.mkdir()
    js_ids = {}
    packages = False
    package_ids = set()
    for a in items:
        if not a.complete or not 200 <= a.status < 300:
            continue
        if a.role == 'dependency' and not is_dependency_content(a.url, a.mime):
            continue
        if a.path.parent.name == 'javascript' or (a.path.parent.name == 'extracted-sources' and a.path.suffix in ('.js', '.mjs', '.cjs')):
            target = js / (a.id + a.path.suffix)
            shutil.copyfile(a.path, target)
            js_ids[target.name] = a.id
        if a.role == 'primary' and PackageAnalyzer().supports(a):
            target = pkg / a.id / Path(urlsplit(a.url).path).name
            target.parent.mkdir()
            shutil.copyfile(a.path, target)
            packages = True
            package_ids.add(a.id)
    return js, pkg, js_ids, packages, package_ids
