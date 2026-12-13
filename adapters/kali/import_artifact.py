"""Copy one local analysis input into the adapter's read-only artifact mount."""
from pathlib import Path
import re
import shutil
import sys

if len(sys.argv) != 2:
    raise SystemExit('Usage: python3 adapters/kali/import_artifact.py /path/to/file')
source = Path(sys.argv[1])
if source.is_symlink() or not source.is_file() or source.stat().st_size > 8 * 1024 * 1024:
    raise SystemExit('Use a regular file of at most 8 MiB; no symlinks.')
if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,95}', source.name):
    raise SystemExit('Rename the file using letters, numbers, dots, hyphens or underscores.')
folder = Path(__file__).resolve().parent / '.local' / 'artifacts'
if not folder.is_dir():
    raise SystemExit('Run configure.py first.')
dest = folder / source.name
if dest.exists():
    raise SystemExit('An artifact with that name already exists; choose a new name.')
with source.open('rb') as src, dest.open('xb') as out:
    shutil.copyfileobj(src, out)
dest.chmod(0o644)
print('Imported artifact: ' + source.name)
