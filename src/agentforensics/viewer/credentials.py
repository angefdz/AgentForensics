"""Explicit Mac-only credential loading; no shell evaluation or provider requests."""
import os
from pathlib import Path
import shlex
import stat


def load_gemini_key(env_file=None):
    """Read only GEMINI_API_KEY from the environment or an explicit bounded file.

    The environment takes precedence. Other entries are ignored, never executed.
    Returns a boolean only; the secret remains in the backend process environment.
    """
    if os.environ.get('GEMINI_API_KEY'):
        return True
    if env_file is None:
        return False
    path = Path(env_file)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > 65536:
        raise ValueError('Credential file must be a regular file of at most 64 KiB')
    entries = []
    for line in path.read_text(encoding='utf-8-sig').splitlines():
        entry = line.strip()
        if entry.startswith('export '):
            entry = entry[7:].lstrip()
        name, separator, value = entry.partition('=')
        if separator and name.strip() == 'GEMINI_API_KEY':
            try:
                parts = shlex.split(value, comments=True, posix=True)
            except ValueError:
                raise ValueError('Invalid GEMINI_API_KEY entry; value not displayed') from None
            if len(parts) != 1 or not parts[0]:
                raise ValueError('One nonempty GEMINI_API_KEY entry is required')
            entries.append(parts[0])
    if len(entries) != 1:
        raise ValueError('One nonempty GEMINI_API_KEY entry is required')
    os.environ['GEMINI_API_KEY'] = entries[0]
    return True
