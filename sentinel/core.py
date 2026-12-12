from dataclasses import dataclass
import subprocess
import shutil

@dataclass
class Finding:
    module: str
    check: str
    status: str
    detail: str

def command(*args):
    if not shutil.which(args[0]):
        return None, 'Command unavailable: '+args[0]
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=10, errors='replace')
        return r.returncode, (r.stdout if r.returncode == 0 else r.stderr or r.stdout).strip()[:16000]
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, str(e)

def threshold(value, warning=80, critical=95):
    return 'CRITICAL' if value >= critical else 'WARNING' if value >= warning else 'PASS'

def inspect(module, name, *args):
    code, output = command(*args)
    return Finding(module, name, 'INFO' if code == 0 else 'UNKNOWN', output or 'No output')
