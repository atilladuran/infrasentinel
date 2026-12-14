from dataclasses import dataclass
import subprocess
import shutil
import selectors
import os
import signal
import time

@dataclass
class Finding:
    module: str
    check: str
    status: str
    detail: str

def command(*args):
    if not shutil.which(args[0]):
        return None, 'Command unavailable: '+args[0]
    proc = None
    try:
        proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                start_new_session=True, env=dict(os.environ, LC_ALL='C'))
        deadline = time.monotonic() + 10
        data = bytearray()
        with selectors.DefaultSelector() as sel:
            sel.register(proc.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not sel.select(remaining):
                    return None, 'Command timeout'
                chunk = os.read(proc.stdout.fileno(), min(4096, 16001-len(data)))
                if not chunk:
                    break
                data.extend(chunk)
                if len(data) > 16000:
                    return None, 'Command output limit exceeded'
        return proc.wait(timeout=max(0.01,deadline-time.monotonic())), data.decode(errors='replace').strip()
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, str(e)
    finally:
        if proc is not None:
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait(timeout=2)
            proc.stdout.close()

def threshold(value, warning=80, critical=95):
    return 'CRITICAL' if value >= critical else 'WARNING' if value >= warning else 'PASS'

def inspect(module, name, *args):
    code, output = command(*args)
    return Finding(module, name, 'INFO' if code == 0 else 'UNKNOWN', output or 'No output')
