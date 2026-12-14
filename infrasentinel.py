#!/usr/bin/env python3
import argparse
import sys
import os
import stat
import fcntl
import resource
import signal
from pathlib import Path
from sentinel.collectors import COLLECTORS
from sentinel.core import Finding
from sentinel.reporting import export

def main():
    p=argparse.ArgumentParser(description='Read-only Linux infrastructure audit')
    p.add_argument('--profile',choices=['default','server','security'],default='default')
    p.add_argument('--modules')
    p.add_argument('--interactive',action='store_true')
    p.add_argument('--disk-warning',type=int,default=80)
    p.add_argument('--disk-critical',type=int,default=95)
    p.add_argument('--service',action='append',default=[])
    p.add_argument('--dns')
    p.add_argument('--tls-host')
    p.add_argument('--tls-port',type=int,default=443)
    p.add_argument('--scan-path')
    p.add_argument('--output-dir')
    p.add_argument('--version',action='version',version='1.1.0')
    p.add_argument('--max-duration',type=int,default=120)
    a=p.parse_args()
    if not 1<=a.max_duration<=600 or len(a.service)>20:
        p.error('Invalid duration or service count (maximum 20)')
    if a.interactive:
        a.modules=input('Modules (comma separated, blank for profile): ').strip() or a.modules
    if not 0<=a.disk_warning<a.disk_critical<=100 or not 1<=a.tls_port<=65535 or any(s.startswith('-') for s in a.service) or (a.dns and a.dns.startswith('-')):
        p.error('Invalid thresholds, port or target')
    profiles={'default':['system','storage','services','network'],'server':list(COLLECTORS),'security':['security','network','certificates','services']}
    names=a.modules.split(',') if a.modules else profiles[a.profile]
    if any(n not in COLLECTORS for n in names):
        p.error('Unknown module; choose '+','.join(COLLECTORS))
    if not sys.platform.startswith('linux'):
        p.error('Linux required')
    os.umask(0o077)
    os.nice(19)
    soft,hard=resource.getrlimit(resource.RLIMIT_AS)
    resource.setrlimit(resource.RLIMIT_AS,(min(x for x in (soft,hard,256*1024*1024) if x != resource.RLIM_INFINITY),hard))
    lockdir=Path('/tmp') / f'infrasentinel-lock-{os.getuid()}'
    lockdir.mkdir(mode=0o700,exist_ok=True)
    info=lockdir.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode & 0o077:
        raise OSError('Unsafe lock directory')
    lock=os.fdopen(os.open(lockdir/'audit.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600),'r+')
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
    def expired(signum,frame):
        raise TimeoutError('Audit deadline exceeded')
    signal.signal(signal.SIGALRM,expired)
    signal.alarm(a.max_duration)
    findings=[]
    for n in dict.fromkeys(names):
        try:
            findings.extend(COLLECTORS[n](a))
        except TimeoutError:
            findings.append(Finding(n,'Audit deadline','UNKNOWN','Partial audit: time budget exhausted'))
            break
        except (OSError,ValueError,KeyError) as e:
            findings.append(Finding(n,'Collector','UNKNOWN',str(e)))
    signal.alarm(0)
    out,text=export(findings,a.output_dir)
    print(text)
    if out is not None:
        print('Reports:',out)
    return 2 if any(f.status=='CRITICAL' for f in findings) else 0

if __name__=='__main__':
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
    except (OSError,MemoryError,EOFError) as exc:
        raise SystemExit(str(exc))
