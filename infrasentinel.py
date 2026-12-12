#!/usr/bin/env python3
import argparse
import sys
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
    a=p.parse_args()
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
    findings=[]
    for n in dict.fromkeys(names):
        try:
            findings.extend(COLLECTORS[n](a))
        except (OSError,ValueError,KeyError) as e:
            findings.append(Finding(n,'Collector','UNKNOWN',str(e)))
    out,text=export(findings,a.output_dir)
    print(text)
    print('Reports:',out)
    return 2 if any(f.status=='CRITICAL' for f in findings) else 0

if __name__=='__main__':
    raise SystemExit(main())
