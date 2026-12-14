import os
import platform
import stat
import time
import socket
import ssl
from pathlib import Path
from .core import Finding, command, threshold, inspect

def read_prefix(path, limit):
    with open(path,encoding='utf-8',errors='replace') as f:
        return f.read(limit)

def system(a):
    yield Finding('system','Platform','INFO',platform.platform())
    yield Finding('system','Hostname','INFO',socket.gethostname())
    yield Finding('system','Uptime seconds','INFO',Path('/proc/uptime').read_text().split()[0])
    yield Finding('system','Load average','INFO',str(os.getloadavg()))
    def cpu():
        v=list(map(int,Path('/proc/stat').read_text().splitlines()[0].split()[1:9]))
        return sum(v),v[3]+v[4]
    t,i=cpu();time.sleep(0.25);t2,i2=cpu()
    if t2>t:
        v=100*(1-(i2-i)/(t2-t))
        yield Finding('system','CPU sample',threshold(v),f'{v:.1f}%')
    m={k.split(':')[0]:int(k.split()[1]) for k in Path('/proc/meminfo').read_text().splitlines() if len(k.split())>=2}
    for label,total,free in [('Memory','MemTotal','MemAvailable'),('Swap','SwapTotal','SwapFree')]:
        if m.get(total,0)>0 and free in m:
            v=100*(1-m[free]/m[total])
            yield Finding('system',label,threshold(v),f'{v:.1f}%')
        else:
            yield Finding('system',label,'INFO','Not configured or unavailable')

def storage(a):
    for args in [('df','-P','-l','-x','tmpfs','-x','devtmpfs'),('df','-Pi','-l','-x','tmpfs','-x','devtmpfs')]:
        code,out=command(*args)
        label='Inodes' if '-Pi' in args else 'Disk'
        if code!=0:
            yield Finding('storage',label,'UNKNOWN',out);continue
        for line in out.splitlines()[1:]:
            fields=line.split(None,5)
            if len(fields)==6 and fields[4].endswith('%'):
                try: v=int(fields[4][:-1])
                except ValueError: continue
                yield Finding('storage',label+' '+fields[5],threshold(v,a.disk_warning,a.disk_critical),f'{v}%')
    yield inspect('storage','Mount inventory','findmnt','-rn','-o','TARGET,FSTYPE,SOURCE')
    yield inspect('storage','LVM inventory','lvs','--readonly','--noheadings','-o','lv_name,vg_name,lv_size')

def services(a):
    code,out=command('systemctl','--failed','--no-legend','--plain','--no-pager')
    yield Finding('services','Failed units','UNKNOWN' if code!=0 else 'WARNING' if out else 'PASS',out or 'No failed units reported')
    for name in a.service:
        code,out=command('systemctl','show',name,'--property=ActiveState,NRestarts,LoadState')
        status='UNKNOWN' if code!=0 or 'LoadState=loaded' not in out.splitlines() else 'PASS' if 'ActiveState=active' in out.splitlines() else 'CRITICAL'
        yield Finding('services',name,status,out)

def network(a):
    for label,args in [('Interfaces',('ip','-brief','address')),('Routes',('ip','route')),('Listeners',('ss','-lntu'))]:
        yield inspect('network',label,*args)
    try:
        yield Finding('network','Resolver configuration','INFO',read_prefix('/etc/resolv.conf',4096))
    except OSError as e:
        yield Finding('network','Resolver configuration','UNKNOWN',str(e))
    yield inspect('network','Time synchronization','timedatectl','show','-p','NTPSynchronized','-p','Timezone')
    if a.dns:
        yield inspect('network','DNS lookup','getent','ahosts',a.dns)
    else:
        yield Finding('network','DNS lookup','SKIPPED','No explicit target')

def security(a):
    code,out=command('sshd','-T')
    if code!=0:
        yield Finding('security','Effective SSH configuration','UNKNOWN',out)
    else:
        config=dict(line.split(None,1) for line in out.splitlines() if len(line.split(None,1))==2)
        for key in ('passwordauthentication','permitrootlogin'):
            value=config.get(key,'unknown')
            yield Finding('security',key,'UNKNOWN' if value=='unknown' else 'WARNING' if value=='yes' else 'INFO',value)
    for path in ('/etc/passwd','/etc/shadow','/etc/sudoers'):
        try:
            s=os.stat(path); mode=stat.S_IMODE(s.st_mode)
            bad=s.st_uid!=0 or bool(mode & 0o022) or (path.endswith('shadow') and bool(mode & 0o007))
            yield Finding('security',path,'WARNING' if bad else 'PASS',f'owner UID={s.st_uid}, mode={mode:04o}')
        except OSError as e:
            yield Finding('security',path,'UNKNOWN',str(e))
    accounts=read_prefix('/etc/passwd',1048576).splitlines()
    uid0=[r.split(':')[0] for r in accounts if len(r.split(':'))>=7 and r.split(':')[2]=='0']
    yield Finding('security','UID 0 accounts','WARNING' if len(uid0)>1 else 'INFO',', '.join(uid0))
    for name,args in [('UFW',('ufw','status')),('firewalld',('firewall-cmd','--state')),('nftables',('nft','list','tables'))]:
        yield inspect('security',name,*args)
    yield inspect('security','Process inventory','ps','-eo','pid,ppid,user,comm')
    if a.scan_path:
        root=Path(a.scan_path).resolve()
        code,out=command('find',str(root),'-xdev','-type','f','-perm','/6000','-print')
        yield Finding('security','SUID/SGID inventory','INFO' if code==0 else 'UNKNOWN',out)
    else:
        yield Finding('security','SUID/SGID inventory','SKIPPED','No explicit scan path')

def certificates(a):
    if not a.tls_host:
        yield Finding('certificates','TLS endpoint','SKIPPED','No explicit endpoint');return
    try:
        with socket.create_connection((a.tls_host,a.tls_port),timeout=5) as raw:
            with ssl.create_default_context().wrap_socket(raw,server_hostname=a.tls_host) as conn:
                expiry=ssl.cert_time_to_seconds(conn.getpeercert()['notAfter'])
        days=(expiry-time.time())/86400
        yield Finding('certificates','TLS expiry','WARNING' if days<30 else 'PASS',f'{days:.1f} days remaining')
    except ssl.SSLCertVerificationError as e:
        yield Finding('certificates','TLS verification','CRITICAL',str(e))
    except (OSError,ValueError) as e:
        yield Finding('certificates','TLS endpoint','UNKNOWN',str(e))

COLLECTORS={'system':system,'storage':storage,'services':services,'network':network,'security':security,'certificates':certificates}
