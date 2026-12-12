import csv
import html
import json
import os
import tempfile
from dataclasses import asdict
from pathlib import Path
from collections import Counter

def export(findings, directory=None):
    os.umask(0o077)
    out=Path(tempfile.mkdtemp(prefix='infrasentinel-',dir=directory))
    rows=[asdict(f) for f in findings]
    counts=dict(Counter(f.status for f in findings))
    text='INFRASENTINEL v1.0.0\n'+str(counts)+'\n'+'\n'.join(f'[{f.status}] {f.module} / {f.check}: {f.detail}' for f in findings)
    (out/'report.txt').write_text(text,encoding='utf-8')
    (out/'report.json').write_text(json.dumps({'summary':counts,'findings':rows},indent=2),encoding='utf-8')
    with (out/'report.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=['module','check','status','detail']);w.writeheader();w.writerows(rows)
    table=''.join('<tr>'+''.join('<td>'+html.escape(str(r[k]))+'</td>' for k in ('status','module','check','detail'))+'</tr>' for r in rows)
    (out/'report.html').write_text('<!doctype html><meta charset="utf-8"><title>InfraSentinel</title><style>body{background:#0d1117;color:#e6edf3;font:15px system-ui;padding:2rem}td,th{padding:10px;border-bottom:1px solid #30363d;text-align:left;white-space:pre-wrap;overflow-wrap:anywhere}table{width:100%}</style><h1>InfraSentinel</h1><p>'+html.escape(str(counts))+'</p><table><tr><th>Status</th><th>Module</th><th>Check</th><th>Detail</th></tr>'+table+'</table>',encoding='utf-8')
    return out,text
