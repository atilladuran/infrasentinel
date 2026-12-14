# InfraSentinel

**English** | [Türkçe](README.tr.md)

Vendor-neutral, read-only Linux infrastructure health and security auditor. Python standard library only.

## Architecture

```mermaid
flowchart LR
 A["Discovery<br/>Linux / Profile"] --> B["Collectors<br/>System / Security"] --> C["Audit Engine<br/>Checks / Thresholds"] --> D["Assessment<br/>Findings / Status"] --> E["Reports<br/>TXT / CSV / JSON / HTML"]
 classDef input fill:#1e3a5f,stroke:#60a5fa,color:#fff;
 classDef engine fill:#134e4a,stroke:#2dd4bf,color:#fff;
 classDef output fill:#433878,stroke:#a78bfa,color:#fff;
 class A,B input;
 class C,D engine;
 class E output;
```

## Terminal preview

![Illustrative terminal excerpt](docs/terminal-preview.svg)

Synthetic, abbreviated example; not captured execution.

## Quick start

```bash
git clone https://github.com/atilladuran/infrasentinel.git
cd infrasentinel
python3 infrasentinel.py
python3 infrasentinel.py --interactive
sudo python3 infrasentinel.py --profile server --service sshd
python3 infrasentinel.py --modules storage,network --disk-warning 80 --disk-critical 95
python3 infrasentinel.py --modules certificates --tls-host example.com
python3 infrasentinel.py --help
```

Python 3.10+ on Linux is targeted. Optional system tools include systemctl, df, findmnt, lvs, ip, ss, timedatectl, sshd, ufw, firewall-cmd, nft, ps and find. Missing commands or insufficient privileges produce UNKNOWN findings.

## Profiles

- default: system, storage, services, network.
- server: all six collectors.
- security: security, network, certificates, services.

DNS resolution, TLS connections and SUID/SGID scans require explicit --dns, --tls-host or --scan-path options and their corresponding module. Scan uses find -xdev and a ten-second command timeout. Only scan authorized paths. No remediation or configuration changes.

## Reports and interpretation

Terminal output by default. Explicit --output-dir enables private TXT, CSV, JSON and HTML exports. Reports may expose hostnames, network addresses, accounts and service configuration; review before sharing. INFO denotes inventory rather than a passed security policy. UNKNOWN means unavailable or inconclusive; SKIPPED means intentionally omitted. Exit 2 indicates a critical finding; exit 0 does not establish that the system is secure.

CPU is a short sample, local filesystem checks depend on df, SSH checks use sshd -T without per-user Match context, firewall and process checks are inventory only, and TLS checks use the default trust store. External command output is bounded to 16000 bytes during capture; exceeding the limit produces UNKNOWN. Command execution is limited to ten seconds. Large inventories may be incomplete. This is not a malware detector or compliance certification.

## Production safeguards (v1.1.0)

- CPU nice increased by 19; Linux address-space limit 256 MiB; per-user execution lock.
- Sequential collectors, default audit alarm 120 seconds (--max-duration 1–600), at most 20 explicit services.
- External command output is bounded during capture; timeout or output overflow triggers child cleanup.
- No persistent logs or default exports. Optional reports capped at ten entries per user and destination; move old reports manually.
- DNS, TLS and SUID scans remain opt-in. Blocking kernel calls can exceed deadlines; audit alarm is best effort and may be caught by a collector. UNKNOWN findings do not imply a successful audit.

## Testing

```bash
python3 -m compileall -q infrasentinel.py sentinel tests
python3 -m unittest discover -s tests -v
```

CI workflow targets Python 3.10 and 3.12. Live distribution compatibility and CI results are not yet verified. No license selected.

## Related projects

[ArchiveLens](https://github.com/atilladuran/archivelens) · [SyslogPulse](https://github.com/atilladuran/syslogpulse) · [SyslogRadar](https://github.com/atilladuran/syslogradar) · [IndexPulse](https://github.com/atilladuran/indexpulse)
