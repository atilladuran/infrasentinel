# InfraSentinel

[English](README.md) | **Türkçe**

Üreticiden bağımsız, salt okunur Linux altyapı sağlık ve güvenlik denetim aracı. Python standart kütüphanesi kullanılır.

## Mimari

```mermaid
flowchart LR
 A["Linux / Profil"] --> B["Sistem / Güvenlik modülleri"] --> C["Kontroller / Eşikler"] --> D["Bulgular / Durum"] --> E["Terminal / İsteğe bağlı rapor"]
```

## Kurulum ve kullanım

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

Linux ve Python 3.10+ hedeflenir. systemctl, df, findmnt, lvs, ip, ss, timedatectl, sshd, ufw, firewall-cmd, nft, ps ve find isteğe bağlı araçlardır. Eksik komutlar veya yetkiler UNKNOWN bulgusu üretebilir.

## Profiller

| Profil | Modüller |
|---|---|
| default | system, storage, services, network |
| server | Altı modülün tamamı |
| security | security, network, certificates, services |

DNS, TLS ve SUID/SGID taramaları ilgili modül ve açıkça belirtilen --dns, --tls-host veya --scan-path seçeneklerini gerektirir. Dosya taraması find -xdev ve 10 saniyelik komut timeout kullanır. Yalnızca yetkili yolları tarayın. Otomatik düzeltme veya yapılandırma değişikliği yapılmaz.

## Güvenli çalışma (v1.1.0)

- Nice değeri 19 artırılır, sanal adres alanı 256 MiB ile sınırlanır.
- Kullanıcı bazlı çalışma kilidi ve sıralı modüller.
- Varsayılan denetim alarmı 120 saniye; --max-duration ile 1–600 saniye. En fazla 20 açık servis hedefi.
- Harici komut çıktısı okunurken 16.000 bayt ile sınırlandırılır. Limit veya timeout durumunda UNKNOWN üretilir ve çalışan alt süreç sonlandırılmaya çalışılır.
- Kalıcı uygulama logu yoktur. Varsayılan raporlama terminal üzerindedir.
- --output-dir ile özel erişimli TXT, CSV, JSON ve HTML raporları oluşturulur. Kullanıcı ve hedef başına 10 girdi sınırı vardır; eski raporları manuel taşıyın.
- Bloklanan kernel çağrıları süreyi aşabilir. Denetim alarmı bazı modüllerde yakalanabilir; kesin süre garantisi değildir.

## Bulgular ve sınırlamalar

INFO envanter bilgisidir; UNKNOWN belirsiz veya erişilemeyen sonucu, SKIPPED bilinçli olarak atlanan kontrolü ifade eder. Çıkış kodu 2 kritik bulgu olduğunu gösterir. Kod 0 sistemin güvenli olduğunu kanıtlamaz.

CPU kısa örneklemedir. Yerel disk kontrolleri df kullanır. SSH kontrolü sshd -T ile yapılır ve kullanıcıya özel Match bağlamını kapsamaz. Firewall ve süreç kontrolleri envanter niteliğindedir. TLS varsayılan güven deposunu kullanır. Büyük envanterler eksik olabilir. Araç zararlı yazılım tespit sistemi veya uyumluluk sertifikasyonu değildir. Raporlar hostname, IP, hesap ve servis bilgileri içerebilir.

## Testler

```bash
python3 -m compileall -q infrasentinel.py sentinel tests
python3 -m unittest discover -s tests -v
```

CI Python 3.10 ve 3.12 hedefler. Canlı dağıtım uyumluluğu ve test sonuçları doğrulanmalıdır. Lisans seçilmedi.

![Sentetik terminal ön izlemesi](docs/terminal-preview.svg)

Gerçek çalıştırma kaydı değildir.

## İlgili projeler

[ArchiveLens](https://github.com/atilladuran/archivelens) · [SyslogPulse](https://github.com/atilladuran/syslogpulse) · [SyslogRadar](https://github.com/atilladuran/syslogradar) · [IndexPulse](https://github.com/atilladuran/indexpulse)
