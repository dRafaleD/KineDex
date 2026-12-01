<div align="center">

<img src="assets/kinedex-banner.jpg" alt="KineDex — Dinamik Zararlı Yazılım Analiz Sandbox Orkestratörü" width="100%">

# KineDex

### Rust ile geliştirilmiş modüler dinamik zararlı yazılım analiz sandbox orkestratörü ve izole telemetri motoru

**Güvenilmeyen PE, ELF, Mach-O, LNK ve betik örneklerini izole Hyper-V, QEMU veya VirtualBox sanal makineleri içinde güvenle çalıştırarak ETW/Win32 davranış telemetrisi, sinkhole PCAP/DNS/HTTP/TLS JA4 ağ kayıtları, karantina dosyaları ve MITRE ATT&CK tespitleri üretir — Host üzerinde örnek dosya asla çalıştırılmaz.**

[![Version](https://img.shields.io/badge/version-2.14.0-28ff73?style=flat-square)](Cargo.toml)
[![CI](https://github.com/dRafaleD/KineDex/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/dRafaleD/KineDex/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-2024_Edition-000000?style=flat-square&logo=rust&logoColor=white)](Cargo.toml)
[![Platform](https://img.shields.io/badge/platform-Windows_x64-0078D6?style=flat-square&logo=windows&logoColor=white)](#hızlı-başlangıç)
[![Analyzer Safety](https://img.shields.io/badge/analyzer-%23!%5Bforbid(unsafe_code)%5D-16a34a?style=flat-square)](crates/kinedex-analyzer/src/lib.rs)
[![MITRE Rules](https://img.shields.io/badge/MITRE_ATT%26CK-79_rules-f59e0b?style=flat-square)](rules/default_rules.json)
[![License: ISC](https://img.shields.io/badge/license-ISC-blue?style=flat-square)](LICENSE)

[Windows x64 İndir (v2.14.0)](https://github.com/dRafaleD/KineDex/releases/tag/v2.14.0) ·
[English](README.md) ·
[Mimari Tasarım](docs/ARCHITECTURE.md) ·
[İzole VM Kurulumu](docs/VM_SETUP.md) ·
[Güvenlik Politikası](SECURITY.md) ·
[Değişiklik Günlüğü](CHANGELOG.md) ·
[Yol Haritası](ROADMAP.md) ·
[Katkı Rehberi](CONTRIBUTING.md)

</div>

---

> [!WARNING]
> **Yalnızca izole laboratuvar kullanımı içindir.** KineDex gerçek örnek yürütmesini **yalnızca izole konuk sanal makinelerde** (`--backend hyperv|qemu|vbox`) veya güvenli çevrimdışı simülatöründe (`--backend dry-run`) gerçekleştirir. Güvenilmeyen örnekleri ya da `kinedex-agent.exe` ikilisini **asla** ana işletim sisteminizde çalıştırmayın.

> [!IMPORTANT]
> Üretilen bulgular, risk skorları, YARA/Sigma taslakları ve MITRE ATT&CK eşleşmeleri otomatik triyaj sinyalleridir — tek başına kesin hüküm yerine geçmez. Olay müdahalesi öncesi bulguları bağımsız olarak doğrulayın; dışa aktarılan PCAP ve `.kinedex-quarantine` dosyalarını potansiyel zararlı kanıt olarak ele alın.

---

## Genel Bakış

**KineDex**, Host güvenliğini koruyarak dinamik davranış analizi ve çevrimdışı dosya triyajı sunan 9 crate'li bağımsız bir Rust workspace projesidir:

- **Host Üzerinde Sıfır Çalıştırma:** Orkestratör ana makinede yalnızca örnek baytlarını ve SHA-256 özetini okur; örneği Host üzerinde asla çalıştırmaz.
- **İnternetsiz Yerel Ağ Sinkhole (`kinedex-network`):** DNS (`A`/`AAAA`/`TXT`/`HTTPS`), DoH, opsiyonel DoT (`:853`), HTTP/HTTP2 (`h2c`), WebSocket (`ws-upgrade:`) ve TLS (`ClientHello` **JA3** & **FoxIO JA4**, SNI, ALPN) trafiğini yerel dinleyicilerde karşılayıp çift yönlü `network.pcap` üretir.
- **Snapshot Kontrollü VM Arka Uçları (`kinedex-vm`):** **Hyper-V** (`Internal` switch zorunluluğu), **QEMU** (`restrict=on` + `guestfwd` + `-snapshot` geçici disk + QMP kapatma), **VirtualBox** (`hostonly`/`intnet` zorunluluğu) ve çevrimdışı **`DryRun`** modlarını destekler.
- **Bellek Güvenli Analizör (`kinedex-analyzer` — `#![forbid(unsafe_code)]`):** Derin statik PE/ELF/Mach-O/LNK ayrıştırma, RFC 4648 Base64 ve PowerShell `-EncodedCommand` çözümü, **79 yerleşik MITRE ATT&CK kuralı**, çok olaylı korelasyonlar (`KDX-DYN-062..080`, `KDX-NET-012..014`) ve **10 SOC/DevSecOps dışa aktarım formatı**.
- **Native Windows DX12 GUI & Tehdit Avı CLI:** Çift dilli (TR/EN), 4 temalı `eframe` + `wgpu` masaüstü arayüzü ve otomasyona uygun CLI (`triage`, `analyze`, `batch`, `replay`, `search`, `diff`, `rules`, `export`, `doctor`).

### Bağımsız Çalışma & İsteğe Bağlı Dex Ekosistemi Uyumu

KineDex **tamamen bağımsız** çalışır (`dry-run`, statik `triage`, çevrimdışı `replay` ve VM orkestrasyonu harici hiçbir Dex aracına ihtiyaç duymaz). İsteğe bağlı olarak paylaşılan **VespDex v1 Capture** sözleşmesi üzerinden kardeş araçlarla birlikte kullanılabilir:

- **KineDex** (bu repo): İzole VM orkestratörü, konuk ETW/Win32 ajanı, ağ sinkhole, karantina toplayıcı, `#![forbid(unsafe_code)]` analiz motoru ve GUI/CLI.
- **AsphDex**: İsteğe bağlı saf statik PE/ELF/Mach-O/YARA analiz istasyonu (`--behavior` korelasyonu).
- **VespDex**: İsteğe bağlı nötr Sysmon/v1 telemetri zaman çizelgesi & süreç ağacı analizörü (`vespdex --validate`).
- **Banshee**: İsteğe bağlı çevrimdışı adli inceleme & IOC çıkarım aracı (`behavior v1` ağ göstergeleri).

## Canlı Arayüz & Rapor Önizleme

<p align="center">
  <img src="assets/kinedex-gui.png" alt="KineDex DX12 masaüstü analiz arayüzü ve ekosistem durum göstergesi" width="49%">
  <img src="assets/kinedex-report-html.png" alt="KineDex bağımsız etkileşimli HTML raporu: risk göstergesi, kill-chain aşamaları ve PE/ETW dağılımı" width="49%">
</p>

---

## Workspace Mimarisi

| Crate | Sorumluluk |
| --- | --- |
| [`kinedex-protocol`](crates/kinedex-protocol/Cargo.toml) | Host ↔ Guest IPC çerçeveleri (`ExecuteSample`, `TelemetryBatch`, BMP `ScreenshotFrame`, sınırlı `DroppedArtifact`, tek-satır `ConsoleOutput`), `MAX_IPC_FRAME_BYTES = 16 MiB`. |
| [`kinedex-ecosystem`](crates/kinedex-ecosystem/Cargo.toml) | VespDex v1 doğrulama/özetleme (`schemaVersion = 1`) ve isteğe bağlı `AsphDex` / `Banshee` / `VespDex` CLI köprüleri. |
| [`kinedex-analyzer`](crates/kinedex-analyzer/Cargo.toml) | Saf Rust (`#![forbid(unsafe_code)]`) PE32/PE32+/ELF/Mach-O/LNK analizörü, Base64/deobfuscation çözücüsü, `79` JSON MITRE ATT&CK kuralı + korelasyon motoru ve 10 ihracat biçimi. |
| [`kinedex-vm`](crates/kinedex-vm/Cargo.toml) | `VmBackend` soyutlaması (`HyperVBackend`, `QemuBackend`, `VirtualBoxBackend`, `DryRunBackend`), `SandboxPreset` (`quick`, `standard`, `deep`, `offline`) ve ağ izolasyonu ön-kontrolleri. |
| [`kinedex-network`](crates/kinedex-network/Cargo.toml) | İzole ağ sinkhole dinleyicileri (DNS, DoH, DoT, HTTP/h2c/WS, NCSI öykünmesi, TLS JA3/JA4/ALPN/SNI, SOCKS4/5, SMTP, FTP, SSH, RDP, SMB), DNS exfil çözümü, `SweepTracker` ve PCAP yazıcısı. |
| [`kinedex-orchestrator`](crates/kinedex-orchestrator/Cargo.toml) | Çıktı dizini temizliği (`prepare_clean_run_dir`), snapshot geri dönüş yaşam döngüsü, `--smart-idle`, VM-siz `replay_capture_file`, karantina manifestosu (`MAX_ARTIFACT_BYTES = 2 MiB`, max 8 dosya) ve iptal yönetimi. |
| [`kinedex-guest-agent`](crates/kinedex-guest-agent/Cargo.toml) | `--i-am-inside-isolated-vm` kilidiyle çalışan konuk sensörü: Win32 Job izolasyonu, 8 ETW sağlayıcısı (`Kernel-Process`, `Kernel-File`, `Kernel-Registry`, `Kernel-Network`, `DNS-Client`, `AMSI`, `PowerShell 4103/4104`, `.NET Runtime`, `TaskScheduler`, `WMI-Activity`), `SocketTracker`, `ServiceTracker`, `NamedPipeTracker`, yem dizinler ve GDI ekran yakalama. |
| [`kinedex-cli`](crates/kinedex-cli/Cargo.toml) | Tehdit avı CLI (`triage`, `analyze`, `batch`, `replay`, `search`, `diff`, `rules`, `export`, `doctor`). |
| [`kinedex-gui`](crates/kinedex-gui/Cargo.toml) | Native Windows DX12 masaüstü arayüzü (`eframe` + `wgpu`, TR/EN arayüz, canlı telemetri, süreç ağacı, MITRE taktik matrisi, özel kural oluşturucu, diff görünümü). |

---

## Öne Çıkan Özellikler (`v2.14.0`)

- **79 MITRE ATT&CK JSON Kuralı + Çok Olaylı Korelasyonlar (`KDX-DYN-001..080`, `KDX-NET-001..014`, `KDX-STAT-001..013`):** Fidye patlaması + gölge kopya silme, BYOVD çekirdek sürücüsü bırakma, ETW `.NET Runtime` (`143`/`152`/`154`) bellek içi yükleme, TaskScheduler/WMI kalıcılığı, LSASS/SAM kimlik dökümü, LOLBin teknikleri, istatistiksel C2 beaconing (`jitter <= 35%`), DGA, DNS tünelleme (`dns-exfil:`), port taraması (`port-sweep:`), QUIC Initial ve açık metin kimlik sızdırma algılaması.
- **Derin İkili & Güvenlik Mitigasyonu Analizi (`#![forbid(unsafe_code)]`):**
  - **PE32/PE32+:** `IMAGEHLP` CheckSum, `ASLR`/`DEP`/`CFG`/`NoSEH`, kod dışı Entry Point, `RWX` bölümler, IAT/Delay-Load IAT `[13]`, EAT & forwarder'lar, TLS `[9]`, `.NET CLR` `[14]`, `DanS..Rich` (`rich_hash`), `RSDS` `.pdb`, `VS_VERSION_INFO`, taşma korumalı Authenticode imzacı çıkarımı, kimlik taklidi (`KDX-STAT-012`), overlay yük imzaları (`MZ`/`ZIP`/`MSCF`/`7z`/`RAR`/`GZip`), kripto sabitleri (AES/ChaCha20/SHA-256).
  - **ELF32/64 & Thin/Fat Mach-O:** `NX`, `PIE`, `RELRO`, `PT_INTERP`, `W+X PT_LOAD`, `UPX!`, `ALLOW_STACK_EXECUTION`, `LC_UUID` (`0x1b`), `LC_RPATH`, `LC_CODE_SIGNATURE` ve `Encrypted FairPlay` tespiti.
  - **Windows Kısayolları (`MS-SHLLINK`):** `.lnk` hedefi, gizli pencere bayrakları (`SW_HIDE`) ve dolgulu/gizlenmiş komut argümanları (`KDX-STAT-013`).
- **10 SOC & DevSecOps Dışa Aktarım Formatı (`--format all`):**
  - `sarif-report.json` (**OASIS SARIF v2.1.0**, toplu `batch --sarif` & `triage --sarif` dahil)
  - `stix-bundle.json` (**STIX 2.1**)
  - `attack-layer.json` (**MITRE ATT&CK Navigator v4.5**)
  - `misp-event.json` (**MISP Event JSON**)
  - `iocs.json` & `iocs.jsonl` (yapısal IOC'ler + bulgu, Non-PE & LNK hedefleri için NDJSON akışı)
  - `iocs-defanged.txt`, `rule.yar`, `sigma-rule.yml`, `summary.md` ve etkileşimli tek dosya `report.html`.

---

## Hızlı Başlangıç

> [!NOTE]
> Aşağıdaki komutların tamamı gerçek zararlı çalıştırmadan yerel Windows x64 ortamında çalışır (varsayılan backend `dry-run` modudur). `package-windows.ps1` ile üretilen taşınabilir `.zip` arşivi **imzasızdır (unsigned)**.

```powershell
# 1. Biçimlendirme, sıkı Clippy, workspace testleri ve release derlemesini doğrula
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace

# 2. Ortam tanılama ve 79 gömülü MITRE kuralını doğrula
.\target\release\kinedex.exe doctor --json --backend dry-run
.\target\release\kinedex.exe rules --validate
.\target\release\kinedex.exe rules --tactic persistence

# 3. VM başlatmadan host-güvenli statik triyaj (dosya veya klasör + opsiyonel SARIF)
.\target\release\kinedex.exe triage .\Cargo.toml --json
.\target\release\kinedex.exe triage .\path\to\samples --min-risk 20 --sarif .\target\triage.sarif

# 4. Çevrimdışı DryRun simülasyonu çalıştır ve 10 SOC formatının tamamını üret
.\target\release\kinedex.exe analyze .\Cargo.toml --profile standard --backend dry-run --out .\runs
.\target\release\kinedex.exe export .\runs\<case_id> --format all

# 5. Mevcut bir VespDex v1 capture.json dosyasını VM-siz yeniden analiz et ve karşılaştır
.\target\release\kinedex.exe replay .\runs\<case_id>\capture.json --json
.\target\release\kinedex.exe diff .\runs\<case_a> .\runs\<case_b>

# 6. Masaüstü uygulamasını başlat veya taşınabilir Windows x64 ZIP paketi üret
.\target\release\kinedex-gui.exe
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\package-windows.ps1
```

Gerçek izole Hyper-V veya QEMU VM analizi (`--backend hyperv|qemu|vbox`) için [docs/VM_SETUP.md](docs/VM_SETUP.md) rehberini izleyip şu ön-kontrolü çalıştırın:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\setup-hyperv-sandbox.ps1 -DryRun
.\target\release\kinedex.exe doctor --backend hyperv --vm kinedex-win11-sandbox --snapshot clean-base
```

---

## Güvenlik & Güven Sınırları

1. **Host Üzerinde Sıfır Çalıştırma:** `kinedex`, `kinedex-cli`, `kinedex-gui` ve `kinedex-analyzer` ana makinede dosyaları yalnızca salt-okunur inceler.
2. **Guest Ajan Güvenlik Kilidi:** `kinedex-agent.exe` yalnızca `--i-am-inside-isolated-vm` bayrağı açıkça verildiğinde çalışır.
3. **Zorunlu Ağ & Snapshot İzolasyonu:** Gerçek VM çalıştırmaları öncesinde temiz snapshot dönüşü ve izole ağ (`Internal` switch / `restrict=on` usernet / `hostonly`-`intnet`) doğrulanır.
4. **Karantina & Sınırlandırılmış IPC:** Bırakılan dosyalar Host'a çalıştırılamaz `.kinedex-quarantine` uzantısıyla (dosya başı maks `2 MiB`, koşu başı maks `8` dosya) aktarılır; IPC çerçeveleri `16 MiB` ile sınırlıdır.

Tam güven modeli ve güvenlik açığı bildirimi için [SECURITY.md](SECURITY.md) dosyasına bakın.

---

## Lisans

KineDex, **[ISC Lisansı](LICENSE)** kapsamında açık kaynaklıdır (`Copyright (c) 2026 Eren Erdoğan (dRafaleD)`).
