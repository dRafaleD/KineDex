# Changelog

Tüm önemli KineDex değişiklikleri bu dosyada belgelenir.

## [Unreleased]
### Added
- **Saf Rust PE IAT, Derleme Zamanı & PDB Ayrıştırıcısı:** `#![forbid(unsafe_code)]` altında Data Directory `[1]` Import Table (`PE32` / `PE32+` DLL & fonksiyon listesi), COFF `TimeDateStamp` ve CodeView `RSDS` PDB yolu çıkarımı (`kinedex-analyzer`), HTML ve `PE & Stringler` GUI görünümü
- **Birleşik Dex Suite Korelasyonu:** `SuiteCorrelation` ile AsphDex statik skoru/YARA + Banshee ağ IOC'leri + KineDex dinamik skorunu tek kararda birleştirme (`kinedex-report.json`, `report.html`, GUI Dashboard)
- **STIX 2.1 & Defanged IOC Dışa Aktarımı:** `export.rs` ve `kinedex export <run_dir> --format <stix|defanged|markdown>` (`stix-bundle.json`, otomatik `iocs-defanged.txt`, `summary.md`)
- **Gelişmiş Guest Agent Telemetrisi:** Bırakılan yürütülebilir/betik dosyalar (`.exe`, `.dll`, `.ps1`, `.bat`, `.vbs`, `.js`, `.scr`, `.msi`, `.cmd`) için otomatik SHA-256 + boyut kaydı ve `Winlogon` (`Userinit`, `Shell`) + `IFEO` (`Debugger`) kalıcılık izleme
- **Analist Power-User GUI Araçları:** `Ağ & IOC'ler` sekmesinde tek tıkla **STIX 2.1 Kaydet**, **Defanged IOC Kopyala** ve **Markdown Özeti Kopyala**; `VM & Ayarlar` sekmesinde MITRE Kural Yöneticisi (`rules/custom_rules.json` sıcak yenileme); `Tarama Geçmişi` sekmesinde iki analizi karşılaştırma (**Run Diff**)
- **Dex Ekosistemi Tek Tıkla Entegrasyonu:** `kinedex-ecosystem` içinde araç otomatik keşfi (AsphDex CLI, VespDex, Banshee), orkestratörde ve CLI'da (`--suite`) paralel ekosistem raporu üretimi (`behavior.json`, `banshee-iocs.json`, `asphdex-static.json`), GUI Başlangıç & Rapor panellerinde tek tıkla açma düğmeleri
- **Harici MITRE ATT&CK Kural Motoru:** `rules/default_rules.json` (20 gömülü/dıştan geçersiz kılınabilir Windows LOLBin, ransomware, persistence, credential access, evasion ve C2 kuralı)
- **Ağ Derinliği:** `kinedex-network` içinde Wireshark uyumlu `network.pcap` yazıcısı (`PcapWriter`) ve TLS `ClientHello` SNI çıkarımı (`extract_tls_sni`)
- **Gelişmiş Analist İş Akışı:** AsphDex `#050806`/`#28ff73` temalı etkileşimli `report.html` (SVG tehdit kadranı, process ağacı, IOC kopyalama ve olay türü filtreleme), kalıcı `%LOCALAPPDATA%\KineDex\config.json` ayarları ve toplu çoklu dosya kuyruğu (`VecDeque`)
- **Hyper-V Otomasyonu & Paketleme:** `scripts/setup-hyperv-sandbox.ps1` (`-DryRun` destekli) ve `rules/default_rules.json` + çalışma kilidi kontrolü içeren güncellenmiş `scripts/package-windows.ps1`
- GitHub Actions Windows CI iş akışı (`.github/workflows/ci.yml`), `ROADMAP.md`, `CHANGELOG.md` ve `SECURITY.md`
- Orkestratörde güvenli analiz iptali (`CancellationHandle`, `Orchestrator::run_cancellable`) ve GUI'de `İPTAL`/`CANCEL` düğmesi
- Modüler `kinedex-gui` mimarisi (`app.rs`, `i18n.rs`, `config.rs`, `panels/`), çok seviyeli tıklanabilir Process Ağacı ve üst barda `TR | EN` dil seçimi

### Fixed
- `generate_vespdex_behavior_report` içinde mevcut `behavior.json` dosyasının üzerine yazamama hatası önlendi
- `banshee.exe` keşfinde `behavior` alt komut yeteneği doğrulanarak eski release derlemesinin seçilmesi engellendi

## [0.1.0] - 2026-11-24
### Added
- 9 crate'lik Rust workspace mimarisi (`kinedex-protocol`, `kinedex-ecosystem`, `kinedex-analyzer`, `kinedex-vm`, `kinedex-network`, `kinedex-orchestrator`, `kinedex-guest-agent`, `kinedex-cli`, `kinedex-gui`)
- AsphDex uyumlu masaüstü GUI (`eframe` + `wgpu` DX12, 4 tema, maske logosu, gömülü `.ico`, 180° tehdit kadranı, canlı olay inceleyici, CSV dışa aktarma, tarama geçmişi)
- Saf Rust PE ön-analiz, ASCII/UTF-16LE string & şüpheli Win32 API tarayıcı, MITRE ATT&CK kural motoru ve tek dosya `report.html`
- VespDex v1 `capture.json` uyumluluğu ve otomatik `behavior.json` üretimi
- Windows taşınabilir paketleme betiği (`scripts/package-windows.ps1`)
