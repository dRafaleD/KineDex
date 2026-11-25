# Changelog

Tüm önemli KineDex değişiklikleri bu dosyada belgelenir.

## [0.5.0] - 2026-11-24
### Added
- **Saf Rust PE Export (EAT), Authenticode & Overlay Analizi:** Data Directory `[0]` Export DLL & fonksiyon listesi, Data Directory `[4]` Security/Authenticode sertifika kontrolü, PE overlay boyutu/entropisi (`KDX-STAT-005`: Yüksek Entropili PE Overlay) ve HTML / GUI `PE & Stringler` görünümleri
- **Otomatik YARA & Sigma Kural Üreteci:** `export.rs` ve CLI/GUI üzerinden geçerli `rule.yar` (`render_yara_rule`) ve Sigma YAML `sigma-rule.yml` (`render_sigma_rule`) dışa aktarımı
- **30 Kurallık MITRE ATT&CK Paketi:** `rules/default_rules.json` dosyasına 10 yeni yüksek sinyalli Windows kuralı (`KDX-DYN-020..029`: Winlogon, IFEO, Scheduled Tasks XML, WMIC ShadowCopy, staged downloads, dosya gizleme/ACL, SAM/SECURITY/NTDS, AMSI/ETW atlatma, yanal hareket, `hosts` manipülasyonu)
- **Tehdit Avı CLI Komutları:** Çoklu dosya/dizin taraması + `batch-summary.json` üreten `kinedex batch`, iki çalıştırmayı karşılaştıran `kinedex diff`, kural doğrulayan/listeleyen `kinedex rules --validate` ve `kinedex export --format <yara|sigma>`
- **GUI Güç Merkezi İyileştirmeleri:** `Bulgular & MITRE` sekmesinde tıklanabilir **MITRE ATT&CK Taktik Matrisi** ve şiddet filtresi; **VM Ekran Görüntüleri** için `Escape` / `◀`/`▶` destekli tam boy Lightbox modalı; `Tarama Geçmişi` arama kutusu ve risk seviyesi filtresi (`Yüksek` / `Orta` / `Temiz`)
- **Genişletilmiş Guest Agent Kalıcılık İzleme:** Startup klasörleri (`%APPDATA%`, `%ProgramData%`), `C:\Windows\System32\Tasks`, `C:\Windows\System32\drivers\etc` izleme ve bırakılan `.lnk`, `.hta`, `.wsf`, `.jse` dosyaları için SHA-256 özeti

## [0.4.0] - 2026-11-24
### Added
- **Gerçek Zamanlı Windows ETW Telemetrisi:** `kinedex-guest-agent` içinde `Kernel-Process`, `Kernel-File`, `Kernel-Registry`, `Kernel-Network` ve `DNS-Client` sağlayıcıları için canlı ETW oturumu + yönetici yetkisi olmayan ortamlarda güvenli geri düşüş (`etw_monitor.rs`)
- **VM Periyodik Ekran Görüntüsü Yakalama & Galeri:** GDI masaüstü yakalama, paylaşımlı RGB24 BMP kodlayıcı/çözücü (`kinedex-protocol`), `WireMessage::ScreenshotFrame`, `runs/<case_id>/screenshots/frame_NNN.bmp` kaydı, `DryRun` sentetik önizleme karesi ve HTML/GUI **VM Ekran Görüntüleri** galerisi
- **PE Import Hash (`import_hash`) & IAT Çapraz Denetimi:** Normalize `dll_stem.func` dizisinden SHA-256 Import Hash hesaplama, `KDX-STAT-003` kuralında IAT API çapraz denetimi, HTML/Dashboard gösterimi ve Run Diff'te `ImpHash` eşleşme kontrolü
- **Saf Rust PE IAT, Derleme Zamanı & PDB Ayrıştırıcısı:** `#![forbid(unsafe_code)]` altında Data Directory `[1]` Import Table (`PE32` / `PE32+` DLL & fonksiyon listesi), COFF `TimeDateStamp` ve CodeView `RSDS` PDB yolu çıkarımı (`kinedex-analyzer`), HTML ve `PE & Stringler` GUI görünümü
- **Birleşik Dex Suite Korelasyonu:** `SuiteCorrelation` ile AsphDex statik skoru/YARA + Banshee ağ IOC'leri + KineDex dinamik skorunu tek kararda birleştirme (`kinedex-report.json`, `report.html`, GUI Dashboard)
- **STIX 2.1 & Defanged IOC Dışa Aktarımı:** `export.rs` ve `kinedex export <run_dir> --format <stix|defanged|markdown>` (`stix-bundle.json`, otomatik `iocs-defanged.txt`, `summary.md`)
- **Gelişmiş Guest Agent Telemetrisi:** Bırakılan yürütülebilir/betik dosyalar (`.exe`, `.dll`, `.ps1`, `.bat`, `.vbs`, `.js`, `.scr`, `.msi`, `.cmd`) için otomatik SHA-256 + boyut kaydı ve `Winlogon` (`Userinit`, `Shell`) + `IFEO` (`Debugger`) kalıcılık izleme
- **Analist Power-User GUI Araçları & Ergonomi:** Sanallaştırılmış Zaman Çizelgesi (`[ETW]`/`[HOOK]`/`[AGENT]`/`[NET]`/`[SIM]` rozetleri), çoklu dosya sürükle-bırak kuyruğu (`KUYRUK` rozeti), kapatılabilir toast/hata kartları, Dashboard'da MITRE ATT&CK pill'leri + STIX/Defanged/Klasör hızlı düğmeleri, `Intake` VM Ön-Kontrol kartı, tam `TR | EN` aşama/karar yerelleştirmesi ve `Tarama Geçmişi` **Run Diff** + klasör kısayolu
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
