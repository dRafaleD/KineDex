<p align="center">
  <img src="assets/kinedex-banner.jpg" alt="KineDex — Dynamic Malware Analysis" width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-2024_Edition-000000?style=flat-square&logo=rust&logoColor=white" alt="Rust 2024">
  <img src="https://img.shields.io/badge/Platform-Windows_x64-0078D6?style=flat-square&logo=windows&logoColor=white" alt="Windows x64">
  <img src="https://img.shields.io/badge/Version-1.4.0-28ff73?style=flat-square" alt="Version 1.4.0">
  <img src="https://img.shields.io/badge/License-ISC-blue?style=flat-square" alt="License: ISC">
</p>

# KineDex

**KineDex**, Windows PE zararlı yazılımlarını izole sanal makineler (Hyper-V, QEMU, VirtualBox) içinde çalıştırarak gerçek zamanlı davranışsal telemetri, ağ yakalaması, karantina artifact toplaması ve MITRE ATT&CK tespiti üreten, Rust ile geliştirilmiş modüler bir dinamik zararlı yazılım analiz sandbox orkestratörüdür.

**Dex Ekosistemi** içindeki konumu:
- **AsphDex**: Statik PE/YARA analizi ve davranış raporu korelasyonu
- **KineDex**: İzole VM orkestrasyonu, canlı çalıştırma, ağ sinkhole, karantina toplama, tespit motoru & GUI/CLI
- **VespDex**: Toplanan v1 telemetri yakalamalarını (`capture.json`) zaman çizelgesi, process ağacı ve `asphdex-behavior-report` v1 çıktısına dönüştürme
- **Banshee**: DNS ve ağ olaylarından IOC (domain/IP) çıkarımı

---

## Workspace Mimarisi

```text
crates/
├── kinedex-protocol     # Host <-> Guest IPC çerçeveleri, olay şemaları, BMP kare, DroppedArtifact ve ConsoleOutput aktarımı
├── kinedex-ecosystem    # VespDex v1 Capture doğrulama ve Dex Ekosistemi (`AsphDex` / `Banshee`) köprüsü
├── kinedex-analyzer     # Modüler saf Rust (`pe.rs`, `report_html.rs`, `export.rs`, `rules.rs`) analizör, Delay-Load IAT `[13]`, ASLR/DEP/CFG & EP (`KDX-STAT-011`), 46 MITRE kuralı, temiz YARA/SARIF/SOC ihracı, filtreli HTML rapor
├── kinedex-vm           # VmBackend trait'i (Hyper-V, QEMU QMP, VirtualBox, DryRun), SandboxPreset profilleri ve VM ön-kontrol
├── kinedex-network      # İzole ağ politikası, PCAP, TLS JA3 (RFC 1321 MD5 `ja3_hash` + SNI), HTTP POST body, DNS A/AAAA/TXT sinkhole
├── kinedex-orchestrator # Analiz yaşam döngüsü, temiz run dir, non-blocking suite korelasyonu, SHA-256 karantina (`manifest.json`), `console-output.log` & iptal
├── kinedex-guest-agent  # Windows VM içinde ETW, Win32 Job, piped stdout/stderr akışı, betik/DLL yürütücü, LSA (`REG_MULTI_SZ`)/Services/AppInit/UAC/BYOVD izleme, ekran & artifact ajanı
├── kinedex-cli          # Tehdit avı ve otomasyon CLI (`triage <dosya|dizin> --min-risk --sarif`, `analyze`, `batch`, `search`, `diff`, `export --format sarif|all`, `rules`, `doctor --json`)
└── kinedex-gui          # Native DX12 masaüstü kontrol paneli (`eframe` + `wgpu`, TR/EN, 4 tema, Intake anlık triyaj, Delay-IAT & mitigasyon matrisi, SARIF 2.1, konsol günlüğü)
```

---

## Öne Çıkan Özellikler (`v1.4.0`)

- **PE Delay-Load IAT `[13]`, Temiz YARA Üreteci & HTML Şiddet/Köken Filtreleri (`kinedex-analyzer`):** Data Directory `[13]` gecikmeli yüklenen DLL ayrıştırıcısı (modern RVA ve eski VA geri düşüşü ile `delay_imports` → `KDX-STAT-003`/`006`/`011`), diskte boş ham boyutlu çalıştırılabilir bölüm kontrolü (`KDX-STAT-007`), sentetik tanı metinlerinden arındırılmış deterministik `render_yara_rule`, `tags`/`killChain` içeren genişletilmiş `StaticTriageSummary` ve `report.html` zaman çizelgesi için etkileşimli şiddet (`#kdx-sev-filters`) ile kaynak köken (`#kdx-origin-filters`) filtreleri.
- **46 MITRE ATT&CK Kuralı & Windows LSA (`REG_MULTI_SZ`) Kalıcılık İzleme:** `KDX-DYN-041` (`T1555` Tarayıcı/Kimlik kasası), `KDX-DYN-042` (`T1572` `chisel`/`ligolo`/`cloudflared` ağ tüneli), `KDX-DYN-043` (`T1218.007` `msiexec`/`InstallUtil`/`RegAsm`) ve `KDX-DYN-044` (`T1547.002` LSA paketi kalıcılığı) kuralları + `kinedex-guest-agent` içinde çift-null UTF-16LE `REG_MULTI_SZ` çözümlemesi ve `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` (`authentication`/`notification`/`security packages`) izleme.
- **Dizin & CI SARIF Triyaj (`kinedex triage`) + Anlık GUI Ön-Triyaj & Kapasite Diff'i:** `kinedex triage <dosya|dizin> --min-risk <N> --sarif <dosya> [--json]` ile VM başlatmadan tüm klasörü tarayıp eşiği geçen hedefleri tek **OASIS SARIF v2.1.0** dosyasında toplama; GUI **Intake** sekmesinde dosya seçilir seçilmez beliren statik ön-triyaj kartı, **PE & Stringler** altında `Delay-Load IAT` tablosu ve **Run Diff** üzerinde `New Capabilities in B` farkı.
- **Host-Güvenli Anlık Statik Triyaj (`kinedex triage` / `triage_sample`), PE Güvenlik Mitigasyonları & Enjeksiyon Tespiti (`KDX-STAT-011`):** VM başlatmadan milisaniyeler içinde salt-okunur `ASLR`/`DEP (NX)`/`CFG`/`NoSEH` (`PeSecurityMitigations`), Entry Point (`ep_section` / `ep_outside_code_section`) ve `RWX` section analizi; `VirtualAllocEx`+`WriteProcessMemory`+uzak/APC yürütme zinciri veya kod-dışı EP anomalisi (`KDX-STAT-011` — `T1055`) ve otomatik **Kapasite Matrisi** (`capabilities`).
- **OASIS SARIF v2.1.0 İhracı & 9'lu SOC Paketi (`--format sarif|all`):** DevSecOps ve GitHub Code Scanning uyumlu `sarif-report.json` (`render_sarif_report`) hem `report.html` hızlı indirme çubuğunda hem CLI `--format sarif` / `--format all` (9 dosya) hem GUI Dashboard & IOC panellerinde kullanıma hazır.
- **UAC / BYOVD Çekirdek Sürücüsü İzleme:** `KDX-DYN-037`..`040` kuralları ile `.sys` sürücü SHA-256/karantina özeti ve `ms-settings`/`mscfile` UAC registry izleme kancaları.

- **Canlı Guest Konsol Çıktısı (`Stdout` / `Stderr`) Akışı (`kinedex-protocol`, `kinedex-guest-agent`, `kinedex-orchestrator`):** Çalıştırılan örneğin standart çıktı ve hata akışları UTF-8 güvenli `ConsoleOutput` çerçeveleriyle sınırlandırılmış biçimde (`4 KiB` parça / `64 KiB` çalışma başı) Host'a akıtılır; `console-output.log` olarak diske yazılır, `kinedex-report.json` (`consolePreview`), `report.html` ve GUI **Rapor & Ekosistem** kartında görüntülenir.
- **Modüler Saf Rust Analizör (`pe.rs`, `report_html.rs`) & Sertleştirilmiş Güvenlik Kontrolleri (`#![forbid(unsafe_code)]`):** PE ikili ayrıştırıcı (`pe.rs`) ve self-contained HTML rapor motoru (`report_html.rs`) ayrı modüllere bölündü; Authenticode sertifika dizin okumasında taşma korumalı sınır doğrulaması (`cert_size >= 8` + `checked_add`), tekrar kullanılmayan tek kaynaklı `classify_mitre_tactic` eşlemesi ve temiz run klasörü (`prepare_clean_run_dir`) eklendi.
- **Etkileşimli HTML Rapor Arama & Köken Rozetleri (`report_html.rs`):** `#kdx-timeline-body` seçicisiyle olay türü filtresi + `#kdx-search` anlık metin arama kutusu ve her zaman çizelgesi satırında `[ETW]`/`[HOOK]`/`[AGENT]`/`[NET]`/`[SIM]` kaynak kökeni gösterimi.
- **Kripto Algoritma Sabiti (`KDX-STAT-010`), JA3 MD5 & Yapısal HTTP/Mutex/Pipe IOC Motoru:** Saf Rust (`#![forbid(unsafe_code)]`) altında AES Forward/Inverse S-Box, ChaCha20/Salsa20 (`expand 32-byte k`) ve SHA-256 sabit taraması (`detect_crypto_constants`); `kinedex-network` içinde standart 32 karakterli RFC 1321 MD5 TLS `ja3_hash` parmak izi hesaplama; `ExtractedIocs` altında ayrıştırılmış `httpRequests`, `ja3Hashes` ve `mutexesAndPipes` (`\\.\pipe\...`, `Global\`/`Local\`) çıkarımı + MISP (`ja3-fingerprint-md5`, `mutex`), HTML, Markdown ve GUI kartları.
- **38 MITRE ATT&CK Kuralı, Risk Skoru Şeffaflığı (`score_breakdown`) & Statik İmza Tarayıcısı (`KDX-STAT-009/010`):** `KDX-DYN-036` (Windows `Services\*\ImagePath` & `AppInit_DLLs` kalıcılığı) ve `KDX-NET-005` (şüpheli betik/C2 `User-Agent`) eklendi; Cobalt Strike/Mimikatz/Meterpreter/Fidye Notu statik imza tespiti (`.pdb` ve temiz ikililerde sıfır yanlış pozitif) ve HTML (`Risk Skoru Dağılımı`), Markdown ve GUI Dashboard puan dökümü.
- **Canlı Kural Yeniden Değerlendirme (`reevaluate_report`) & Toplu SOC İhracı (`--format all`):** `kinedex export <run_dir> --format all` ve GUI **"Tüm SOC Paketini Kaydet (9 Dosya)"** düğmesiyle 9 threat-intel/SARIF formatını tek komutla üretme; GUI **VM & Ayarlar** üzerinde VM'i yeniden başlatmadan yüklü vakada özel kuralları test etme (**Aktif Olaylarda Test Et**).
- **Analiz Profilleri (`SandboxPreset`), QEMU QMP Yaşam Döngüsü & Canlı VM Ön-Kontrolü:** `quick` (`15s`), `standard` (`45s`), `deep` (`120s`) ve `offline` (`10s`, ağ kapalı) profilleri; QEMU `-qmp` TCP yaşam döngüsü kapatma komutu (`qmp_capabilities` → `quit`); `kinedex doctor --backend ... [--json]` ve GUI **Intake** / **VM & Ayarlar** üzerinde canlı VM & snapshot ön-kontrolü (`verify_vm_prerequisites`).
- **Gerçek Zamanlı Windows ETW + Win32, Çok Formatlı Betik Sandbox & Genişletilmiş Kalıcılık İzleme:** `Kernel-Process`, `Kernel-File`, `Kernel-Registry`, `Kernel-Network`, `DNS-Client` ETW sağlayıcıları (admin olmayan ortamlarda zarif geri düşüş), `.exe`/`.dll` yanında `.ps1`, `.bat`, `.cmd`, `.vbs`, `.js`, `.hta` ve `.msi` örneklerini sanal makine içinde doğrudan çalıştırma, Startup/`System32\Tasks`/`hosts`/`Winlogon`/`IFEO`/`WOW6432Node`/`Active Setup`/`UserInitMprLogonScript` izleme ve bırakılan dosya SHA-256 özeti.
- **Karantinaya Alınan Artifact Toplama (`manifest.json`):** Guest VM içinde bırakılan şüpheli dosyalar boyut ve sayı sınırlarıyla (`MAX_ARTIFACT_BYTES = 2 MiB`, `MAX_ARTIFACTS_PER_RUN = 8`) Host'a aktarılır, SHA-256 doğrulamasından sonra çalıştırılamaz `.kinedex-quarantine` uzantısıyla `runs/<case_id>/artifacts/` altına kaydedilir.
- **VM Periyodik Ekran Görüntüleri & Lightbox + Kalıcı Analist Notları:** Guest masaüstü kareleri (`runs/<case_id>/screenshots/frame_NNN.bmp`), HTML/GUI galeri, tam boy Lightbox modalı ve vaka klasörüne kaydedilen kalıcı Markdown analist notları (`analyst-notes.md`).
- **Saf Rust PE, `.NET` CLR & Betik Derin Analizi (`#![forbid(unsafe_code)]`):** IAT/EAT tabloları, COFF `TimeDateStamp` & `Timestomp` anomalileri, Data Directory `[9]` TLS Directory & `[14]` `.NET CLR`, bilinen packer & `.NET` obfuscator imzaları (`KDX-STAT-007`, `KDX-STAT-008`), zararlı PowerShell/VBS/HTA betik tarayıcısı, `DanS..Rich` Rich Header (`rich_hash`), `RSDS` `.pdb` yolu, `VS_VERSION_INFO` (`PeVersionInfo`), Authenticode imza kontrolü, Overlay entropi (`KDX-STAT-005`), Anti-VM/Anti-Debug (`KDX-STAT-006`) ve normalize `Import Hash` (`KDX-STAT-003`).
- **Otomatik Base64 & PowerShell `-EncodedCommand` Çözücü:** Çalışma zamanı ve betik içi `-enc` / `-EncodedCommand` (UTF-16LE & ASCII) parametrelerini ve statik string Base64 yüklerini otomatik çözüp MITRE kurallarıyla tekrar eşleştirir.
- **Ağ Derinliği (`kinedex-network`):** Wireshark uyumlu `network.pcap`, DNS `A`/`AAAA`/`TXT` sinkhole yanıtları, TLS `ClientHello` **JA3** & SNI çıkarımı, HTTP `Host`/`User-Agent` & `POST` veri önizlemesi, **DGA** (`KDX-NET-002`), **C2 Beaconing** (`KDX-NET-003`) ve **DNS Tüneli / HTTP Veri Sızdırma** (`KDX-NET-004`) tespiti.
- **Davranışsal Etiketler, MITRE Kill-Chain & SOC Dışa Aktarımı:** Otomatik yetenek etiketleri (`ransomware`, `dropper`, `c2-network`, `exfiltration`, `persistence`, `obfuscation` vb.), MITRE Kill-Chain özeti, **ATT&CK Navigator v4.5** (`attack-layer.json`), **MISP Event JSON** (`misp-event.json`), **SOAR/SIEM IOC JSON** (`iocs.json`), **STIX 2.1**, **YARA**, **Sigma YAML**, Defanged IOC, Markdown ve `@media print` destekli etkileşimli `report.html`.
- **Tehdit Avı CLI & GUI Power-User Araçları:** `analyze --arg`, `batch`, `search`, `diff` (`tags`/`JA3`/`HTTP`/`Mutex` farkları dahil), `rules --validate`, `export`, `doctor --json` komutları; GUI'de köken (`[ETW]`/`[HOOK]`/`[AGENT]`/`[NET]`/`[SIM]`) filtreli Timeline, etkileşimli MITRE Taktik Matrisi, özel kural oluşturucu (`rules/custom_rules.json`), çoklu dosya kuyruğu, **Örnek Konsol Çıktısı** kartı ve zenginleştirilmiş **Run Diff** karşılaştırması.

---

## Hızlı Başlangıç

> **Güvenlik Notu:** Varsayılan backend `dry-run` olarak ayarlıdır. Hiçbir örnek dosya Host işletim sisteminde çalıştırılmaz. Gerçek zararlı yazılım analizi yalnızca izole edilmiş bir VM snapshot'ı üzerinde çalıştırılmalıdır.

```powershell
# Tüm workspace testlerini, Clippy denetimini ve release derlemesini çalıştır
cargo test --workspace; if ($LASTEXITCODE -eq 0) { cargo build --release --workspace }

# Ortam, hypervisor ve 46 gömülü MITRE kuralını doğrula (opsiyonel canlı VM ön-kontrolü ile)
.\target\release\kinedex.exe doctor --json --backend dry-run
.\target\release\kinedex.exe doctor --backend hyperv --vm kinedex-win11-sandbox --snapshot clean-base
.\target\release\kinedex.exe rules --validate

# VM başlatmadan anlık host-güvenli statik PE/mitigasyon/yetenek triyajı yap (dosya veya dizin + SARIF)
.\target\release\kinedex.exe triage .\target\test-samples\trigger_dropper_c2_sim.exe --json
.\target\release\kinedex.exe triage .\target\test-samples --min-risk 20 --sarif .\target\triage.sarif

# Tek bir örneği profil + özel argümanlarla dry-run simülasyonunda analiz et (--suite ile Dex Suite korelasyonu dahil)
.\target\release\kinedex.exe analyze .\Cargo.toml --profile standard --arg /silent --backend dry-run --suite --out .\runs

# Bir klasördeki tüm örnekleri hızlı profille toplu tara (batch-summary.json üretir)
.\target\release\kinedex.exe batch .\target\test-samples --profile quick --backend dry-run --suite --out .\runs

# Arşivlenmiş analizler arasında tehdit avı araması yap
.\target\release\kinedex.exe search .\runs --tag dropper --min-risk 50

# Tek komutta 9 SOC/SARIF formatını (STIX, Navigator, MISP, IOC JSON, SARIF 2.1, YARA, Sigma, Defanged, Markdown) dışa aktar
.\target\release\kinedex.exe export .\runs\<case_id> --format all

# İki analiz çıktısını karşılaştır (risk farkı, ImpHash, yeni kural ve IOC'ler)
.\target\release\kinedex.exe diff .\runs\<case_a> .\runs\<case_b>

# Hyper-V izole switch / snapshot hazırlığını önizle
powershell -ExecutionPolicy Bypass -File .\scripts\setup-hyperv-sandbox.ps1 -DryRun

# Masaüstü GUI'yi başlat
.\target\release\kinedex-gui.exe

# Taşınabilir Windows x64 release arşivi üret (target/dist/KineDex-1.4.0-windows-x64.zip)
powershell -ExecutionPolicy Bypass -File .\scripts\package-windows.ps1
```

---

## Ek Belgeler

- Mimari Tasarım & IPC Protokolü: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- İzole Hyper-V VM Kurulumu: [docs/VM_SETUP.md](docs/VM_SETUP.md)
- Yol Haritası & Sürüm Geçmişi: [ROADMAP.md](ROADMAP.md) · [CHANGELOG.md](CHANGELOG.md)
- Güvenlik Politikası: [SECURITY.md](SECURITY.md)

## Lisans

Bu proje **ISC License** kapsamında lisanslanmıştır. Ayrıntılar için [LICENSE](LICENSE) dosyasına bakın.  
`Copyright (c) 2026 Eren Erdoğan (dRafaleD)`
