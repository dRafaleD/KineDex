<p align="center">
  <img src="assets/kinedex-banner.jpg" alt="KineDex — Dynamic Malware Analysis" width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-2024_Edition-000000?style=flat-square&logo=rust&logoColor=white" alt="Rust 2024">
  <img src="https://img.shields.io/badge/Platform-Windows_x64-0078D6?style=flat-square&logo=windows&logoColor=white" alt="Windows x64">
  <img src="https://img.shields.io/badge/Version-2.14.0-28ff73?style=flat-square" alt="Version 2.14.0">
  <img src="https://img.shields.io/badge/License-ISC-blue?style=flat-square" alt="License: ISC">
</p>

# KineDex

**KineDex**, Windows PE ve Non-PE (ELF/Mach-O/LNK/betik) örneklerini izole sanal makineler (Hyper-V, QEMU, VirtualBox) içinde çalıştırarak gerçek zamanlı davranışsal telemetri, ağ yakalaması, karantina artifact toplaması ve MITRE ATT&CK tespiti üreten, Rust ile geliştirilmiş modüler bir dinamik zararlı yazılım analiz sandbox orkestratörüdür.

**Dex Ekosistemi** içindeki konumu:
- **AsphDex**: Statik PE/YARA analizi ve davranış raporu korelasyonu
- **KineDex**: İzole VM orkestratörü, canlı çalıştırma, ağ sinkhole, karantina toplama, tespit motoru & GUI/CLI
- **VespDex**: Toplanan v1 telemetri yakalamalarını (`capture.json`) zaman çizelgesi, process ağacı ve `asphdex-behavior-report` v1 çıktısına dönüştürme
- **Banshee**: DNS ve ağ olaylarından IOC (domain/IP) çıkarımı

---

## Workspace Mimarisi

```text
crates/
├── kinedex-protocol     # Host <-> Guest IPC çerçeveleri, olay şemaları, BMP kare, DroppedArtifact ve ConsoleOutput aktarımı
├── kinedex-ecosystem    # VespDex v1 Capture doğrulama/özetleme (`--validate`, `VespDexBehaviorSummary`) ve Dex Ekosistemi (`AsphDex` / `Banshee`) köprüsü
├── kinedex-analyzer     # Modüler saf Rust (`lnk.rs`, `pe.rs`, `scoring.rs`, `ioc.rs`, `correlation.rs`, `report_html.rs`, `export.rs`, `rules.rs`) analizör, DynamicProfile, 79 JSON + korelasyon MITRE kuralı, 10 SOC/SARIF ihracı
├── kinedex-vm           # VmBackend trait'i (Hyper-V, QEMU `guestfwd`/-snapshot/QMP, VirtualBox, DryRun), SandboxPreset profilleri ve ağ izolasyonu ön-kontrolü
├── kinedex-network      # İzole VM Sinkhole (DNS/DoH/DoT :53/:80/:853, HTTP/h2c/WS/NCSI :80, TLS :443), PCAP, DNS exfil çözümü, Port Sweep, Cleartext Cred, TLS ALPN/JA3/JA4/SNI, SOCKS/RDP/SMB/SSH
├── kinedex-orchestrator # Analiz yaşam döngüsü, `--smart-idle`, VM-siz `replay`, otomatik VM Host IP sinkhole yönlendirmesi, karantina (`manifest.json`), `console-output.log` & iptal
├── kinedex-guest-agent  # Windows VM içinde ETW (Process/ProcessStop/ImageLoad/AMSI/PowerShell 4103 & 4104/File/Reg/Net/DNS), SocketTracker, ServiceTracker, NamedPipeTracker, Win32 Job, stdout/stderr
├── kinedex-cli          # Tehdit avı CLI (`triage`, `analyze --smart-idle`, `replay`, `batch --sarif`, `rules --tactic`, `--dns-listen`/`--sinkhole-ip`, `search`, `diff`, `export --format sarif|all`, `doctor --json`)
└── kinedex-gui          # Native DX12 masaüstü kontrol paneli (`eframe` + `wgpu`, TR/EN, 4 tema, `Smart Idle`, YARA/Sigma/SARIF önizleme modalı, AsphDex --behavior korelasyonu)
```

---

## Öne Çıkan Özellikler (`v2.14.0`)

- **Gelişmiş Korelasyon Motoru & .NET Runtime ETW (`v2.2.0` → `v2.14.0`):** `kinedex-guest-agent` içine eklenen `GUID_DOTNET_RUNTIME` (`143`/`152`/`154` → `dotnet-etw:`) + `TaskScheduler`/`WMI-Activity` ETW izleyicileri; **79 gömülü JSON + çok aşamalı korelasyon kuralları** (`KDX-DYN-073..080`: kalıcılık, Credential+Lateral, BYOVD, bellek içi .NET/AMSI+C2, ProcessStop+Gölge Kopya; `KDX-NET-012..014`: UDP QUIC Initial, veri arşivleme+exfil, çoklu C2/tünel korelasyonu).
- **Saf Rust Non-PE Başlık & Güvenlik Mitigasyon Analizi (`#![forbid(unsafe_code)]`):** ELF (`NX`, `RELRO`, `PT_INTERP`, `RWX PT_LOAD`, `UPX!`) ve Mach-O / Fat Mach-O (`PIE`, `ALLOW_STACK_EXECUTION`, `LC_UUID`, `LC_RPATH`, `LC_CODE_SIGNATURE`, `Encrypted FairPlay`) analizi, GUI/HTML/Markdown/JSONL raporlaması ve `diff` Non-PE / JA4 özeti.
- **10'lu SOC & SIEM Paketi (`--format all` & `--format iocs-jsonl`):** `stix-bundle.json`, `iocs-defanged.txt`, `summary.md`, `rule.yar`, `sigma-rule.yml`, `attack-layer.json`, `misp-event.json`, `iocs.json`, `iocs.jsonl` (NDJSON akışı — IOC, bulgu, Non-PE & LNK hedefleri dahil) ve `sarif-report.json`; ayrıca GUI ve HTML raporunda **Alt Ağaç (Subtree)** & **Protokol Dağılımı** filtreleri.

- **Modüler Saf Rust Analizör, İstatistiksel C2 Beaconing & 75 + 4 MITRE Kuralı (`kinedex-analyzer`, `rules`):** `#![forbid(unsafe_code)]` altında `scoring.rs`, `ioc.rs` ve `correlation.rs` alt modüllerine ayrılan motor; `ExtractedIocs::ja4_hashes`, `mean_interval_secs`/`jitter_pct <= 35%` istatistiksel `KDX-NET-003` C2 beacon algılaması ve `KDX-DYN-070..072`, `KDX-NET-011` dahil **75 gömülü JSON + 4 korelasyon kuralı** sunar.
- **FoxIO TLS JA4, DoT Sinkhole, HTTP/2 `h2c` & WebSocket (`kinedex-network`):** `sha2::Sha256` ile **FoxIO JA4** parmak izi, HTTP/2 ön söz (`http2-preface:`), `.xml`/`.ini` sentetik payload yanıtları, WebSocket `Upgrade` (`ws-upgrade:`) ve opsiyonel **DNS-over-TLS (`DoT`)** TCP dinleyicisi yakalanır.
- **ETW PowerShell 4103 Modül Günlüğü, `SocketTracker` & `ServiceTracker` (`kinedex-guest-agent`):** Konuk VM üzerinde `GUID_POWERSHELL` Event ID `4103` (`ps-module:`), `GetExtendedTcpTable` tabanlı aktif ağ soketi takibi (`raw-ip-socket:`) ve `Services` kayıt defteri izleme (`service-create:`) eklenmiştir.
- **VM-Siz Çevrimdışı `replay` & `--smart-idle` (`kinedex-orchestrator`, `kinedex-cli`, `kinedex-gui`):** Mevcut VespDex `capture.json` dosyaları `kinedex replay <capture.json> [--output <dir>] [--json]` ile VM başlatılmadan yeniden analiz edilebilir; `--smart-idle <SECS>` (ve GUI *Smart Idle* sürgüsü) dinamik oturum kapanışında ek gözlem penceresi sağlar.

- **ETW PowerShell `ScriptBlock` / `ProcessStop`, `NamedPipeTracker` & Ağ Exfil/Sweep Derinliği (`kinedex-guest-agent`, `kinedex-network`):** `GUID_POWERSHELL` (`4104` -> `ps-scriptblock:`) ve `ProcessStop` (`2`) ETW yakalamaları; temel sistem kanallarını dışlayan konuk VM **`NamedPipeTracker`** (`named-pipe: \\.\pipe\...`); DNS hex/base64url alt alan exfiltration çözümü (`dns-exfil:`), çoklu hedef **`SweepTracker`** (`port-sweep:`) ve açık metin HTTP/FTP/SMTP kimlik yakalama (`net-cred-exfil:`).
- **71 JSON + 4 Korelasyonlu MITRE Kuralı & Derin 4'lü Ekosistem Korelasyonu (`kinedex-analyzer`, `kinedex-ecosystem`, `kinedex-orchestrator`, `kinedex-cli`, `kinedex-gui`):** `KDX-DYN-066..069` (`ps-scriptblock:`, `named-pipe:`, ETW güvenlik süreci `process-stop:`, `ransomware-burst:` + gölge kopya silme korelasyonu) ve `KDX-NET-009..010` eklendi; `VespDex` (`--validate`, `VespDexBehaviorSummary`), `Banshee` (`behavior v1`) ve `AsphDex` (`--behavior` bağlı durum bilgisi) tüm rapor, HTML/Markdown çıktısı ve GUI/CLI özetlerine taşındı.
- **Dinamik Çalışma Profili (`DynamicProfile`), Çok Olaylı Korelasyon & 66 Gömülü MITRE Kuralı (`kinedex-analyzer`, `rules`):** Olay zaman damgaları ve `process_guid` soyundan oturum süresi, max bekleme boşluğu (`max_idle_gap_secs`), alt süreç sayısı/derinliği ve ETW/Agent/NetSink dağılımı çıkarılır; **Drop-and-Execute** (`KDX-DYN-062`), **Süreç Soyu Tırmanması** (`KDX-DYN-063`) ve **Uyku/Anti-Sandbox Probu** (`KDX-DYN-064`) otomatik eşlenir. Gömülü kural seti `SilentProcessExit`, `Command Processor AutoRun`, ETW `amsi-scan:`, kullanıcı dizini `image-load:`, `ransomware-burst:` ve HTTP Auth/Cookie/Proxy/RDP sabotajıyla **66 kurala** (`KDX-DYN-058..065`, `KDX-NET-008`) genişletilmiştir.
- **Genişletilmiş Guest Canary İzleme, AsphDex `yaraCoverage` Korelasyonu & Etkileşimli GUI (`kinedex-guest-agent`, `kinedex-ecosystem`, `kinedex-gui`):** `%ProgramData%`, `Desktop` & `Downloads` canary izleme ve gürültü sınırlı `ransomware-burst:` özeti; `AsphDex` `yaraCoverage`/`mitreTechniques` korelasyonu; tıklanabilir Dashboard Kill-Chain/MITRE filtreleri, Process Tree `P/F/R/N/D` olay rozetleri ve **Ağ Protokol Kırılım Çubuğu**.

- **DoH Sinkhole, NCSI Öykünmesi, HTTP Sızdırma Başlıkları & RDP/SMB/SSH Algılama (`kinedex-network`):** `GET/POST /dns-query` (`application/dns-json` & RFC 8484 `application/dns-message` + base64url `dns=`) DNS-over-HTTPS sorguları yakalanıp sentetik DNS cevabıyla karşılanır; `Authorization`/`Cookie`/`X-*` başlıkları telemetriye alınır; `/ncsi.txt`, `/connecttest.txt`, `/ip` (`ipify`) bağlantı doğrulama uçları öykünür; raw TCP motoru **SSH**, **RDP (`mstshash`)** ve **SMB1/2/3 Negotiate** paketlerini çözer.
- **ETW `ImageLoad` / `AMSI`, MS-SHLLINK (`.lnk`), PE CheckSum/Forwarders & 60 MITRE Kuralı (`kinedex-guest-agent`, `kinedex-analyzer`):** ETW oturumu artık `Kernel-Process ImageLoad` (`5`, temel OS DLL gürültüsü hariç) ve `AMSI` (`GUID_AMSI` `1101`) olaylarını yakalar; `.lnk`/`.reg`/`.inf` yürütme + `SilentProcessExit` & `Command Processor\AutoRun` kalıcılığı izlenir. Saf Rust `lnk.rs` ikili `.lnk` dosyalarının hedef/argüman/`SW_HIDE` yapısını çözerek `KDX-STAT-013` üretir; `pe.rs` `IMAGEHLP` `CheckSum` ve Export Forwarder'ları (`dll.func`) çıkarır; kural paketi **60 MITRE ATT&CK kuralına** ulaşır (`KDX-DYN-054..057`, `KDX-NET-007`).

- **QEMU İzole `guestfwd` / `-snapshot` Overlay & Hyper-V/VirtualBox Ağ İzolasyonu Ön-Kontrolü (`kinedex-vm`, `kinedex-orchestrator`):** QEMU `restrict=on` usernet ağı üzerinde konuk (`10.0.2.2`) ile Host arasındaki yalnızca Agent (`9440`), HTTP (`80`) ve TLS (`443`) portları otomatik `guestfwd` ile yönlendirilir; `--qemu-overlay` (ve GUI *QEMU Geçici Disk Overlay*) baz `.qcow2` diski korur. `kinedex doctor` Hyper-V VM'lerin `Internal` switch'te ve VirtualBox VM'lerin `hostonly`/`intnet` + hedeflenen snapshot'ta olduğunu doğrular.
- **Komut Gizleme Çözücüsü (`Deobfuscation`), Authenticode İmzacı Analizi & 55 MITRE Kuralı:** CMD caret (`^`), PowerShell backtick (`` ` ``) ve inline boş tırnak kaçışlarını normalize eden kural motoru, Hex (`0x`/`\xHH`) & ters stager çözücüsü, `WIN_CERTIFICATE` DER içinden `authenticode_signer` çıkarımı (sahte Microsoft `CompanyName` vs harici imza tutarsızlığı dahil) ve `MSBuild`/`CSC`, `Forfiles`/`Pcalua`/`Conhost`, `Auditpol`/USN, `WinRS`/`WMIC /node:`, `PowerShell profile.ps1`/`RunOnceEx` kapsayan **55 MITRE ATT&CK kuralı** (`KDX-DYN-049..053`) + Guest `.cpl` desteği.

- **Gerçek VM Ağ Sinkhole Yönlendirmesi, TLS ALPN/Alert & Raw C2 Protokol Zekâsı (`kinedex-network`, `kinedex-orchestrator`):** `HyperV`/`VirtualBox` gibi gerçek VM arka uçlarında `--listen 192.168.56.1:9440` üzerinden DNS (`:53`), HTTP (`:80`) ve TLS (`:443`) dinleyicileri + `sinkhole_ip` otomatik yapılandırılır (`--dns-listen`, `--http-listen`, `--tls-listen`, `--sinkhole-ip` ile özelleştirilebilir); TLS `ClientHello` **ALPN** çıkarımı (`h2`, `http/1.1`) + geçerli TLS `handshake_failure` uyarısı, **SOCKS4/SOCKS5** tam Connect hedefi (`socks5:connect`), **SMTP**, **FTP**, **IRC** ve ham ikili C2 payload (`bin:`) ayrıştırıcısı ile akıllı sentetik HTTP yanıtları PCAP'e çift yönlü yazılır.
- **İmzasız PE Kimlik Taklidi (`KDX-STAT-012`), Gömülü Overlay İmza & 50 MITRE ATT&CK Kuralı:** Authenticode imzasız ikililerin `Microsoft Corporation` / `svchost.exe`/`lsass.exe` gibi sistem dosyalarını taklit etmesini yakalayan `KDX-STAT-012` (`T1036.005`), overlay sonunda saklanan `Embedded PE (MZ)` / `ZIP` / `MSCF` / `7z` / `RAR` / `GZip` yük imzaları (`KDX-STAT-005`), dosya sonu kesik bölüm kontrolü (`truncated_sections`), `GzipStream`/XOR betik deobfuskasyonu, **50 MITRE ATT&CK kuralı** (`KDX-DYN-045` DCSync/Kerberoasting, `KDX-DYN-046` Ekran/Ses Toplama, `KDX-DYN-047` Defender Exclusion/WMI ShadowCopy, `KDX-DYN-048` COM CLSID / Print Monitor Kalıcılığı, `KDX-NET-006` SOCKS/Tor/SMTP tüneli) ve Guest Agent `HKCU\Software\Classes\CLSID\...\InprocServer32` + `Print\Monitors` izlemesi.
- **Birleşik `batch --sarif`, Taktik Filtreli `rules --tactic` & GUI YARA/Sigma/SARIF Önizleme Modalı:** `kinedex batch ... --sarif <dosya>` ile tüm dinamik batch koşularından tek **OASIS SARIF v2.1.0** çıktısı (`merge_sarif_reports`), `kinedex rules --tactic <taktik>` ile MITRE taktiğine göre listeleme; GUI üzerinde **Önizle: YARA / Sigma / SARIF** penceresi, Intake/PE panellerinde Masquerading/Overlay uyarıları ve `VM & Ayarlar` sekmesinde kalıcı `Host Listen` & `Sinkhole IP` alanları.
- **PE Delay-Load IAT `[13]`, Temiz YARA Üreteci & HTML Şiddet/Köken Filtreleri (`kinedex-analyzer`):** Data Directory `[13]` gecikmeli yüklenen DLL ayrıştırıcısı (modern RVA ve eski VA geri düşüşü ile `delay_imports` → `KDX-STAT-003`/`006`/`011`), diskte boş ham boyutlu çalıştırılabilir bölüm kontrolü (`KDX-STAT-007`), sentetik tanı metinlerinden arındırılmış deterministik `render_yara_rule`, `tags`/`killChain` içeren genişletilmiş `StaticTriageSummary` ve `report.html` zaman çizelgesi için etkileşimli şiddet (`#kdx-sev-filters`) ile kaynak köken (`#kdx-origin-filters`) filtreleri.
- **Windows LSA (`REG_MULTI_SZ`) Kalıcılık İzleme & Dizin SARIF Triyaj:** `kinedex-guest-agent` içinde çift-null UTF-16LE `REG_MULTI_SZ` çözümlemesiyle `Control\Lsa` paket izleme + `kinedex triage <dosya|dizin> --min-risk <N> --sarif <dosya> [--json]` ile VM başlatmadan tüm klasörü tarayıp tek SARIF üretme ve **Run Diff** üzerinde `New Capabilities in B` farkı.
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

# Ortam, hypervisor ve gömülü MITRE kurallarını doğrula (opsiyonel canlı VM ön-kontrolü ve taktik filtresi ile)
.\target\release\kinedex.exe doctor --json --backend dry-run
.\target\release\kinedex.exe doctor --backend hyperv --vm kinedex-win11-sandbox --snapshot clean-base
.\target\release\kinedex.exe rules --validate
.\target\release\kinedex.exe rules --tactic persistence

# VM başlatmadan anlık host-güvenli statik PE/mitigasyon/yetenek triyajı yap (dosya veya dizin + SARIF)
.\target\release\kinedex.exe triage .\target\test-samples\trigger_dropper_c2_sim.exe --json
.\target\release\kinedex.exe triage .\target\test-samples --min-risk 20 --sarif .\target\triage.sarif

# Tek bir örneği profil + özel argümanlarla dry-run simülasyonunda analiz et (--suite ile Dex Suite korelasyonu dahil)
.\target\release\kinedex.exe analyze .\Cargo.toml --profile standard --arg /silent --backend dry-run --suite --out .\runs

# Bir klasördeki tüm örnekleri hızlı profille toplu tara ve birleşik SARIF 2.1.0 üret
.\target\release\kinedex.exe batch .\target\test-samples --profile quick --backend dry-run --suite --out .\runs --sarif .\target\batch.sarif

# Arşivlenmiş analizler arasında tehdit avı araması yap
.\target\release\kinedex.exe search .\runs --tag dropper --min-risk 50

# Tek komutta 10 SOC/DevSecOps formatını (STIX, Navigator, MISP, IOC JSON, IOCs JSONL, SARIF 2.1, YARA, Sigma, Defanged, Markdown) dışa aktar
.\target\release\kinedex.exe export .\runs\<case_id> --format all

# İki analiz çıktısını karşılaştır (risk farkı, ImpHash, yeni kural ve IOC'ler)
.\target\release\kinedex.exe diff .\runs\<case_a> .\runs\<case_b>

# Hyper-V izole switch / snapshot hazırlığını önizle
powershell -ExecutionPolicy Bypass -File .\scripts\setup-hyperv-sandbox.ps1 -DryRun

# Masaüstü GUI'yi başlat
.\target\release\kinedex-gui.exe

# Mevcut bir capture.json dosyasını VM başlatmadan yeniden analiz et (offline replay)
.\target\release\kinedex.exe replay .\runs\<case_id>\capture.json --json

# Taşınabilir Windows x64 release arşivi üret (target/dist/KineDex-2.14.0-windows-x64.zip)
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
