# KineDex Yol Haritası (Roadmap)

KineDex, **Dex Ekosistemi** (AsphDex · KineDex · VespDex · Banshee) içinde dinamik zararlı yazılım analizi ve izole VM orkestrasyonu katmanını üstlenir.

## v0.1.0 (Tamamlandı)
- 9 crate'lik modüler Rust workspace (`protocol`, `ecosystem`, `analyzer`, `vm`, `network`, `orchestrator`, `guest-agent`, `cli`, `gui`)
- VespDex v1 `capture.json` üretimi, 4 MiB şema doğrulaması ve otomatik `behavior.json` entegrasyonu
- AsphDex temalı DX12 `eframe` masaüstü GUI (4 tema, maske logosu, gömülü `.ico`, 180° tehdit kadranı, olay inceleyici, CSV dışa aktarma, tarama geçmişi)
- Host-side UDP DNS + TCP/HTTP sinkhole ve Win32 Job Object + süreç/dizin/registry izleyici

## Sprint 1 — Düzenleme, İptal ve Dex Ekosistemi (`v0.2.0`)
- [x] GitHub Actions CI, `ROADMAP.md`, `CHANGELOG.md`, `SECURITY.md`
- [x] Orkestratörde güvenli analiz iptali (`CancellationHandle` → VM durdur & snapshot geri yükle)
- [x] `kinedex-gui` modüler `panels/` refaktörü, çok seviyeli tıklanabilir Process Ağacı ve `TR | EN` dil geçişi
- [x] Tek tıkla **Dex Ekosistemi** entegrasyonu: VespDex (`behavior.json` + GUI), Banshee (`banshee-iocs.json`), AsphDex (`asphdex-static.json`) & CLI `--suite`

## Sprint 2 — Tespit Motoru, Ağ Derinliği ve Analist İş Akışı (`v0.3.0`)
- [x] Harici JSON kural motoru (`rules/default_rules.json`) + 20 Windows LOLBin / ransomware / persistence / C2 kuralı
- [x] TLS `ClientHello` SNI çıkarımı ve Wireshark uyumlu `.pcap` kaydı (`runs/<case_id>/network.pcap`)
- [x] Gelişmiş görsel `report.html` (AsphDex teması, SVG 180° kadran, process ağacı, IOC kopyalama, olay filtresi)
- [x] Kalıcı GUI yapılandırması (`%LOCALAPPDATA%\KineDex\config.json`) ve toplu çoklu dosya kuyruğu (`VecDeque`)

## Sprint 3 — Derin PE, STIX 2.1, Birleşik Korelasyon ve Operasyon (`v0.4.0`)
- [x] `scripts/setup-hyperv-sandbox.ps1` ile otomatik Hyper-V izole `Internal` switch (`KineDex-Isolated`), host-only IP ve snapshot doğrulama (`-DryRun` destekli)
- [x] Saf Rust PE IAT (DLL + fonksiyonlar), COFF `TimeDateStamp` ve `RSDS` `.pdb` yolu ayrıştırıcısı + `PE & Stringler` GUI görünümü
- [x] Birleşik Dex Suite korelasyon skoru (`AsphDex` + `Banshee` + `KineDex`), `STIX 2.1` (`stix-bundle.json`), `Defanged IOC` (`iocs-defanged.txt`) ve `Markdown` dışa aktarımı (`kinedex export`)
- [x] `kinedex-guest-agent`: bırakılan yürütülebilir/betik dosyalar için otomatik SHA-256 özeti + `HKLM\...\Winlogon` & `IFEO` kalıcılık izleme
- [x] `kinedex-gui`: tek tıkla STIX/Defang/Markdown IOC eylemleri, MITRE Kural Yöneticisi (`rules/custom_rules.json`), Dashboard MITRE ATT&CK pill'leri + hızlı eylemler ve Tarama Geçmişi **Run Diff** karşılaştırması
- [x] PE Import Hash (`import_hash`) + `KDX-STAT-003` IAT çapraz denetimi ve sanallaştırılmış Zaman Çizelgesi (`[ETW]`/`[AGENT]`/`[NET]`/`[SIM]` kaynak rozetleri)
- [x] Gerçek zamanlı Windows ETW (`Kernel-Process`, `Kernel-File`, `Kernel-Registry`, `Kernel-Network`, `DNS-Client`) ve yönetici olmayan ortamlar için zarif geri düşüş
- [x] VM içi periyodik ekran görüntüsü yakalama (`runs/<case_id>/screenshots/frame_NNN.bmp`), HTML ve GUI ekran görüntüsü galerisi

## Sprint 4 — Derin PE, YARA/Sigma, Tehdit Avı CLI & GUI Analiz Merkezi (`v0.5.0`)
- [x] Saf Rust PE Export Tablosu (EAT), Authenticode imza tespiti, Overlay entropi hesabı (`KDX-STAT-005`) + HTML ve GUI görünümü
- [x] Otomatik YARA (`rule.yar`) ve Sigma YAML (`sigma-rule.yml`) kural üreteci (`export --format yara|sigma` + GUI kopyala/kaydet)
- [x] 30 kurallık MITRE ATT&CK paketi (`KDX-DYN-020..029`: Winlogon, IFEO, Scheduled Tasks XML, WMIC ShadowCopy, AMSI/ETW atlatma, SAM/NTDS, Yanal Hareket, hosts)
- [x] Tehdit avı CLI alt komutları: `kinedex batch`, `kinedex diff`, `kinedex rules --validate`
- [x] `kinedex-gui`: etkileşimli MITRE ATT&CK Taktik Matrisi, ekran görüntüsü Lightbox modalı ve Tarama Geçmişi arama/karar filtresi
- [x] `kinedex-guest-agent`: Startup klasörleri, `System32\Tasks` ve `drivers\etc\hosts` izleme + `.lnk`/`.hta`/`.wsf`/`.jse` SHA-256 özeti

## Sprint 5 — Ağ Derinliği, Rich Header, Anti-VM & Kural Oluşturucu (`v0.6.0`)
- [x] `kinedex-network`: TLS `ClientHello` **JA3** parmak izi (`parse_tls_client_hello`) & **HTTP** istek ayrıştırıcısı (`parse_http_request`: metot, yol, `Host`, `User-Agent`)
- [x] DGA alan adı entropi sezgisi (`KDX-NET-002` — `T1568.002`) ve tekrarlayan C2 Beaconing tespiti (`KDX-NET-003` — `T1071`)
- [x] Saf Rust **PE Rich Header** ayrıştırıcısı (`DanS..Rich` XOR çözümü + SHA-256 `rich_hash`), Anti-VM/Anti-Debug statik kuralı (`KDX-STAT-006`) ve tek-dosya HTML hızlı indirme düğmeleri
- [x] CLI `--arg` ve GUI **Intake** özel argüman girişi + GUI **VM & Ayarlar** etkileşimli özel MITRE kural oluşturucu (`rules/custom_rules.json`) + **PE Rich Header** tablosu

## Sprint 6 — Base64/PowerShell Çözücü, Karantina Artifact Toplama, PE Anomalileri & Analist Notları (`v0.7.0`)
- [x] Saf Rust PE **TLS Callback** (`Data Directory [9]`), bilinen **Packer Section** (`.upx`, `.aspack`, `.vmp`, `.themida`, vb.) ve **Timestomp** anomalisi tespiti (`KDX-STAT-007`) + GUI `PE & Stringler` uyarıları
- [x] Bağımlılıksız Base64 + PowerShell `-EncodedCommand` (UTF-16LE / ASCII) otomatik dekoderi (`decode_base64`, `decode_encoded_commands`, `StaticIndicators.decoded_payloads`, `AnalysisReport.decoded_commands`) + HTML & GUI **Çözülen Komutlar** kartı
- [x] Sınırlandırılmış karantina dosya aktarımı (`WireMessage::DroppedArtifact`, maks. 2 MiB / 8 dosya), SHA-256 doğrulamalı `artifacts/*.kinedex-quarantine` + `artifacts/manifest.json` ve kuru çalıştırma (`DryRun`) simülasyon örneği
- [x] `kinedex-gui` **Rapor & Ekosistem** sekmesinde **Karantinaya Alınan Bırakılan Dosyalar** kartı (SHA-256 kopyala + karantina klasörü aç) ve vaka başına kalıcı **Analist Notları** (`analyst-notes.md`)

## Sprint 7 — Banner/README, PE Version Info, Davranışsal Etiketler, Kill-Chain, Navigator/MISP & Tehdit Avı CLI (`v0.8.0`)
- [x] Kök dizinde KineDex banner görseli (`assets/kinedex-banner.jpg`), güncellenmiş `README.md` ve `ISC License` dokümantasyonu (depo **private** tutulur)
- [x] `#![forbid(unsafe_code)]` altında PE `VS_VERSION_INFO` (`PeVersionInfo`: `CompanyName`, `OriginalFilename`, `FileDescription`, `ProductName`, `FileVersion`) ayrıştırıcısı + GUI **PE Sürüm Bilgisi** kartı
- [x] Otomatik davranışsal yetenek etiketleri (`AnalysisReport.tags`), **MITRE ATT&CK Kill-Chain** özeti (`AnalysisReport.kill_chain`) + `report.html` & GUI **Dashboard** görünümleri
- [x] **MITRE ATT&CK Navigator v4.5** (`attack-layer.json`), **MISP Event JSON** (`misp-event.json`) dışa aktarımları, HTML hızlı indirme düğmeleri ve arşivlerde arama yapan **`kinedex search`** tehdit avı komutu + GUI etiket filtresi

## Sprint 8 — Çok Formatlı Betik Sandbox, DNS AAAA/TXT & HTTP Exfil Sinkhole, `.NET`/Betik Analizi & JSON IOC Feed (`v0.9.0`)
- [x] `kinedex-network`: DNS `QTYPE` (`A`, `AAAA`, `TXT`, `HTTPS`) yanıtlayıcı + `HttpRequestInfo.body_preview` ile HTTP `POST` exfiltration içeriği yakalama
- [x] `kinedex-guest-agent`: `.ps1`, `.bat`/`.cmd`, `.vbs`/`.js`/`.jse`/`.wsf`, `.hta`, `.msi`, `.dll` ve `.exe` örnekleri için güvenli VM içi başlatıcı (`build_guest_sample_command`)
- [x] `kinedex-analyzer`: `.NET CLR` (`Data Directory [14]`) + obfuscator & zararlı betik statik analizi (`KDX-STAT-008`), DNS tüneli / HTTP veri sızdırma sezgisi (`KDX-NET-004`), `@media print` rapor stili ve **`iocs.json`** SOAR/SIEM IOC beslemesi (`render_iocs_json`)
- [x] CLI `--format iocs` + etiket/`killChainStages` içeren `batch-summary.json`; GUI Timeline köken (`[ETW]`/`[HOOK]`/`[AGENT]`/`[NET]`/`[SIM]`) filtresi, `.NET CLR` rozeti ve Dashboard/IOC JSON düğmeleri

## v1.0.0 — Sandbox Olgu Olgunluğu, Statik İmza Tarayıcısı, 36 MITRE Kuralı & Risk Skoru Şeffaflığı (Tamamlandı)
- [x] `kinedex-vm`: `SandboxPreset` analiz profilleri (`QuickTriage`, `Standard`, `DeepAnalysis`, `OfflineStatic`), QEMU QMP TCP yaşam döngüsü kapatma (`-qmp`, `qmp_capabilities` → `quit`) ve canlı VM/snapshot ön-kontrolü (`verify_vm_prerequisites`)
- [x] `kinedex-guest-agent`: `WOW6432Node\...\Run` / `RunOnce`, `HKCU\Environment\UserInitMprLogonScript`, Active Setup `StubPath` ve IFEO `Debugger` alt anahtar kalıcılık izleme
- [x] `kinedex-analyzer` & `rules`: **36 gömülü MITRE ATT&CK kuralı** (`KDX-DYN-030..035`), saf Rust statik imza tarayıcısı (`KDX-STAT-009` — Cobalt Strike / Mimikatz / Meterpreter / Fidye Notu, `.pdb`/temiz ikililerde sıfır yanlış pozitif) ve şeffaf **Risk Skoru Dağılımı** (`ScoreContribution` / `score_breakdown`)
- [x] `kinedex-cli` & `kinedex-gui`: `--profile`, `doctor --backend`, QEMU Disk/QMP yapılandırması, tek tıkla Intake analiz profilleri, canlı VM Ön-Kontrol düğmeleri ve Dashboard / HTML / Markdown **Risk Skoru Dağılımı** görünümleri

## v1.1.0 — JA3 MD5 Parmak İzi, Kripto Sabit Tarayıcısı, Servis Kalıcılığı & Toplu SOC İhracı (Tamamlandı)
- [x] `kinedex-network` & `kinedex-guest-agent`: Saf Rust RFC 1321 MD5 (`md5_hex`) ile standart 32 karakterli TLS **JA3 hash** (`ja3_hash`), `HKLM\SYSTEM\CurrentControlSet\Services\*\ImagePath` + `AppInit_DLLs` + `REG_DWORD` kalıcılık izleme ve tekil `kinedex-guest-agent` derlemesi için `Win32_Security` özelliği
- [x] `kinedex-analyzer` & `rules`: **38 MITRE ATT&CK kuralı** (`KDX-DYN-036` Servis/AppInit, `KDX-NET-005` şüpheli User-Agent), AES S-Box / ChaCha20 / SHA-256 **kripto sabit tarayıcısı** (`KDX-STAT-010`), yapısal HTTP/JA3/Mutex-Pipe IOC çıkarımı ve VM gerektirmeyen **canlı kural yeniden değerlendirme** (`reevaluate_report`)
- [x] `kinedex-cli` & `kinedex-gui`: Tek komutta 8 SOC formatı üreten `--format all` (`render_all_soc_artifacts`), GUI'de **HTTP İstekleri**, **TLS JA3**, **Mutex & Named Pipes** ve **Kripto Sabit** görünümleri ile **Aktif Olaylarda Test Et** canlı kural simülatörü

## v1.2.0 — Üretim Sağlamlaştırma, Modüler Analizör & Konsol Telemetrisi (Tamamlandı)
- [x] `kinedex-protocol`, `kinedex-guest-agent`, `kinedex-orchestrator`: Çalıştırılan örneğin canlı `stdout`/`stderr` yakalaması (`WireMessage::ConsoleOutput`), UTF-8/boyut sınırları (`4 KiB` / `64 KiB`), `console-output.log` + `consolePreview`, tekrarlanan çalışma öncesi `prepare_clean_run_dir`, VM başlangıç hata temizliği ve `tokio::task::spawn_blocking` ile kilitsiz kardeş araç yürütmesi
- [x] `kinedex-analyzer`: Modüler `pe.rs` ve `report_html.rs` ayrımı (`#![forbid(unsafe_code)]`), Authenticode `cert_size` sınır doğrulaması, düzeltilmiş `#kdx-timeline-body` + `#kdx-search` anlık olay araması, olay köken rozeti sütunu (`[ETW]`/`[HOOK]`/`[AGENT]`/`[NET]`/`[SIM]`) ve HTML/Markdown konsol çıktısı bölümü
- [x] `kinedex-cli`, `kinedex-ecosystem`, `kinedex-gui`: Tek kaynaklı `classify_mitre_tactic` kullanımı, makine tarafından okunabilir `doctor --json`, GUI **Örnek Konsol Çıktısı** kartı (`Kopyala` / `Dosyayı Aç`) ve `tags`/`ja3Hashes`/`httpRequests`/`mutexesAndPipes` içeren zenginleştirilmiş **Run Diff** karşılaştırması

## v1.3.0 — PE Mitigasyonları, Anlık Triyaj, SARIF 2.1 & UAC/BYOVD (Tamamlandı)
- [x] `kinedex-analyzer/src/pe.rs` & `src/lib.rs`: Optional Header `DllCharacteristics` güvenlik bayrakları (`PeSecurityMitigations`: `ASLR`/`DEP`/`CFG`/`HighEntropyVA`/`NoSEH`), Entry Point (`ep_section` / `ep_outside_code_section`) + `rwx_sections` analizi, enjeksiyon/EP anomalisi kuralı (`KDX-STAT-011`), yetenek sınıflandırıcı (`capabilities`) ve VM başlatmayan `triage_sample` motoru
- [x] `export.rs`, `report_html.rs`, `rules/default_rules.json`, `kinedex-guest-agent`: OASIS **SARIF v2.1.0** (`sarif-report.json`), **9'lu SOC ihraç paketi**, **42 MITRE ATT&CK kuralı** (`KDX-DYN-037..040`: BYOVD sürücü yükleme, UAC atlama, pano/tuş toplama, kök sertifika/PortProxy) ve Guest VM içinde `.sys` sürücü SHA-256 + `ms-settings`/`mscfile` UAC registry izleme
- [x] `kinedex-cli` & `kinedex-gui`: Host-güvenli `kinedex triage [--json]`, `--format sarif`, GUI **PE Güvenlik Mitigasyonları**, **Kapasite Matrisi** ve **SARIF 2.1** hızlı ihraç düğmeleri

## v1.4.0 — Delay-Load IAT, LSA Kalıcılığı, Dizin/SARIF Triyaj & GUI Ön-Triyaj (Tamamlandı)
- [x] `kinedex-analyzer` (`pe.rs`, `lib.rs`, `export.rs`, `report_html.rs`): Data Directory `[13]` **Delay-Load IAT** (`delay_imports`), diskte boş çalıştırılabilir section tespiti (`KDX-STAT-007`), sentetik metinlerden arındırılmış YARA üreteci (`render_yara_rule`), `tags`/`kill_chain` destekli `StaticTriageSummary` ve etkileşimli HTML şiddet (`#kdx-sev-filters`) + köken (`#kdx-origin-filters`) filtreleri
- [x] `rules/default_rules.json` & `kinedex-guest-agent`: **46 MITRE ATT&CK kuralı** (`KDX-DYN-041..044`: Kimlik kasası `T1555`, Ağ tüneli `T1572`, MSI/.NET LOLBin `T1218.007`, LSA Paketi `T1547.002`), UTF-16LE `REG_MULTI_SZ` çözümleyici (`decode_registry_value_bytes`) ve `Control\Lsa` kalıcılık izleme
- [x] `kinedex-cli` & `kinedex-gui`: `kinedex triage <dosya|dizin> --min-risk --sarif [--json]`, `New Capabilities in B` diff satırı, GUI **Intake** anlık statik ön-triyaj kartı ve **PE & Stringler** Delay-Load IAT tablosu

## v1.5.0 — Gerçek VM Sinkhole Yönlendirmesi, TLS/Raw C2 Zekâsı, PE Masquerading & 50 MITRE Kuralı (Tamamlandı)
- [x] `kinedex-network` & `kinedex-orchestrator`: `tls_bind_addr` desteği, `--listen` üzerinden otomatik Host-Only `DNS:53`/`HTTP:80`/`TLS:443` + `sinkhole_ip` türetimi (`resolve_sinkhole_config`), TLS **ALPN** + `handshake_failure` Alert yanıtı, **SOCKS4/SOCKS5** tam Connect hedefi, **SMTP/FTP/IRC/Binary C2** ayrıştırıcısı ve çift yönlü PCAP kaydı
- [x] `kinedex-analyzer`, `rules/default_rules.json`, `kinedex-guest-agent`: İmzasız PE **Masquerading** (`KDX-STAT-012` — `T1036.005`), gömülü `MZ`/`ZIP`/`MSCF`/`7z`/`RAR`/`GZip` **Overlay İmza Tespiti**, kesik section denetimi, **50 MITRE ATT&CK kuralı** (`KDX-DYN-045..048`, `KDX-NET-006`) ve **COM CLSID (`InprocServer32`) / Print Monitors** izleme
- [x] `kinedex-cli` & `kinedex-gui`: Birleşik `batch --sarif`, `rules --tactic`, `--dns-listen`/`--http-listen`/`--tls-listen`/`--sinkhole-ip` bayrakları, GUI **Önizle: YARA / Sigma / SARIF** modalı, Masquerading/Overlay uyarıları ve `Host Listen` / `Sinkhole IP` ayarları

## v1.6.0 — QEMU `guestfwd` / `-snapshot` Overlay, Hyper-V/VBox İzolasyon Ön-Kontrolü, Komut Deobfuskasyonu & 55 MITRE Kuralı (Tamamlandı)
- [x] `kinedex-vm` & `kinedex-orchestrator`: İzole `-netdev user,restrict=on` altında güvenli `guestfwd` (`10.0.2.2:9440/80/443`) yönlendirmesi, `--qemu-overlay` (`-snapshot`) geçici disk koruması ve Hyper-V (`Internal` switch) + VirtualBox (`hostonly`/`intnet` + snapshot) izolasyon ön-kontrolü
- [x] `kinedex-analyzer` & `rules/default_rules.json`: CMD/PowerShell caret/backtick/boş-tırnak temizleyici (`deobfuscate_command_line`), Hex/ters-stager dekoderi (`decode_obfuscated_literals`), PE **Authenticode İmzalayıcı** çıkarımı (`authenticode_signer` + imzalı şirket taklidi denetimi) ve **55 MITRE ATT&CK kuralı** (`KDX-DYN-049..053`)
- [x] `kinedex-guest-agent`, `kinedex-cli`, `kinedex-gui`: `.cpl` sandbox yürütme/özetleme, PowerShell `profile.ps1` + `RunOnceEx` izleme, `--qemu-overlay` CLI/GUI ayarları ve imzalayıcı görünümü

## v1.6.1 — Dex Ekosistemi (`VespDex` + `Banshee extract` + `Malware-analysis-AsphDex`) Canlı Entegrasyon Düzeltmesi (Tamamlandı)
- [x] `kinedex-ecosystem` & `kinedex-cli`: `../Malware-analysis-AsphDex/bin/asphdex.js` keşfi, YARA `ruleName` ayrıştırması, `Banshee v0.3.1` (`extract --json`) alt komut desteği ve self-hash filtreli `suiteCorrelation` doğrulaması

## v1.6.2 — Yerel YARA-X `auto` Motoru & Kilitsiz GUI Suite Korelasyonu (Tamamlandı)
- [x] `kinedex-ecosystem`: `finalize_banshee_summary` ortak normalizasyonu ve yerel Rust `YARA-X` (`engine.exe`) + JS geri düşüşünü destekleyen `--engine auto`
- [x] `kinedex-orchestrator` & `kinedex-gui`: Paylaşılan `apply_suite_correlation`/`persist_report_files` yardımcıları, arka plan `Banshee`/`AsphDex` GUI görevleri ve arşiv yüklemesinde tutarlı Banshee IOC temizliği

## v1.7.0 — DoH/RDP/SMB/SSH Sinkhole, ETW AMSI/ImageLoad, `.lnk` Ayrıştırıcı, PE CheckSum/Forwarder & 60 MITRE Kuralı (Tamamlandı)
- [x] `kinedex-network`: DNS-over-HTTPS (`GET`/`POST` + base64url `dns=`) sinkhole yanıtlayıcısı, `Authorization`/`Cookie`/`X-*` başlık çıkarımı, Microsoft NCSI/ConnectTest/ipify öykünmesi ve **SSH / RDP (`mstshash`) / SMB1-3** protokol algılayıcıları
- [x] `kinedex-guest-agent`: ETW `ImageLoad` (`event_id=5`, baseline DLL gürültü filtresi) & **AMSI** (`GUID_AMSI`, `1101`) yakalaması; `SilentProcessExit`/`Command Processor AutoRun`/`Accessibility` kalıcılığı ve `.lnk`/`.reg`/`.inf` sandbox başlatımı
- [x] `kinedex-analyzer`, `rules`, `kinedex-cli`, `kinedex-gui`: `#![forbid(unsafe_code)]` MS-SHLLINK (`.lnk`) ayrıştırıcısı (`KDX-STAT-013`), PE `IMAGEHLP` `CheckSum` doğrulaması, EAT **Export Forwarder** analizi (`forwarded_exports`), **60 MITRE ATT&CK kuralı** (`KDX-DYN-054..057`, `KDX-NET-007`) ve HTML/Markdown/IOC JSON/CLI/GUI entegrasyonu

## v1.8.0 — Dinamik Çalışma Profili, Çok Olaylı Korelasyon, Ransomware Burst & GUI Etkileşimi (Tamamlandı)
- [x] `kinedex-guest-agent`: `%ProgramData%`, `Desktop` & `Downloads` canlı canary dizinleri, `ransomware-burst:` ani dosya şifreleme özeti ve `Internet Settings` Proxy + `Terminal Server` RDP kayıt defteri takibi
- [x] `kinedex-analyzer` & `rules`: Canlı telemetri zaman/derinlik profili (`DynamicProfile`), çok olaylı **Drop-and-Execute** (`KDX-DYN-062`), **Süreç Soyu Tırmanması** (`KDX-DYN-063`) & **Uyku/Anti-Sandbox Probu** (`KDX-DYN-064`) korelasyonu ve **66 gömülü MITRE kuralı** (`KDX-DYN-058..061`, `KDX-DYN-065`, `KDX-NET-008`)
- [x] `kinedex-ecosystem`, `kinedex-orchestrator`, `kinedex-cli`, `kinedex-gui`: AsphDex `yaraCoverage`/`mitreTechniques` korelasyon aktarımı, `DryRun` v1.8 canlı sinkhole+ETW simülasyonu, HTML/Markdown/CLI çalışma profili ve tıklanabilir Kill-Chain, Process Tree olay rozetleri (`P/F/R/N/D`) ile **Ağ Protokol Kırılım Çubuğu**

## v1.9.0 — ETW ScriptBlock, Named Pipe, Ağ Exfil/Sweep & Derin Dex Ekosistemi (Tamamlandı)
- [x] `kinedex-guest-agent` & `kinedex-network`: ETW PowerShell `ScriptBlock` (`4104`) + `ProcessStop` (`2`), `NamedPipeTracker` (`\\.\pipe\*`), DNS hex/base64url exfil çözümü (`dns-exfil:`), `SweepTracker` (`port-sweep:`) ve cleartext HTTP/FTP/SMTP kimlik yakalama (`net-cred-exfil:`)
- [x] `kinedex-analyzer` & `rules`: **71 gömülü JSON + 4 korelasyon kuralı** (`KDX-DYN-066..069`, `KDX-NET-009..010`), `ransomware-burst` + gölge kopya devre dışı bırakma korelasyonu ve `SuiteCorrelation` üzerinde VespDex/Banshee/AsphDex çalışma modu metrikleri
- [x] `kinedex-ecosystem`, `kinedex-orchestrator`, `kinedex-cli`, `kinedex-gui`: `vespdex --validate` algılama, `VespDexBehaviorSummary`, `AsphDex --behavior` tam entegrasyonu (`apply_suite_correlation_with_context`) ve CLI/HTML/Markdown/GUI görünümleri

## v2.0.0 — Modüler Analizör, TLS JA4 / DoT / HTTP2-WS, ETW 4103 / Soket / Servis, Akıllı Bekleme & Çevrimdışı Replay (Tamamlandı)
- [x] `kinedex-analyzer` & `rules`: `#![forbid(unsafe_code)]` altında `scoring.rs`, `ioc.rs` ve `correlation.rs` modülerleştirmesi, `ExtractedIocs::ja4_hashes`, istatistiksel C2 Beaconing (`mean_interval_secs` + `jitter_pct <= 35%`) ve **75 gömülü JSON + 4 korelasyon kuralı** (`KDX-DYN-070..072`, `KDX-NET-011`)
- [x] `kinedex-network` & `kinedex-guest-agent`: FoxIO TLS **JA4** parmak izi, HTTP/2 `h2c` (`http2-preface:`), `.xml`/`.ini` sentetik yanıtlar, WebSocket `ws-upgrade:`, opsiyonel **DoT (`SinkholeConfig::dot_bind_addr`)**, ETW PowerShell Modül Günlüğü `4103` (`ps-module:`), `SocketTracker` (`GetExtendedTcpTable`) ve `ServiceTracker` (`service-create:`)
- [x] `kinedex-orchestrator`, `kinedex-cli`, `kinedex-gui`: Bağımsız VM-siz `kinedex replay <capture.json>` (`replay_capture_file`) komutu ve `--smart-idle <SECS>` / GUI `Smart Idle` yapılandırması

## v2.1.0 — Uçtan Uca JA4 / DoT (`--dot-listen`), GUI Offline Replay & DryRun v2.1 (Tamamlandı)
- [x] `kinedex-analyzer`, `kinedex-cli`, `kinedex-orchestrator`: MISP `ja4_hashes` (`TLS JA4 fingerprint`), `diff` `New JA4 Hashes in B`, `--dot-listen` CLI bayrağı, gerçek VM `HostOnlySinkhole` `host_ip:853` DoT türetimi ve şüpheli demo `DryRun` `ps-module:`/`service-create:`/`raw-ip-socket:`/`ws-upgrade:` telemetrisi
- [x] `kinedex-gui`: **TLS JA4 Parmak İzleri** kartı, `DoT` / `TLS JA4` / `WS/h2c` protokol kırılım rozetleri ve VM-siz arka plan **"Capture.json Replay (VM-siz) ↻"** akışı
