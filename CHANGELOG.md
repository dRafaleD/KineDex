# Changelog

Tüm önemli KineDex değişiklikleri bu dosyada belgelenir.

## [2.1.0] - 2026-11-30
### Added & Changed
- **Uçtan Uca TLS JA4, DoT Sinkhole (`--dot-listen`), MISP & Diff Entegrasyonu (`kinedex-analyzer`, `kinedex-orchestrator`, `kinedex-cli`):**
  - `render_misp_event` içine `ja4_hashes` (`category: Network activity`, `type: other`, `comment: TLS JA4 fingerprint`), `format_run_diff` içine `New JA4 Hashes in B` satırı ve `Analysis` / `Batch` CLI komutlarına **`--dot-listen <ADDR>`** bayrağı eklendi.
  - `resolve_sinkhole_config` gerçek VM (`HyperV`/`VirtualBox`) `HostOnlySinkhole` oturumlarında `host_ip:853` DoT dinleyicisini otomatik türetir (`DryRun` üzerinde yalnızca açık override ile etkinleşir).
- **GUI Çevrimdışı `capture.json` Replay & JA4/DoT/WS-h2c Görünürlüğü (`kinedex-gui`):**
  - **Başlangıç (Intake)** sekmesine VM başlatmadan mevcut `capture.json` dosyalarını arka planda analiz eden **"Capture.json Replay (VM-siz) ↻"** eylemi (`replay_capture_file_async`) eklendi.
  - **Ağ & IOC'ler** sekmesine **TLS JA4 Parmak İzleri** kartı ile **Ağ Protokol Kırılımı** çubuğuna `DoT`, `TLS JA4` ve `WS/h2c` sayaçları eklendi.
- **DryRun v2.1 Telemetri Zenginleştirmesi (`kinedex-orchestrator`):** Şüpheli demo örnekleri çevrimdışı simülasyonda `ps-module:`, `service-create:`, `raw-ip-socket:` ve `ws-upgrade:` olaylarını da üreterek `KDX-DYN-070..072` ve `KDX-NET-011` kurallarını çalıştırır (temiz örneklerde `risk = 0` korunur).

## [2.0.0] - 2026-11-30
### Added & Changed
- **Modüler `kinedex-analyzer` Mimarisi (`#![forbid(unsafe_code)]`):**
  - `lib.rs` içinde toplanan çekirdek mantık `scoring.rs`, `ioc.rs` ve `correlation.rs` alt modüllerine bölündü; tüm genel API re-export'ları ve `#![forbid(unsafe_code)]` korundu.
  - `ExtractedIocs::ja4_hashes` eklendi ve `correlation.rs` içindeki **C2 Beaconing (`KDX-NET-003`)** dedektörü ortalama aralık (`mean_interval_secs`) ve `jitter_pct <= 35.0` tabanlı istatistiksel beacon + hızlı ani patlama (rapid-burst) analizine yükseltildi.
- **FoxIO TLS JA4, DoT Sinkhole, HTTP/2 & WebSocket Algılama (`kinedex-network`):**
  - `pcap.rs` içinde `sha2::Sha256` kullanan tam **FoxIO TLS JA4** parmak izi (`TlsClientHelloInfo::ja4_hash`), HTTP/2 `h2c` bağlantı ön sözü (`http2-preface:`), `.xml`/`.ini` sentetik HTTP payload yanıtları, WebSocket `Upgrade` (`ws-upgrade:`) çıkarımı ve opsiyonel **DNS-over-TLS (DoT)** TCP sinkhole dinleyicisi (`SinkholeConfig::dot_bind_addr` / `SinkholeHandle::dot_addr`) eklendi.
- **ETW PowerShell 4103 Modül Günlüğü, IP Helper Soket & Servis İzleme (`kinedex-guest-agent`):**
  - `etw_monitor.rs` içine `GUID_POWERSHELL` Event ID `4103` (`ps-module:`) eklendi (`is_plain_process_start` ve `kinedex-ecosystem` içinde `non_plain_start` olarak işaretlenir).
  - `win_monitor.rs` içine `Win32_NetworkManagement_IpHelper` (`GetExtendedTcpTable`) kullanan **`SocketTracker`** (`raw-ip-socket:`) ve **`ServiceTracker`** (`service-create:`) eklenip `guest-agent/src/main.rs` içinde `GuestMonitors` yapısıyla birleştirildi.
- **75 JSON + 4 Korelasyonlu MITRE Kuralı, `--smart-idle` & VM-Siz `replay` (`rules`, `kinedex-orchestrator`, `kinedex-cli`, `kinedex-gui`):**
  - `rules/default_rules.json` **75 gömülü JSON kuralına** çıkarıldı (`KDX-DYN-070`, `KDX-DYN-071`, `KDX-DYN-072`, `KDX-NET-011`).
  - Orkestratöre VM gerektirmeyen çevrimdışı **`replay_capture_file`** (`kinedex replay <capture.json> [--output <dir>] [--case-id <id>] [--json]`) ve analiz sonrası ek telemetri beklemesi sağlayan **`--smart-idle <SECS>`** (`Analyze` & `Batch`) + kalıcı GUI `Smart Idle (sn, 0=kapalı)` ayarı eklendi.

## [1.9.0] - 2026-11-29
### Added
- **ETW PowerShell ScriptBlock / ProcessStop & İsimlendirilmiş Kanal (Named Pipe) İzleme (`kinedex-guest-agent`):**
  - `etw_monitor.rs` içine `Microsoft-Windows-PowerShell` (`GUID_POWERSHELL`, event `4104` -> `ps-scriptblock:`) ve `Kernel-Process` `ProcessStop` (`event_id = 2` -> `process-stop: pid=...`) telemetrisi eklendi.
  - `win_monitor.rs` içinde konuk VM üzerindeki temel sistem kanallarını (`lsass`, `mojo.`, `crashpad_`, vb.) dışlayan `NamedPipeTracker` (`snapshot_named_pipes`) ve `named-pipe: \\.\pipe\<ad>` yakalama eklendi.
- **DNS Exfiltration Kod Çözme, Cleartext Kimlik & Ağ Port Sweep Algılama (`kinedex-network`):**
  - `extract_dns_exfil_preview` ile tek/çoklu hex ve base64url DNS tünelleme alt alan adlarından `dns-exfil:` önizlemesi çıkarılır.
  - `SweepTracker` (`>= 6` benzersiz hedef/kanal -> `port-sweep:`) ve HTTP `Authorization` / FTP `USER` & `PASS` / SMTP `AUTH` yakalayan `net-cred-exfil:` telemetrisi eklendi.
- **71 JSON + 4 Korelasyonlu MITRE ATT&CK Kuralı (`kinedex-analyzer`, `rules/default_rules.json`):**
  - `rules/default_rules.json` **71 gömülü JSON kuralına** çıkarıldı: `KDX-DYN-066` (PowerShell ETW ScriptBlock), `KDX-DYN-067` (Şüpheli Named Pipe C2/IPC), `KDX-DYN-068` (ETW Güvenlik Süreci Durdurma), `KDX-NET-009` (Hızlı Port Sweep) ve `KDX-NET-010` (DNS Tünelleme / Açık Metin Kimlik Sızdırma).
  - `correlate_dynamic_sequences` içine `ransomware-burst:` + gölge kopya/kurtarma devre dışı bırakma (`vssadmin`/`wbadmin`/`bcdedit`/`Win32_ShadowCopy`) çok olaylı korelasyonu (**`KDX-DYN-069`**) eklendi; `is_plain_process_start` artık `ps-scriptblock:` ve `process-stop:` öneklerini çocuk süreç sayımından hariç tutar.
- **Derin 4'lü Dex Ekosistemi Korelasyonu (`kinedex-ecosystem`, `kinedex-orchestrator`, `kinedex-cli`, `kinedex-gui`):**
  - `EcosystemTools::vespdex_supports_validate`, `ecosystem_ready()` ve `VespDexBehaviorSummary` (`inspect_vespdex_behavior_summary`) eklendi; `AsphDexStaticSummary::behavior_attached` ve `SuiteCorrelation` alanları (`asphdexBehaviorAttached`, `bansheeBehaviorMode`, `vespdexEventCount`, `vespdexUnattributedEvents`) HTML, Markdown, Defanged IOC, CLI ve Dashboard/Rapor GUI panellerine entegre edildi.
  - GUI arka plan `AsphDex Statik Tara ↗` düğmesi artık mevcut `behavior.json` dosyasını `--behavior` ile geçirir.

## [1.8.0] - 2026-11-29
### Added
- **Genişletilmiş Canlı Konuk VM İzleme, Fidye Patlaması & Ağ/RDP Sabotajı (`kinedex-guest-agent`):**
  - `default_watch_dirs` içine `%ProgramData%`, `%USERPROFILE%\Downloads` ve `%USERPROFILE%\Desktop` yem dizinleri eklendi.
  - `DirectoryWriteTracker::poll_changes_with_artifacts` içinde ani çoklu yazma/şifreleme fırtınalarında (`>= 12` değişim veya şifreli fidye uzantıları) olay hacmini `MAX_VESPDEX_EVENTS` altında tutarak yüksek sinyalli `ransomware-burst:` olayı üreten algoritma eklendi.
  - `RegistryRunTracker` izleme listesine `Internet Settings` (`ProxyEnable`/`ProxyServer`/`AutoConfigURL`) ve `Terminal Server` (`fDenyTSConnections`) çalışma zamanı müdahale anahtarları eklendi.
- **Dinamik Çalışma Profili, Çok Olaylı Korelasyon & 66 Gömülü MITRE Kuralı (`kinedex-analyzer`, `rules/default_rules.json`):**
  - Canlı oturum telemetrisinden türetilen `DynamicProfile` (`observed_span_secs`, `max_idle_gap_secs`, `child_process_count`, `max_process_tree_depth`, kaynak dağılımı: ETW/Agent/Hook/NetSink/Sim) ve `correlate_dynamic_sequences` eklendi: **Drop-and-Execute** (`KDX-DYN-062` — `T1204.002`), **Süreç Soyu Tırmanması** (`KDX-DYN-063` — `T1204`) ve **Çalışma Zamanı Uyku / Anti-Sandbox Probu** (`KDX-DYN-064` — `T1497.003`).
  - Gömülü kural katalogu **66 MITRE ATT&CK kuralına** çıkarıldı (`KDX-DYN-058` SilentProcessExit, `KDX-DYN-059` Command Processor AutoRun, `KDX-DYN-060` ETW AMSI `amsi-scan:`, `KDX-DYN-061` ETW kullanıcı dizininden DLL yükleme `image-load:`, `KDX-DYN-065` `ransomware-burst:`, `KDX-NET-008` HTTP `; auth=`/`: cookie=`/`: hdr=` ve Proxy/RDP sabotajı).
- **AsphDex `yaraCoverage` / `mitreTechniques` Aktarımı & `DryRun` v1.8 Dinamik Telemetri (`kinedex-ecosystem`, `kinedex-orchestrator`):**
  - `AsphDexStaticSummary` (`parse_asphdex_static_summary`) ve `SuiteCorrelation` artık statik analizden gelen `yaraCoverage` ve `mitreTechniques` verilerini doğrudan korelasyon raporuna yansıtır.
  - `run_simulated_guest` çevrimdışı simülatörü artık Drop-and-Execute (`payload_stage2.dll` -> ETW `image-load:`), `amsi-scan:`, `Command Processor\AutoRun` ve gerçek localhost sinkhole üzerinden HTTP Auth/Cookie beacon olayları üretir.
- **CLI, HTML/Markdown & Etkileşimli GUI Yükseltmeleri (`export.rs`, `report_html.rs`, `kinedex-cli`, `kinedex-gui`):**
  - `Dashboard`: tıklanabilir Kill-Chain & MITRE ATT&CK filtre atlamaları (`NavPanel::Findings` + `findings_tactic_filter`), **Canlı Çalışma Profili** kartı ve AsphDex `coverage`/`mitre` detayı.
  - `Process Tree`: her süreç düğümünde olay türü kırılım rozetleri (`P`/`F`/`R`/`N`/`D`).
  - `IOCler & Dışa Aktarım`: **Ağ Protokol Kırılım Çubuğu** (`DNS`, `DoH`, `TLS JA3`, `HTTP Auth/Cookie`, `RDP/SMB/SSH`, `SOCKS/Raw`).

## [1.7.0] - 2026-11-29
### Added
- **DNS-over-HTTPS (`DoH`), HTTP Sızdırma Başlıkları, NCSI Öykünmesi & RDP/SMB/SSH Algılama (`kinedex-network`):**
  - `parse_doh_request` & `build_doh_http_response`: `GET /dns-query?name=...` (`application/dns-json`), `GET /dns-query?dns=...` (base64url) ve `POST /dns-query` (`application/dns-message` RFC 8484) sorgularını ayrıştırarak hem `DnsQuery` hem `doh-query:` telemetrisi üretir ve aktif `sinkhole_ip` ile geçerli DoH yanıtı döner.
  - `HttpRequestInfo` artık `Content-Type`, `Authorization`, `Cookie` ve özel `X-*` başlıklarını (`auth=`, `cookie=`, `hdr=`) yakalar; `build_synthetic_http_response_for_ip` ise `/ncsi.txt` (`Microsoft NCSI`), `/connecttest.txt` (`Microsoft Connect Test`) ve `/ip` (`ipify.org`/`ifconfig.me`) bağlantı doğrulama isteklerine gerçekçi yanıt vererek sandbox içindeki zararlıların sonraki aşamaları tetiklemesini sağlar.
  - `inspect_raw_tcp_protocol` içine **SSH** banner (`SSH-2.0-...`), **RDP** (`0x03 0x00 ... Cookie: mstshash=...`) ve **SMB1/2/3** Negotiate (`\xfeSMB`/`\xffSMB`) protokol algılamaları eklendi.
- **ETW `ImageLoad`/`AMSI`, Yeni Kalıcılık Anahtarları & `.lnk`/`.reg`/`.inf` Sandbox Desteği (`kinedex-guest-agent`):**
  - `etw_monitor.rs` içine `Kernel-Process` `ImageLoad` (`event_id = 5`, temel OS DLL gürültü filtresi ile `image-load: ...`) ve `Microsoft-Antimalware-Scan-Interface` (**AMSI** `GUID_AMSI`, `event_id = 1101` — `amsi-scan: ...`) sağlayıcıları eklendi.
  - `win_monitor.rs` içine `SilentProcessExit\*\MonitorProcess`, `HKCU`/`HKLM\...\Command Processor\AutoRun` ve `Accessibility\Configuration` kalıcılık izlemesi; `build_guest_sample_command` ve `HASH_EXTENSIONS` içine `.lnk`, `.reg` ve `.inf` yürütme/özet desteği eklendi.
- **MS-SHLLINK (`.lnk`) İkili Ayrıştırıcısı, PE CheckSum/Forwarder Analizi & 60 MITRE ATT&CK Kuralı (`kinedex-analyzer`, `rules/default_rules.json`, `kinedex-cli`, `kinedex-gui`):**
  - `#![forbid(unsafe_code)]` altında saf Rust **`lnk.rs`** (`LnkMetadata`, `parse_lnk_bytes`) modülü eklendi; hedef yol, argümanlar, çalışma dizini, ikon ve `Hidden`/`Minimized` pencere bayrakları çıkarılarak deobfuskasyon + `KDX-STAT-013` (`T1204.002`) kuralıyla taranır ve CLI `triage`, Markdown, `report.html`, `iocs.json` ile GUI **Intake** / **PE & Stringler** görünümlerinde gösterilir.
  - `pe.rs` içine Microsoft `IMAGEHLP` **`CheckSum` doğrulaması** (`claimed_checksum` / `computed_checksum`, `compute_pe_checksum`) ve Data Directory `[0]` **Export Forwarder** çıkarımı (`forwarded_exports`, örn. `StealthInit -> NTDLL.RtlAllocateHeap`) eklendi.
  - Gömülü kural seti **60 MITRE ATT&CK kuralına** çıkarıldı (`KDX-DYN-054` WMI EventSubscription/Process Create `T1546.003`, `KDX-DYN-055` BITSAdmin/BITS Jobs `T1197`, `KDX-DYN-056` LSASS MiniDump/`comsvcs.dll` `T1003.001`, `KDX-DYN-057` Veri Arşivleme `T1560.001`, `KDX-NET-007` DoH/RDP/SMB/SSH Tüneli `T1572`).

## [1.6.2] - 2026-11-28
### Changed & Fixed
- **AsphDex `--engine auto` (Yerel YARA-X + JS Geri Düşüşü) (`kinedex-ecosystem`):** `run_asphdex_static` artık `--engine js` yerine `--engine auto` kullanır; kardeş `Malware-analysis-AsphDex/engine/target/release/engine.exe` mevcut olduğunda tam yerel Rust `YARA-X` taraması (`native-complete`), olmadığında `js-fallback` çalışır.
- **Paylaşılan Banshee Normalizasyonu & Kilitsiz GUI Suite Korelasyonu (`kinedex-ecosystem`, `kinedex-orchestrator`, `kinedex-gui`):**
  - `finalize_banshee_summary` ortak yardımcısı hem `run_banshee_behavior` hem GUI arşiv yüklemesinde (`load_history_run`) eksik `sampleSha256`/`eventCount` meta verisini tamamlar ve örneğin kendi SHA-256 hash'ini IOC listesinden temizler.
  - Orkestratörde paylaşılan `apply_suite_correlation` ve `persist_report_files` yardımcıları eklendi; GUI üzerindeki **Banshee IOC Çıkar ↗** ve **AsphDex Statik Tara ↗** düğmeleri UI iş parçacığını kilitlemeden arka planda çalışır, tamamlandığında `suiteCorrelation` skorunu yeniden hesaplayıp `kinedex-report.json` ile `report.html` çıktısını günceller.

## [1.6.1] - 2026-11-28
### Fixed
- **Dex Ekosistemi Tam Uyumluluğu (`kinedex-ecosystem`, `kinedex-cli`):**
  - `find_asphdex_cli` keşfine `../Malware-analysis-AsphDex/bin/asphdex.js` ve `../AsphDex/bin/asphdex.js` yolları eklendi; `parse_asphdex_static_summary` içine gerçek `Malware-analysis-AsphDex` YARA çıktısındaki `ruleName` alanı eklendi (`asphdex_yara_hits` +15 korelasyon katkısı artık canlı ortamda çalışıyor).
  - `Banshee` v0.3.1 için `banshee behavior` yanında resmi `banshee extract --file <behavior.json> --json` alt komutu (`detect_banshee_subcommand`), üst düzey `"iocs"` dizisi desteği, `behavior.json` üzerinden `sampleSha256`/`events.len()` geri doldurması ve örneğin kendi `sampleSha256` hash'inin IOC sayımından elenmesi eklendi.

## [1.6.0] - 2026-11-28
### Added
- **QEMU İzole `guestfwd` + Geçici `-snapshot` Overlay & Hyper-V/VirtualBox Ağ İzolasyonu Ön-Kontrolü (`kinedex-vm`, `kinedex-orchestrator`, `kinedex-cli`, `kinedex-gui`):** `VmConfig` içine doğrulamalı `qemu_guest_forwards` (`validate_qemu_guest_forward`, `build_qemu_netdev_arg`, `build_qemu_launch_args`) ve `qemu_ephemeral_overlay` (`-snapshot` koruma bayrağı) eklendi. `resolve_vm_config_for_session` ile QEMU oturumlarında `-netdev user,id=net0,restrict=on` izolasyonu korunarak konuk `10.0.2.2` üzerinden yalnızca Agent (`9440`), HTTP (`80`) ve TLS (`443`) sinkhole portları Host'a yönlendirilir. `verify_vm_prerequisites` artık Hyper-V ağ kartlarının `Internal` switch üzerinde olduğunu (`parse_hyperv_preflight_output`) ve VirtualBox ağ kartlarının `hostonly`/`intnet` modunda + hedeflenen snapshot'a sahip olduğunu (`parse_vbox_isolation_info`) doğrular (`External` / `bridged` / `nat` sızmalarını reddeder). CLI (`analyze`/`batch`/`doctor --qemu-overlay`) ve GUI **VM & Ayarlar** kalıcı checkbox entegrasyonu eklendi.
- **Komut Gizleme Çözücüsü (`Deobfuscation`), Authenticode İmzacı Çıkarımı & 55 MITRE Kuralı (`kinedex-analyzer`, `rules/default_rules.json`):** `#![forbid(unsafe_code)]` altında CMD/PowerShell `^` (caret), `` ` `` (backtick) ve bölünmüş boş tırnak (`""`/`''`) kaçışlarını temizleyen `deobfuscate_command_line`, hem dinamik kural eşleşmesine (`[deobf: ...]`) hem `decode_encoded_commands` / `decode_obfuscated_literals` (Hex `0x`/`\xHH` & ters çevrilmiş URL/LOLBin stager'ları `reversed-string-stager`) akışına bağlandı. `pe.rs` içinde `WIN_CERTIFICATE` PKCS#7 DER içinden yaprak imzalayıcı CN/Organization çıkaran `extract_authenticode_signer` (`PeMetadata.authenticode_signer`) eklendi; imzalı olup `Microsoft Corporation`/`Microsoft Windows` iddiası taşırken Microsoft dışındaki bir sertifikayla imzalanan ikililer de artık `KDX-STAT-012` (`masquerade_hint`) ile işaretlenir (HTML, Markdown, CLI `triage` ve GUI **PE & Stringler** görünümlerine eklendi). Gömülü kural seti **55 MITRE ATT&CK kuralına** çıkarıldı (`KDX-DYN-049` MSBuild/CSC `T1127.001`, `KDX-DYN-050` Forfiles/Pcalua/Conhost `T1202`, `KDX-DYN-051` Auditpol/USN Journal/WinDefend sabotajı `T1562.002`, `KDX-DYN-052` Uzak WinRS/WMIC/Schtasks yanal hareketi `T1021.006`, `KDX-DYN-053` PowerShell profili & `RunOnceEx` kalıcılığı `T1546.013`).
- **Genişletilmiş Guest Agent `.cpl` & Kalıcılık İzleme (`kinedex-guest-agent`):** `build_guest_sample_command` ve `HASH_EXTENSIONS` içine `.cpl` (Denetim Masası uygulaması -> `control.exe`) eklendi; `default_watch_dirs` içine `%USERPROFILE%\Documents\WindowsPowerShell` ve `PowerShell` profil dizinleri, `read_run_persistence_values` içine `HKCU`/`HKLM\...\RunOnceEx` izlemesi eklendi.

## [1.5.0] - 2026-11-26
### Added
- **Gerçek VM Host-Only Sinkhole Yönlendirmesi, TLS ALPN/Alert & Raw C2/Proxy Protokol Zekâsı (`kinedex-network`, `kinedex-orchestrator`):** `SinkholeConfig` içine `tls_bind_addr` eklendi; `resolve_sinkhole_config` ile `DryRun` dışı (`HyperV`/`VirtualBox`) çalıştırmalarda `--listen` Host IP'si (`192.168.56.1`) üzerinden `:53` (DNS), `:80` (HTTP), `:443` (TLS) dinleyicileri ve `sinkhole_ip` otomatik türetilir (`--dns-listen`, `--http-listen`, `--tls-listen`, `--sinkhole-ip` bayraklarıyla geçersiz kılınabilir). `pcap.rs` içinde TLS `ClientHello` **ALPN** çıkarımı, geçerli TLS `handshake_failure` Alert yanıtı (`build_tls_handshake_failure_alert`), **SOCKS4/SOCKS5** tam Connect domain çıkarımı, **SMTP/FTP/IRC/Binary C2** protokol ayrıştırıcısı (`inspect_raw_tcp_protocol`), akıllı sentetik HTTP yanıtları ve çift yönlü PCAP kaydı eklendi.
- **İmzasız PE Kimlik Taklidi (`KDX-STAT-012`), Gömülü Overlay Yük İmza Tespiti, 50 MITRE Kuralı & COM/Print Monitor Kalıcılığı (`kinedex-analyzer`, `rules/default_rules.json`, `kinedex-guest-agent`):** Authenticode imzasız PE'lerin `Microsoft Corporation` / kritik sistem ikililerini (`svchost.exe`, `lsass.exe` vb.) taklit etmesini yakalayan `KDX-STAT-012` (`T1036.005`), overlay içindeki gömülü `MZ`/`ZIP`/`MSCF`/`7z`/`RAR`/`GZip` yük imzaları (`overlay_payload_type` -> `KDX-STAT-005`), kesik bölüm kontrolü (`truncated_sections` -> `KDX-STAT-007`), `GzipStream`/XOR betik analiz genişletmesi ve `physical_header_end` overlay offset düzeltmesi eklendi. **50 MITRE ATT&CK kuralına** yükseltildi (`KDX-DYN-045` DCSync/Kerberoasting, `KDX-DYN-046` Ekran/Ses Toplama, `KDX-DYN-047` Defender Exclusion/WMI ShadowCopy, `KDX-DYN-048` COM Hijacking/Print Monitor, `KDX-NET-006` SOCKS/Tor/SMTP tüneli); Guest Agent içine `HKCU\Software\Classes\CLSID\...\InprocServer32|LocalServer32` ve `Print\Monitors\*\Driver` izlemesi eklendi.
- **Birleşik Batch SARIF, Taktik Filtresi & GUI Önizleme Modalı (`export.rs`, `report_html.rs`, `kinedex-cli`, `kinedex-gui`):** `merge_sarif_reports` ortak yardımcısıyla hem `kinedex triage --sarif` hem `kinedex batch --sarif` tek birleşik OASIS SARIF v2.1.0 belgesi üretir (`driver.version` dahil); `kinedex rules --tactic <taktik>` filtresi eklendi. `report.html`, `summary.md` ve `iocs.json` içine masquerade/overlay/truncated alanları işlendi; GUI'de **Önizle: YARA / Sigma / SARIF** penceresi, Intake/PE masquerading uyarıları ve Settings'te kalıcı `Host Listen (TCP)` / `Sinkhole IP` ayarları eklendi.

## [1.4.0] - 2026-11-26
### Added
- **PE Delay-Load IAT (`[13]`), Temiz YARA Üreteci & HTML Filtreleri (`kinedex-analyzer`):** Data Directory `[13]` gecikmeli içe aktarma tablosu ayrıştırıcısı (`delay_imports`, modern RVA ve legacy `image_base` VA geri düşüşü ile `KDX-STAT-003`/`006`/`011` entegrasyonu), diskte boş ham boyutlu çalıştırılabilir section kontrolü (`KDX-STAT-007`), `pdb_path` dosya adı ve gecikmeli DLL'leri temizleyip sentetik tanı metinlerini süzen `render_yara_rule`, `tags`/`kill_chain` alanları eklenmiş `StaticTriageSummary` (`T1555`, `T1572`, `T1218.007`, `T1547.002` eşlemeleriyle), `iocs.json` içinde `capabilities` alanı ve `report.html` zaman çizelgesinde etkileşimli şiddet (`#kdx-sev-filters`) & köken (`#kdx-origin-filters`) filtreleri
- **46 MITRE ATT&CK Kuralı & Windows LSA (`REG_MULTI_SZ`) İzleme (`rules/default_rules.json`, `kinedex-guest-agent`):** `KDX-DYN-041` (`T1555` Tarayıcı/Kimlik kasası veri erişimi), `KDX-DYN-042` (`T1572` `chisel`/`ligolo`/`cloudflared`/`ngrok`/`frpc`/`plink` protokol tünelleme), `KDX-DYN-043` (`T1218.007` `msiexec`/`InstallUtil`/`RegAsm` LOLBin yürütme) ve `KDX-DYN-044` (`T1547.002` LSA Authentication/Security Package kalıcılığı); `win_monitor.rs` içinde UTF-16LE `REG_MULTI_SZ` çözümü (`decode_registry_value_bytes`) ve `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` (`authentication`/`notification`/`security packages`) izleme
- **Dizin & CI SARIF Triyaj + Anlık GUI Ön-Triyaj & Kapasite Diff'i (`kinedex-cli`, `kinedex-gui`):** `kinedex triage <dosya|dizin> --min-risk <N> --sarif <dosya> [--json]` ile toplu dizin taraması, eşik filtreleme ve birleşik OASIS SARIF v2.1.0 üretimi; GUI **Intake** sekmesinde anlık statik ön-triyaj kartı, **PE & Stringler** altında `Delay-Load IAT` tablosu ve **Run Diff** / `kinedex diff` üzerinde `New Capabilities in B` karşılaştırması

### Changed
- GUI `dashboard.rs` (`save_dashboard_artifact`) ve `analysis.rs` (`save_ioc_artifact_dialog`) içindeki dosya kaydetme akışları ortak yardımcılarda birleştirildi; `app.rs` içindeki `set_sample` tek `triage_sample` geçişiyle birleştirildi

## [1.3.0] - 2026-11-26
### Added
- **PE Güvenlik Mitigasyonları, EP/RWX Anomalisi (`KDX-STAT-011`), Kapasite Matrisi & Host-Güvenli Statik Triyaj (`kinedex-analyzer`, `kinedex-cli`):** `PeSecurityMitigations` (`ASLR`, `DEP/NX`, `CFG`, `HighEntropyVA`, `NoSEH`), `AddressOfEntryPoint` kod bölümü kontrolü (`ep_section`, `ep_outside_code_section`) ve `rwx_sections` taraması; süreç enjeksiyonu üçlüsü / EP anomalisi (`KDX-STAT-011` — `T1055`), deterministik `capabilities` matrisi, VM başlatmadan salt-okunur `triage_sample` motoru ve CLI `kinedex triage <sample> [--json]` alt komutu
- **OASIS SARIF v2.1.0 İhracı (`sarif-report.json`) & 9'lu SOC Paketi (`export.rs`, `report_html.rs`, `kinedex-cli`, `kinedex-gui`):** CI/CD ve GitHub Code Scanning uyumlu `render_sarif_report`, `--format sarif` / `--format all` (9 dosya), `report.html` içinde anlık **SARIF 2.1** + mitigasyon/yetenek kartları ve GUI Dashboard & IOC panellerinde SARIF ihraç düğmeleri
- **42 MITRE ATT&CK Kuralı & Guest Agent UAC / BYOVD İzleme (`rules/default_rules.json`, `kinedex-guest-agent`):** `KDX-DYN-037` (BYOVD / Çekirdek sürücüsü `.sys` & `sc create type= kernel`), `KDX-DYN-038` (UAC Atlama — `fodhelper`/`eventvwr`/`ms-settings`), `KDX-DYN-039` (Pano/Tuş kaydedici), `KDX-DYN-040` (Kök sertifika / PortProxy) kuralları + `Privilege Escalation` & `Collection` taktik eşlemeleri; Guest Agent içinde `.sys` dosya SHA-256/karantina ve `HKCU\Software\Classes\ms-settings|mscfile\Shell\Open\command` registry izleme

## [1.2.0] - 2026-11-26
### Added
- **Canlı Guest Konsol Çıktısı Akışı (`kinedex-protocol`, `kinedex-guest-agent`, `kinedex-orchestrator`):** Çocuk süreç `stdout`/`stderr` akışları `Stdio::piped()` ile yakalanır, UTF-8 sınırlarına göre temizlenerek `WireMessage::ConsoleOutput` ile Host'a gönderilir (`4 KiB` parça / `64 KiB` tavan), `console-output.log` dosyasına yazılır ve `AnalysisReport.console_preview` olarak Markdown, HTML ve GUI'de gösterilir
- **Modüler Saf Rust Analizör (`pe.rs` & `report_html.rs`):** `#![forbid(unsafe_code)]` güvencesini koruyarak PE ayrıştırıcıyı `pe.rs` modülüne, self-contained HTML rapor motorunu `report_html.rs` modülüne ayırma; HTML zaman çizelgesine anlık `#kdx-search` metin araması ve olay kaynağı köken rozeti (`[ETW]`/`[HOOK]`/`[AGENT]`/`[NET]`/`[SIM]`) sütunu ekleme
- **Makine Dostu `doctor --json`, GUI Konsol Kartı & Zenginleştirilmiş Run Diff:** `kinedex doctor --json` ile JSON ortam/ekosistem raporu (`EcosystemTools` serde desteği), GUI **Rapor & Ekosistem** sekmesinde kopyalanabilir/açılabilir **Örnek Konsol Çıktısı (Stdout / Stderr)** kartı ve CLI `diff` + GUI **Run Diff** içinde `tags`, `ja3_hashes`, `http_requests` ve `mutexes_and_pipes` farkları

### Fixed
- **Orkestratör Dayanıklılığı & HTML Filtre Seçici Düzeltmesi:** Vaka klasörü yeniden kullanılmadan önce eski ekran görüntüsü, artifact, konsol günlüğü, PCAP ve suite JSON dosyalarını temizleyen `prepare_clean_run_dir`; başarısız `vm.start()` sonrası temizlik + snapshot kurtarma; `spawn_blocking` üzerinde bloklamayan VespDex/Banshee/AsphDex yürütme ve `report.html` içindeki global `tbody tr` yerine scoped `#kdx-timeline-body tr` filtre seçicisi + Authenticode sertifika dizini sınır denetimi (`cert_size >= 8` ve taşma kontrolü)
- **Tek Kaynaklı MITRE Taktik Eşleme:** GUI `analysis.rs` içindeki yinelenen `mitre_tactic` işlevi kaldırılarak `kinedex_analyzer::classify_mitre_tactic` ortak kaynağına bağlandı

## [1.1.0] - 2026-11-26
### Added
- **TLS JA3 MD5 Parmak İzi & HTTP/Mutex IOC Çıkarımı (`kinedex-network`, `kinedex-analyzer`):** Saf Rust RFC 1321 MD5 (`md5_hex`) ile standart 32 karakterli `ja3_hash` üretimi (`tls-sni:... ja3_hash=...`); `ExtractedIocs` altında yapısal `httpRequests`, `ja3Hashes` ve `mutexesAndPipes` (`\\.\pipe\...`, `Global\`/`Local\`) + MISP (`ja3-fingerprint-md5`, `mutex`), HTML, Markdown ve `iocs-defanged.txt` entegrasyonu
- **Kripto Algoritma Sabit Tarayıcısı (`KDX-STAT-010`) & 38 MITRE Kuralı:** `#![forbid(unsafe_code)]` altında AES Forward/Inverse S-Box, ChaCha20/Salsa20 (`expand 32-byte k`) ve SHA-256 sabit taraması (`detect_crypto_constants`); `KDX-DYN-036` (Windows `Services\*\ImagePath` & `AppInit_DLLs`) ve `KDX-NET-005` (şüpheli betik/C2 `User-Agent`) kuralları
- **Genişletilmiş Servis / AppInit Kalıcılığı (`kinedex-guest-agent`):** `HKLM\SYSTEM\CurrentControlSet\Services\*\ImagePath` (Win32 `CreateService` tespiti), `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs` + `LoadAppInit_DLLs` (`REG_DWORD` çözümü) ve tekil `kinedex-guest-agent` derlemesi için `Win32_Security` feature düzeltmesi
- **Toplu SOC İhracı (`--format all`) & Canlı Kural Yeniden Değerlendirme (`kinedex-cli`, `kinedex-gui`):** Ortak `render_all_soc_artifacts` ile 8 SOC dosyasını tek komut/düğmede üretme; `reevaluate_report` ve GUI **Aktif Olaylarda Test Et** ile VM'i yeniden başlatmadan yüklü vakada özel kuralları test etme + HTTP/JA3/Mutex ve Kripto Sabit panelleri

## [1.0.0] - 2026-11-26
### Added
- **Sandbox Yaşam Döngüsü Olgunluğu (`kinedex-vm`):** `SandboxPreset` analiz profilleri (`QuickTriage` 15s, `Standard` 45s, `DeepAnalysis` 120s, `OfflineStatic` 10s), QEMU `-qmp` TCP yaşam döngüsü kapatma (`qmp_capabilities` -> `quit`) ve Hyper-V / QEMU / VirtualBox / DryRun için canlı `verify_vm_prerequisites` ön-kontrol motoru
- **Genişletilmiş Windows Kalıcılık İzleme (`kinedex-guest-agent`):** 32-bit `WOW6432Node\...\Run` / `RunOnce`, `HKCU\Environment\UserInitMprLogonScript`, Active Setup `StubPath` ve IFEO `Debugger` registry izleme kancaları
- **36 Kurallık MITRE Paketi (`rules/default_rules.json`):** `KDX-DYN-030..035` eklendi (servis/süreç sonlandırma `taskkill`/`net stop`, COM Hijacking, WOW6432/Active Setup/Logon Script, PowerShell Logging/AMSI tahrifatı, `mavinject` ve WMI EventConsumer kalıcılığı)
- **Statik İmza Tarayıcısı (`KDX-STAT-009`) & Risk Skoru Dağılımı (`kinedex-analyzer`):** `#![forbid(unsafe_code)]` altında Cobalt Strike named pipe/`ReflectiveLoader`, Mimikatz (`gentilkiwi` + `sekurlsa::`/`lsadump::`), Meterpreter (`metsrv.dll` + `stdapi_`) ve fidye notu imzaları (`.pdb` ve temiz dosyalarda sıfır yanlış pozitif); `AnalysisReport.score_breakdown` (`ScoreContribution`) ile HTML, Markdown ve JSON'da puan şeffaflığı
- **CLI Profilleri & GUI Ön-Kontrol İş Akışı (`kinedex-cli`, `kinedex-gui`):** `analyze` / `batch` üzerinde `--profile <quick|standard|deep|offline>`, `--qemu-disk`, `--qemu-qmp`; `doctor --backend ...`; kalıcı GUI QEMU Disk/QMP ayarları, tek tıkla Intake analiz profili pill'leri, canlı VM Ön-Kontrol düğmeleri ve Dashboard **Risk Skoru Dağılımı** kartı

## [0.9.0] - 2026-11-25
### Added
- **Ağ Sinkhole Derinliği (`kinedex-network`):** DNS `A` yanında `AAAA` (IPv6) ve `TXT`/`HTTPS` (`NODATA` + `dns-qtype` telemetrisi) sorgu desteği; `HttpRequestInfo.body_preview` ile HTTP `POST` exfiltration gövde yakalama
- **Çok Formatlı Windows Sandbox Başlatıcısı (`kinedex-guest-agent`):** `.ps1` (`powershell.exe -Bypass -File`), `.bat`/`.cmd` (`cmd.exe /C`), `.vbs`/`.js`/`.jse`/`.wsf` (`wscript.exe`), `.hta` (`mshta.exe`), `.msi` (`msiexec.exe`), `.dll` (`rundll32.exe`) ve `.exe` yürütücü yönlendirmesi (`build_guest_sample_command`)
- **`.NET CLR`, Betik Analizi (`KDX-STAT-008`) & Veri Sızdırma (`KDX-NET-004`):** Data Directory `[14]` `.NET CLR` tespiti (`is_dotnet`) + obfuscator kontrolü, metin tabanlı zararlı betik tarayıcısı + statik Base64 çözümü (`.pdb`/temiz dosyalarda sıfır yanlış pozitif), DNS tüneli / HTTP `POST` exfiltration kuralı (`KDX-NET-004` — `T1048`) ve `@media print` destekli `report.html`
- **SOAR/SIEM JSON IOC Feed (`iocs.json`) & Timeline Köken Filtresi:** `render_iocs_json`, CLI `export --format iocs`, zenginleştirilmiş `batch-summary.json` (`tags`, `killChainStages`), Dashboard/IOC JSON düğmeleri, PE `.NET CLR` göstergesi ve GUI Zaman Çizelgesi `[ETW]`/`[HOOK]`/`[AGENT]`/`[NET]`/`[SIM]` kaynak filtresi

## [0.8.0] - 2026-11-25
### Added
- **Banner, `README.md` & Lisans Entegrasyonu:** Proje görsel kimliği için `assets/kinedex-banner.jpg` eklendi, `README.md` tüm `v0.8.0` yetenekleri + `ISC License` (`LICENSE`) bağlantısıyla yenilendi
- **Saf Rust PE Version Info (`PeVersionInfo`):** `#![forbid(unsafe_code)]` altında `.rsrc` `VS_VERSION_INFO` / `StringFileInfo` (`CompanyName`, `OriginalFilename`, `FileDescription`, `ProductName`, `FileVersion`) çıkarımı, `report.html` özeti ve GUI `PE & Stringler` kartı
- **Otomatik Davranışsal Etiketler & MITRE Kill-Chain Özeti:** Tetiklenen kurallar, çözülen Base64 komutlar ve karantina artifact'lardan deterministik yetenek etiketleri (`ransomware`, `dropper`, `c2-network`, `persistence`, `obfuscation`, `evasion` vb.) ile taktik bazlı Kill-Chain aşamaları (`AnalysisReport.tags`, `AnalysisReport.kill_chain`)
- **ATT&CK Navigator v4.5 & MISP Event JSON Dışa Aktarımı:** `render_attack_navigator_layer` (`attack-layer.json`), `render_misp_event` (`misp-event.json`), `report.html` içinde anlık `Blob` indirme düğmeleri, `export --format navigator|misp` ve GUI **Dashboard** / **IOC Özeti** düğmeleri
- **Tehdit Avı CLI (`kinedex search`) & GUI Geçmiş Etiket Filtresi:** Kayıtlı analizlerde `--query`, `--mitre`, `--tag`, `--imphash`, `--min-risk` ve `--json` ile çapraz vaka arama; GUI `Tarama Geçmişi` kartlarında davranışsal etiket pill'leri ve `Tag` / `MITRE ID` / `ImpHash` arama desteği

## [0.7.0] - 2026-11-25
### Added
- **PE TLS Callback, Packer Section & Timestomp (`KDX-STAT-007`):** `#![forbid(unsafe_code)]` altında Data Directory `[9]` TLS callback tespiti (`has_tls_callbacks`), bilinen packer/crypter section imzaları (`.upx`, `.aspack`, `.vmp`, `.themida`, `.enigma`, vb. → `packer_sections`) ve sahte/gelecek/milattan eski COFF derleme zamanı tespiti (`timestomp_hint`) + GUI `PE & Stringler` ve `report.html` uyarıları
- **Otomatik Base64 & PowerShell `-EncodedCommand` Çözücü (`kinedex-analyzer`):** Saf Rust RFC 4648 Base64 çözücü (`decode_base64`), çalışma zamanı PowerShell `-enc`/`-EncodedCommand` UTF-16LE/ASCII çözümleyici (`decode_encoded_commands`), statik string Base64 tarayıcısı (`StaticIndicators.decoded_payloads`), `kinedex-report.json` içinde `decodedCommands`, `report.html` tabloları ve GUI **Çözülen Komutlar** / **Çözülen Statik Base64 Yükleri** kartları
- **Karantinaya Alınan Bırakılan Artifact Transferi (`kinedex-protocol`, `kinedex-guest-agent`, `kinedex-orchestrator`):** Guest VM'den Host'a güvenli sınırlarla (`MAX_ARTIFACT_BYTES = 2 MiB`, `MAX_ARTIFACTS_PER_RUN = 8`) ham bayt transferi (`WireMessage::DroppedArtifact`), Host tarafında SHA-256 bütünlük doğrulaması, çalıştırılamaz `.kinedex-quarantine` uzantısıyla `runs/<case_id>/artifacts/` altına kayıt, `artifacts/manifest.json` dökümü ve `DryRun` simülasyon desteği
- **Karantina Görüntüleyici & Kalıcı Analist Notları (`kinedex-gui`):** `Rapor & Ekosistem` panelinde **Karantinaya Alınan Bırakılan Dosyalar** kartı (SHA-256 kopyalama + karantina klasörü açma) ve her analiz klasöründe (`analyst-notes.md`) kalıcı olarak saklanan/yüklenen çok satırlı Markdown **Analist Notları** düzenleyicisi

## [0.6.0] - 2026-11-25
### Added
- **Ağ Derinliği (`kinedex-network`):** TLS `ClientHello` **JA3** parmak izi (`parse_tls_client_hello`: TLS sürümü, şifre sayısı, uzantılar, eliptik eğriler, GREASE filtreleme) ve **HTTP** istek ayrıştırıcısı (`parse_http_request`: metot, yol, `Host` → otomatik `DnsQuery` IOC, `User-Agent`)
- **Ağ Sezgiselleri (`KDX-NET-002`, `KDX-NET-003`):** Shannon entropi + ünsüz/rakam tabanlı **DGA alan adı** tespiti (`T1568.002`) ve tekrarlayan DNS/TCP endpoint **C2 Beaconing** uyarısı (`T1071`)
- **Saf Rust PE Rich Header & Anti-VM (`KDX-STAT-006`):** `DanS..Rich` XOR çözümleyicisi ile `rich_hash` + `rich_entries` (`prod_id`, `build_id`, `count`), standart CRT ikililerinde yanlış pozitif üretmeyen Anti-VM / Anti-Debug statik kuralı (`T1497.001`)
- **Tek-Dosya HTML Hızlı İndirme & Rich Header Görünümü:** `report.html` üst kartında tarayıcıda anlık `Blob` indirme (`Defanged IOC`, `YARA`, `Sigma`) ve `PE & Stringler` panelinde **PE Rich Header** derleyici parmak izi tablosu
- **Özel Örnek Argümanları (`--arg`) & GUI Kural Oluşturucu:** CLI (`analyze --arg`) ve GUI (`Intake`) üzerinden örnek argüman aktarımı; `VM & Ayarlar` sekmesinde form tabanlı **Özel MITRE ATT&CK Kural Oluşturucu** (`rules/custom_rules.json` + sıcak yenileme)

### Fixed
- `OrchestratorEvent::SampleHashed` içindeki `static_pe` alanı `Box<PeMetadata>` olarak paketlenerek bellek boyutu ve `clippy::large_enum_variant` uyarısı giderildi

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
