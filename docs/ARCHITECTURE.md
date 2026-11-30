# KineDex Mimari Tasarımı

## 1. Güvenlik ve İzolasyon İlkeleri

1. **Host Üzerinde Sıfır Çalıştırma:** `kinedex-orchestrator` örnek dosyanın yalnızca SHA-256 özetini ve baytlarını okur; dosyayı Host üzerinde asla `Command` veya `LoadLibrary` ile çalıştırmaz.
2. **Önce Snapshot Geri Yükleme:** Her gerçek VM analizinden önce temiz snapshot'a dönüş zorunludur. Analiz süresi dolduğunda veya hata oluştuğunda VM zorla kapatılır (`stop`) ve tekrar temiz snapshot'a alınır.
3. **Varsayılan Kapalı Ağ:** Zararlı yazılım gerçek internete çıkamaz. İzole Host-Only / Internal Switch ağı üzerinde `kinedex-network` DNS (`A`/`AAAA`/`TXT`/`HTTPS`) ve TCP/HTTP/HTTP2-`h2c`/WebSocket/TLS/opsiyonel DoT sinkhole isteklerini karşılar; DNS hex/base64url exfiltration çözümü (`dns-exfil:`), çoklu hedef `SweepTracker` (`port-sweep:`), cleartext kimlik tespiti (`net-cred-exfil:`), TLS `ClientHello` **JA3** & **FoxIO JA4** parmak izi, SNI ve HTTP `Host` / `User-Agent` / `POST` body önizlemelerini ayrıştırarak olay üretir.
4. **Sınırlandırılmış IPC Protokolü:** Guest'ten gelen her telemetri mesajı boyut limitine ve UTF-8/tek satır sanitizasyonuna tabi tutulur; bozuk veya taşma amaçlı mesajlar Host'u çökertemez.

## 2. Host ↔ Guest Protokolü (`kinedex-protocol`)

İletişim uzunluk-önekli veya satır-sonlu (`NDJSON`) TCP/VirtIO çerçeveleri üzerinden yürür:

1. `AgentHello`: Guest VM açılınca Host'a bağlanır (`agent_version`, `os_arch`, `hostname`).
2. `ExecuteSample`: Host örnek baytlarını (veya staging adını), SHA-256 doğrulamasını ve `ExecutionPolicy` (timeout, gizli pencere, `--arg` argümanları) bilgilerini gönderir.
3. `TelemetryBatch`: Guest çalışma süresince yakaladığı `TelemetryEvent` kayıtlarını periyodik olarak Host'a akıtır.
4. `ScreenshotFrame`: Guest GDI masaüstü yakalamasından üretilen RGB24 BMP karelerini sınırlandırılmış boyutta Host'a (`runs/<case_id>/screenshots/frame_NNN.bmp`) aktarır.
5. `DroppedArtifact`: Guest içinde bırakılan yürütülebilir/betik dosyaların ham baytlarını boyut ve sayı sınırları (`MAX_ARTIFACT_BYTES = 2 MiB`, `MAX_ARTIFACTS_PER_RUN = 8`) içinde SHA-256 özetiyle Host'a aktarır. Host SHA-256 doğrulamasından sonra dosyayı çalıştırılamaz `.kinedex-quarantine` uzantısıyla `runs/<case_id>/artifacts/` altına yazar ve `artifacts/manifest.json` listesini günceller.
6. `ConsoleOutput`: Çalıştırılan örneğin `stdout`/`stderr` çıktılarını tek satır/UTF-8 sanitizasyonu ve taşma sınırlarıyla (`4 KiB` parça / `64 KiB` çalışma tavanı) Host'a akıtır; `console-output.log` ve `AnalysisReport.console_preview` olarak saklanır.
7. `ExecutionFinished` / `Heartbeat`: Örnek sonlandığında veya timeout dolduğunda durum bildirir.

Orkestratör her yeni çalışmadan önce hedef çıktı dizinindeki eski ekran görüntüleri, karantina kalıntıları, PCAP/konsol günlükleri ve suite JSON dosyalarını `prepare_clean_run_dir` ile temizler; VM başlatma hatalarında stop + snapshot geri dönüşü uygular ve kardeş araçları `tokio::task::spawn_blocking` içinde çalıştırır.

## 3. VespDex & AsphDex Ekosistem Uyumu (`kinedex-ecosystem`)

KineDex, doğrudan **VespDex v1 Capture** formatında çıktı üretir:
- `schemaVersion`: `1`
- `caseId`: `1..=64` ASCII `[A-Za-z0-9_-]`
- `sampleSha256`: 64 karakter küçük harf hex
- `source`: örn. `kinedex-hyperv` veya `kinedex-dry-run`
- `events`: `process-start`, `file-write`, `registry-write`, `network-connection`, `dns-query`
- `detail`: boş olmayan, tek satır, en fazla 1024 UTF-8 bayt
- `processGuid` / `parentProcessGuid`: süslü parantezsiz küçük harf UUID/GUID
- En fazla 2.000 olay, artan zaman damgası (RFC 3339) sırası

Bu sayede KineDex'in ürettiği `capture.json` doğrudan:
- `vespdex capture.json --output behavior.json` ile VespDex'e (`VespDexBehaviorSummary` & `--validate` doğrulamasıyla),
- `behavior.json` ve `asphdex-static.json` üzerinden **AsphDex** (`--behavior`) korelasyonuna,
- Ağ olayları üzerinden **Banshee**'ye (`banshee-iocs.json`, `behavior v1` / `extract`) aktarılabilir.

## 4. Modüler Saf Rust PE Derin Analizi & Tespit Dışa Aktarımı (`kinedex-analyzer`)

`#![forbid(unsafe_code)]` güvencesiyle `lnk.rs`, `pe.rs`, `scoring.rs`, `ioc.rs`, `correlation.rs`, `report_html.rs`, `export.rs` ve `rules.rs` alt modüllerine ayrılan analizör; MS-SHLLINK `.lnk` ikili kısayolları (`KDX-STAT-013`), `IMAGEHLP` PE `CheckSum` doğrulaması, `DllCharacteristics` güvenlik mitigasyonları (`ASLR`/`DEP`/`CFG`), `AddressOfEntryPoint` kod bölümü ve `RWX` doğrulaması, Data Directory `[0]` Export Table + Export Forwarder (`forwarded_exports`), Data Directory `[1]` Import Table (`PE32` / `PE32+`), Data Directory `[13]` Delay-Load Import Table (`delay_imports`, RVA ve legacy VA desteği), taşma korumalı sınır doğrulamasına (`cert_size >= 8` + `checked_add`) sahip Data Directory `[4]` Authenticode Sertifika Tablosu, Data Directory `[9]` TLS Directory, Data Directory `[14]` `.NET CLR` (`is_dotnet`), bilinen packer / `.NET` obfuscator / boş veya EOF dışı kesik bölüm (`truncated_sections`), imzasız PE kimlik taklidi (**Masquerading** — `KDX-STAT-012`), overlay gömülü yük (`MZ`/`ZIP`/`MSCF`/`7z`/`RAR`/`GZip`), zararlı/sıkıştırılmış betik, statik aile imzaları, kripto sabitleri ve enjeksiyon/EP anomalisi (`KDX-STAT-007..013`), COFF `TimeDateStamp` timestomp sezgisi, CodeView `RSDS` `.pdb` yolu, `.rsrc` `VS_VERSION_INFO` (`PeVersionInfo`), `DanS..Rich` **PE Rich Header** (`rich_hash`, `rich_entries`), Overlay boyutu/entropisi (`KDX-STAT-005`), Anti-VM/Anti-Debug izleri (`KDX-STAT-006`) ve normalize edilmiş `dll_stem.func` dizisinden `SHA-256` **Import Hash** (`import_hash`) üretir; VM gerektirmeyen salt-okunur `triage_sample` (`tags`, `kill_chain`, `capabilities`) ve `replay_capture_file` (`kinedex replay`) akışlarını da destekler. Saf Rust RFC 4648 Base64 dekoderi hem statik stringler ve betikler içindeki gizli yükleri (`StaticIndicators.decoded_payloads`) hem de PowerShell `-EncodedCommand` UTF-16LE/ASCII komutlarını (`AnalysisReport.decoded_commands`) otomatik çözer. Dinamik kural motoru **75 yerleşik JSON MITRE ATT&CK kuralı** (`rules/default_rules.json`), `DynamicProfile` & 4 çok olaylı **Drop-and-Execute / Süreç Soyu / Uyku-Evasion / Ransomware+ShadowCopy Korelasyonu** (`KDX-DYN-062..064`, `KDX-DYN-069`), GUI Rule Builder ve `reevaluate_report` ile yönetilen `rules/custom_rules.json`, **DGA** (`KDX-NET-002`), istatistiksel **C2 Beaconing** (`KDX-NET-003`), **DNS Tüneli / HTTP Exfiltration** (`KDX-NET-004`), **C2 User-Agent** (`KDX-NET-005`), **SOCKS/Tor/SMTP/Raw C2** (`KDX-NET-006`), **DoH/RDP/SMB/SSH** (`KDX-NET-007`), **HTTP Auth/Cookie & Proxy/RDP Sabotajı** (`KDX-NET-008`), **Port Sweep** (`KDX-NET-009`), **DNS Exfil / Cleartext Creds** (`KDX-NET-010`) ve **h2c/WebSocket/DoT** (`KDX-NET-011`) sezgiselleri, yapısal HTTP/JA3 MD5/FoxIO JA4/Mutex-Pipe IOC çıkarımı, davranışsal etiketler (`tags`), **Kapasite Matrisi** (`capabilities`), taktik bazlı **MITRE Kill-Chain** özeti (`kill_chain`) ve puan şeffaflığı sunan **Risk Skoru Dağılımı** (`score_breakdown`) ile çalışır; ortak `merge_sarif_reports` birleştiricili **OASIS SARIF v2.1.0**, **ATT&CK Navigator v4.5**, **MISP Event JSON**, **SOAR/SIEM IOC JSON**, `STIX 2.1`, **YARA** (sentetik tanı metinlerinden arındırılmış `render_yara_rule`), **Sigma YAML**, Defanged IOC, Markdown (`export --format all` ile 9'lu paket) ve `#kdx-timeline-body` / `#kdx-search` + `#kdx-sev-filters` / `#kdx-origin-filters` + konsol önizlemeli `@media print` destekli `report.html` üretir.

## 5. Aşamalı Guest Telemetri Mimarisi (`kinedex-guest-agent`)

- **Faz 1 (Temel):** `.exe`, `.ps1`, `.bat`/`.cmd`, `.vbs`/`.js`/`.hta`, `.msi` ve `.dll` çok formatlı başlatma + Win32 Job Object yalıtımı, `Stdio::piped()` ile sınırlı canlı `stdout`/`stderr` akışı (`drain_console_tasks`), bırakılan dosya/betik/kısayol/çekirdek sürücüsü (`.sys`) SHA-256 özeti + karantina aktarımı, `SocketTracker` (`GetExtendedTcpTable` -> `raw-ip-socket:`), `ServiceTracker` (`service-create:`), `NamedPipeTracker` ile temel dışı yeni isimlendirilmiş kanallar (`\\.\pipe\*`), Startup klasörleri / `System32\Tasks` / `hosts` dosya izleme, `REG_MULTI_SZ` UTF-16LE çözümlemesiyle (`decode_registry_value_bytes`) `Winlogon` / `IFEO` / `WOW6432Node` / `Active Setup` / `UserInitMprLogonScript` / `ms-settings` & `mscfile` UAC / `AppInit_DLLs` / `Services\*\ImagePath` / `Control\Lsa` / `Print\Monitors\*\Driver` / `HKCU\Software\Classes\CLSID\...\InprocServer32` registry izleme, GDI periyodik ekran yakalama ve canlı TCP akışı (`Win32_Security` & `Win32_NetworkManagement_IpHelper` dahil tekil derleme uyumlu).
- **Faz 2 (ETW — `v0.4.0..v2.1.0`):** `windows` (`Win32_System_Diagnostics_Etw`) ile `Microsoft-Windows-Kernel-Process` (`ProcessStart`/`ProcessStop`/`ImageLoad`), `Kernel-File`, `Kernel-Registry`, `Kernel-Network`, `DNS-Client`, `GUID_AMSI` (`1101`) ve `GUID_POWERSHELL` (`ModuleLogging 4103` & `ScriptBlockLogging 4104`) oturumları + yönetici yetkisi olmayan ortamlarda zarif geri düşüş (`GuestAgent` izleme devam eder).
- **VM & GUI Orkestrasyonu (`kinedex-vm`, `kinedex-orchestrator`, `kinedex-gui`):** `HyperVBackend`, `QemuBackend` (QMP TCP `-qmp` kapatma + `qemu-img snapshot -a`), `VirtualBoxBackend` (`HostOnlySinkhole` altında otomatik `:53`/`:80`/`:443`/`:853` DoT türetimi) ve `DryRunBackend`; `SandboxPreset`, `verify_vm_prerequisites`, `--smart-idle` ve VM gerektirmeyen CLI/GUI `capture.json` replay akışı.
