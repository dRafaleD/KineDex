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

## Sprint 3 — Gerçek VM, ETW ve Operasyon (`v0.4.0`)
- [x] `scripts/setup-hyperv-sandbox.ps1` ile otomatik Hyper-V izole `Internal` switch (`KineDex-Isolated`), host-only IP ve snapshot doğrulama (`-DryRun` destekli)
- [ ] Gerçek zamanlı Windows ETW (`Kernel-Process`, `Kernel-File`, `Kernel-Registry`, `Kernel-Network`, `DNS-Client`)
- [ ] VM içi periyodik ekran görüntüsü yakalama (`runs/<case_id>/screenshots/`)
