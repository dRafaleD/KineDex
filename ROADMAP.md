# KineDex Yol Haritası (Roadmap)

KineDex, **Dex Ekosistemi** (AsphDex · KineDex · VespDex · Banshee) içinde dinamik zararlı yazılım analizi ve izole VM orkestrasyonu katmanını üstlenir.

## v0.1.0 (Tamamlandı)
- 9 crate'lik modüler Rust workspace (`protocol`, `ecosystem`, `analyzer`, `vm`, `network`, `orchestrator`, `guest-agent`, `cli`, `gui`)
- VespDex v1 `capture.json` üretimi, 4 MiB şema doğrulaması ve otomatik `behavior.json` entegrasyonu
- AsphDex temalı DX12 `eframe` masaüstü GUI (4 tema, maske logosu, gömülü `.ico`, 180° tehdit kadranı, olay inceleyici, CSV dışa aktarma, tarama geçmişi)
- Host-side UDP DNS + TCP/HTTP sinkhole ve Win32 Job Object + süreç/dizin/registry izleyici

## Sprint 1 — Düzenleme ve Analist UX (`v0.2.0-dev`)
- [x] GitHub Actions CI, `ROADMAP.md`, `CHANGELOG.md`, `SECURITY.md`
- [x] Orkestratörde güvenli analiz iptali (`CancellationHandle` → VM durdur & snapshot geri yükle)
- [x] `kinedex-gui` modüler `panels/` refaktörü
- [x] Gerçek çok seviyeli tıklanabilir Process Ağacı (süreç bazlı olay filtreleme)
- [x] Üst barda `TR | EN` dil geçişi

## Sprint 2 — Tespit Motoru ve Ağ Derinliği (`v0.3.0`)
- [ ] Harici TOML/JSON kural motoru (`rules/`) + 15+ Windows LOLBin / ransomware / persistence kuralı
- [ ] TLS `ClientHello` SNI çıkarımı ve Wireshark uyumlu `.pcap` kaydı (`runs/<case_id>/network.pcap`)
- [ ] Gelişmiş görsel `report.html` (SVG kadran, ağaç özeti, IOC kopyalama)

## Sprint 3 — Gerçek VM, ETW ve Ekran Görüntüsü (`v0.4.0`)
- [ ] Gerçek zamanlı Windows ETW (`Kernel-Process`, `Kernel-File`, `Kernel-Registry`, `Kernel-Network`, `DNS-Client`)
- [ ] VM içi periyodik ekran görüntüsü yakalama (`runs/<case_id>/screenshots/`)
- [ ] `scripts/setup-hyperv-sandbox.ps1` ile otomatik Hyper-V izole switch & snapshot doğrulama
