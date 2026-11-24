# Changelog

Tüm önemli KineDex değişiklikleri bu dosyada belgelenir.

## [Unreleased]
### Added
- GitHub Actions Windows CI iş akışı (`.github/workflows/ci.yml`)
- `ROADMAP.md`, `CHANGELOG.md` ve `SECURITY.md` proje belgeleri
- Orkestratörde güvenli analiz iptali (`CancellationHandle`, `Orchestrator::run_cancellable`) ve GUI'de `İPTAL`/`CANCEL` düğmesi
- Modüler `kinedex-gui` mimarisi (`app.rs`, `i18n.rs`, `panels/`), çok seviyeli tıklanabilir Process Ağacı (süreç bazlı olay filtreleme) ve üst barda `TR | EN` dil seçimi

## [0.1.0] - 2026-11-24
### Added
- 9 crate'lik Rust workspace mimarisi (`kinedex-protocol`, `kinedex-ecosystem`, `kinedex-analyzer`, `kinedex-vm`, `kinedex-network`, `kinedex-orchestrator`, `kinedex-guest-agent`, `kinedex-cli`, `kinedex-gui`)
- AsphDex uyumlu masaüstü GUI (`eframe` + `wgpu` DX12, 4 tema, maske logosu, gömülü `.ico`, 180° tehdit kadranı, canlı olay inceleyici, CSV dışa aktarma, tarama geçmişi)
- Saf Rust PE ön-analiz, ASCII/UTF-16LE string & şüpheli Win32 API tarayıcı, MITRE ATT&CK kural motoru ve tek dosya `report.html`
- VespDex v1 `capture.json` uyumluluğu ve otomatik `behavior.json` üretimi
- Windows taşınabilir paketleme betiği (`scripts/package-windows.ps1`)
