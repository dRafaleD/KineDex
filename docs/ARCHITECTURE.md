# KineDex Mimari Tasarımı

## 1. Güvenlik ve İzolasyon İlkeleri

1. **Host Üzerinde Sıfır Çalıştırma:** `kinedex-orchestrator` örnek dosyanın yalnızca SHA-256 özetini ve baytlarını okur; dosyayı Host üzerinde asla `Command` veya `LoadLibrary` ile çalıştırmaz.
2. **Önce Snapshot Geri Yükleme:** Her gerçek VM analizinden önce temiz snapshot'a dönüş zorunludur. Analiz süresi dolduğunda veya hata oluştuğunda VM zorla kapatılır (`stop`) ve tekrar temiz snapshot'a alınır.
3. **Varsayılan Kapalı Ağ:** Zararlı yazılım gerçek internete çıkamaz. İzole Host-Only / Internal Switch ağı üzerinde `kinedex-network` DNS ve TCP/HTTP sinkhole istekleri karşılar ve olay üretir.
4. **Sınırlandırılmış IPC Protokolü:** Guest'ten gelen her telemetri mesajı boyut limitine ve UTF-8/tek satır sanitizasyonuna tabi tutulur; bozuk veya taşma amaçlı mesajlar Host'u çökertemez.

## 2. Host ↔ Guest Protokolü (`kinedex-protocol`)

İletişim uzunluk-önekli veya satır-sonlu (`NDJSON`) TCP/VirtIO çerçeveleri üzerinden yürür:

1. `AgentHello`: Guest VM açılınca Host'a bağlanır (`agent_version`, `os_arch`, `hostname`).
2. `ExecuteSample`: Host örnek baytlarını (veya staging adını), SHA-256 doğrulamasını ve `ExecutionPolicy` (timeout, gizli pencere, argümanlar) bilgilerini gönderir.
3. `TelemetryBatch`: Guest çalışma süresince yakaladığı `TelemetryEvent` kayıtlarını periyodik olarak Host'a akıtır.
4. `ExecutionFinished` / `Heartbeat`: Örnek sonlandığında veya timeout dolduğunda durum bildirir.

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
- `vespdex capture.json --output behavior.json` ile VespDex'e,
- `behavior.json` üzerinden **AsphDex**'e,
- Ağ olayları üzerinden **Banshee**'ye aktarılabilir.

## 4. Aşamalı Guest Telemetri Mimarisi (`kinedex-guest-agent`)

- **Faz 1 (Temel):** Süreç başlatma (`CreateProcess` / Job Object), alt süreç takibi ve canlı TCP akışı.
- **Faz 2 (ETW):** `ferrisetw` / `windows` crate'leri ile `Microsoft-Windows-Kernel-Process`, `Kernel-File`, `Kernel-Registry`, `Kernel-Network` ve `DNS-Client` oturumları.
- **Faz 3 (API Hook):** `retour` tabanlı `cdylib` DLL ile bellek enjeksiyonu ve şifreleme API'lerinin argüman yakalaması + bellek dökümü.
