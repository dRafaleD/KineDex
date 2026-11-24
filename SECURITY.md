# Güvenlik Politikası (Security Policy)

## İzolasyon İlkeleri
1. **Host Üzerinde Sıfır Çalıştırma:** KineDex, analiz edilen örnekleri Host makinede asla çalıştırmaz; yalnızca baytları okuyup SHA-256 ve statik PE/string incelemesi yapar.
2. **Guest Ajan Güvenlik Kilidi:** `kinedex-agent.exe` yalnızca `--i-am-inside-isolated-vm` parametresi açıkça verildiğinde çalışır. Bu ikiliyi **asla** ana işletim sisteminizde çalıştırmayın.
3. **Ağ İzolasyonu:** Gerçek zararlı yazılım analizi yalnızca internete kapalı **Internal / Host-Only** sanal anahtar üzerinde yapılmalıdır.
4. **Sınırlandırılmış Ayrıştırıcılar:** `kinedex-analyzer` (`#![forbid(unsafe_code)]`) ve `kinedex-protocol` (`MAX_IPC_FRAME_BYTES = 16 MiB`), güvenilmeyen dosya ve VM çerçevelerine karşı boyut sınırlarıyla korunur.

## Güvenlik Açığı Bildirimi
Bir güvenlik zafiyeti tespit ederseniz, herkese açık bir Issue açmak yerine doğrudan proje yöneticisiyle özel olarak iletişime geçin.
