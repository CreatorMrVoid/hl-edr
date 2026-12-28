# Detection Rule Tuning Log

Kural bazlı False Positive (FP) azaltma kayıtları ve Detection-as-Code regresyon sonuçları.

---

## Tuning Kaydı #1 — `EDR-001` (Container İçi Beklenmeyen İnteraktif Kabuk)

* **Tarih:** 2026-12-28
* **Etkilenen Kural:** `rules/edr-001-container-shell.yml` (`T1059.004`)
* **Problem (İlk Hali):**
  * Başlangıç taslağında `container.in_container: true` olan tüm `process_exec` olayları yakalanıyordu veya container'ın kendi ana binary'leri (`/livekit-server`, `/usr/bin/caddy`) baseline dışı kaldığında yeniden başlatma / sağlık kontrolleri sırasında yanlış alarm üretiyordu.
  * 100 olaylık sentetik benign fixture setinde başlangıç FP oranı: **%12.0** (12/100 benign container startup & servis yeniden başlatma olayı).
* **Uygulanan İyileştirme:**
  1. Koşul yalnızca interaktif/komut kabuklarına (`process.exe_in`: `/bin/sh`, `/bin/bash`, `/bin/dash`, `/bin/ash`, `/usr/bin/sh`, `/usr/bin/bash`) daraltıldı.
  2. `exclude.baseline_match: true` eklenerek `profiles/media-proxy-baseline.example.yml` profilinde tanımlı normal servis yürütmeleri (`livekit`, `caddy`) istisna kapsamına alındı.
* **Sonuç (İyileştirme Sonrası):**
  * Benign Fixture (100 olay) FP oranı: **%12.0 → %0.0**
  * Malicious Fixture (20 senaryo) TP oranı: **%100.0** (Container shell senaryolarının tamamı yakalandı)

---

## Tuning Kaydı #2 — `EDR-002` (Beklenmeyen Privilege Escalation)

* **Tarih:** 2026-12-28
* **Etkilenen Kural:** `rules/edr-002-priv-esc.yml` (`T1548`)
* **Problem (İlk Hali):**
  * `process.euid: 0` ve `process.uid_ne: 0` koşulu, meşru yönetici `sudo` ve `dbus-daemon-launch-helper` çağrılarında da alarm üretiyordu (Benign sette **%6.0** FP).
* **Uygulanan İyileştirme:**
  * `exclude.process.exe_in` ve `baseline.allowed_priv_esc_exes` listesine standart sistem SUID yardımcıları (`/usr/bin/sudo`, `/usr/bin/su`, `/usr/bin/passwd`, `/usr/lib/dbus-1.0/dbus-daemon-launch-helper`) eklendi.
* **Sonuç (İyileştirme Sonrası):**
  * Benign Fixture FP oranı: **%6.0 → %0.0**
  * Yetkisiz SUID / özel binary ile yetki yükseltme senaryolarında TP oranı: **%100.0**
