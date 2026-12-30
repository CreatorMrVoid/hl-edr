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

---

## Tuning Kaydı #3 — `EDR-006` (Debian 12 `systemd --user` SSH Login False Positive)

* **Tarih:** 2026-12-30
* **Etkilenen Kural:** `rules/edr-006-fileless-exec.yml` (`T1620`)
* **Canlı Ortam Gözlemi:**
  * Debian 12 VDS üzerinde her meşru SSH oturum açılışında `pam_systemd`, `/usr/lib/systemd/systemd` (`systemd --user`) sürecini başlatıyor ve dahili olarak `memfd_create` çağırıyor.
  * Kuralda yalnızca `/usr/bin/systemd` hariç tutulduğu için her SSH girişinde yanlış `HIGH` alarm üretildi.
* **Uygulanan İyileştirme:**
  * `exclude.process.exe_in` listesine `/usr/lib/systemd/systemd` ve `/lib/systemd/systemd` eklendi; benign fixture setine bu senaryo eklendi.
* **Sonuç:** SSH oturumu kaynaklı FP **%100 → %0.0**.

---

## Tuning Kaydı #4 — `EDR-001` (Alpine Linux Container `/bin/busybox` Symlink Boşluğu)

* **Tarih:** 2026-12-30
* **Etkilenen Kural:** `rules/edr-001-container-shell.yml` (`T1059.004`)
* **Canlı Ortam Gözlemi:**
  * Alpine tabanlı container'larda `/bin/sh` ve `/bin/ash`, `/bin/busybox` dosyasına sembolik bağdır; Linux `auditd` `SYSCALL` kaydında çözümlenmiş `exe="/bin/busybox"` yazar.
* **Uygulanan İyileştirme:**
  * `process.exe_in` listesine `/bin/busybox` ve `/usr/bin/busybox` eklendi; malicious fixture setine Alpine busybox senaryosu eklendi.
* **Sonuç:** Alpine tabanlı medya/proxy container'larında shell tespiti sağlandı.

---

## Tuning Kaydı #5 — `EDR-001` (PostgreSQL Alpine `CMD-SHELL` Healthcheck FP Azaltma)

* **Tarih:** 2026-12-30
* **Etkilenen Kural:** `rules/edr-001-container-shell.yml` (`T1059.004`)
* **Canlı Ortam Gözlemi:**
  * `postgres:16-alpine` container'ındaki Docker `CMD-SHELL` healthcheck (`pg_isready -U <user> -d <db>`) her 5 saniyede bir `/bin/sh` (`/bin/busybox`) çalıştırdığı için 5 dakikalık cooldown doldukça sürekli `EDR-001` alarmı üretiyordu.
* **Uygulanan İyileştirme:**
  * Tüm container'ı istisnaya almak yerine `edr-engine`'e `exclude.process.cmdline_regex_in` desteği eklendi ve yalnızca tam sabitlenmiş (anchored) `^(/bin/sh|/bin/ash|sh) -c pg_isready( -(U|d|h|p) [A-Za-z0-9_.-]+| -q)*$` kalıbı hariç tutuldu.
  * Kabuk metakarakterleri (`;`, `&&`, `|`, `$()`) eşleşmeye dahil edilmediği için saldırganın healthcheck komutunu taklit ederek kuralı atlatması engellendi; bu senaryo için hem benign hem command-injection bypass malicious fixture testi eklendi.
* **Sonuç:** PostgreSQL healthcheck FP oranı **%100 → %0.0**; bypass girişiminde TP **%100.0**.
