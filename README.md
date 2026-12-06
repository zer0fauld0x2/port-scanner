<div align="center">

# 🔍 Zer0FaulT — Gelişmiş Port Tarama Aracı

**Zer0FaulT Port Scanner** — Python ile yazılmış, interaktif menü tabanlı,
multithread destekli ağ keşfi ve port tarama aracı.

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Linux-success?logo=linux&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-yellow)
![Made With](https://img.shields.io/badge/Made%20with-❤️%20%26%20nmap-red)

</div>

---

## 📖 Hakkında

**Zer0FaulT**, sızma testi (penetration testing) ve ağ keşfi görevleri için
geliştirilmiş interaktif bir port tarama aracıdır. Orijinal basit `os.system`
tabanlı betikten ilham alarak; güvenli subprocess kullanımı, multithread
tarama, banner grabbing, CIDR desteği ve rapor kaydetme özellikleriyle
yeniden yazılmıştır.

> ⚠️ **Yasal Uyarı:** Bu araç **yalnızca eğitim ve yetkili sızma testi**
> amaçlarıyla kullanılmalıdır. Taramaya **yetkili olmadığınız** sistemlerde
> kullanmak yasalara aykırıdır. Kullanımın sonuçlarından kullanıcı
> sorumludur. --- **Zer0FaulT**, bu sorumluluğu kabul etmez.

---

## ✨ Özellikler

| # | Mod | Açıklama |
|---|-----|----------|
| 1 | ⚡ Hızlı Tarama | Multithread TCP connect taraması + banner grabbing |
| 2 | 🛠 Servis / Versiyon | `nmap -sS -sV` ile servis ve sürüm tespiti |
| 3 | 💻 İşletim Sistemi | `nmap -O` ile OS parmak izi |
| 4 | 🔥 Agresif Tarama | `nmap -A -T4` (OS + versiyon + script + traceroute) |
| 5 | 🌐 Tam Port Taraması | `nmap -p-` ile 65535 portun tamamı |
| 6 | 📡 Canlı Host Keşfi | `nmap -sn` ile subnet ping sweep |
| 7 | 🐞 Zafiyet Taraması | `nmap --script vuln` ile bilinen zafiyet kontrolü |
| 8 | 📊 UDP Taraması | `nmap -sU` ile top 100 UDP portu |
| 9 | 🗺 Traceroute | Hedefe giden ağ yolunu gösterir |

**Ek yetenekler:**
- 🔒 Komut enjeksiyonuna karşı güvenli `subprocess` + input doğrulama
- 🧵 300 eşzamanlı iş parçacığı ile hızlı TCP tarama
- 🏷 Açık portlardan otomatik banner yakalama (HTTP, SSH, FTP, MySQL...)
- 🌍 IP / hostname / CIDR (`192.168.1.0/24`) desteği
- 📝 Zaman damgalı TXT rapor kaydetme
- 🎨 Rich tabanlı renkli tablo çıktısı (kurulu değilse düz metne düşer)
- ⌨️ Ctrl+C ile temiz çıkış

---

## 🚀 Kurulum

```bash
git clone https://github.com/KULLANICI_ADIN/Zer0FaulT-Scanner.git
cd Zer0FaulT-Scanner

# Bağımlılıklar
sudo apt update && sudo apt install nmap -y
pip install rich   # opsiyonel — tablo görünümü için

chmod +x scanner.py
