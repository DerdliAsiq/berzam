# Berzam: analiz ve plan (v0.2 yazıldı, v0.3 için START bekleniyor)

## Amaç

Ağ bilgisi olmayan birinin de sonucunu anlayabileceği, çok dilli ve hızlı bir port tarayıcı.
Rust ile yazılacak, açık kaynak olacak. Hedef: Kali Linux araç listesine girmek.

## Analiz

| Araç | Güçlü yanı | Bize etkisi |
|---|---|---|
| Nmap | Doğruluk, servis ve işletim sistemi tespiti, betikler | İlk sürümlerde derinlikte yarışmayız |
| Masscan | Geniş ağlarda ham hız | Ham hızda yarışmayız |
| RustScan | Rust ile yazılmış, hızlı, **Kali'de zaten var** (2.4.1) | "Rust ile hızlı tarayıcı" tek başına yeni bir şey değil |
| naabu | Hızlı port keşfi, diğer güvenlik araçlarıyla zincirleme | Aynı alan dolu |

**En önemli sonuç:** Kali, başvurularda aracın mevcut araçlarla çakışıp çakışmadığına bakıyor.
Bu yüzden öne çıkaracağımız özellik hız değil, **kullanıcının dilinde açıklama** olmalı.
Hız ise ölçerek kanıtlayacağımız ikinci özellik olacak.
Nmap'in grafik arayüzü Zenmap'in arayüzü bazı dillere çevrilmiş durumda, yani "Nmap'te hiç dil desteği yok" demek doğru olmaz.
Bizim farkımız: **komut satırında, her sonucu kullanıcının dilinde sade biçimde açıklamak.**
Yaptığımız aramada bunu yapan bir araç bulamadık; bu, böyle bir araç olmadığının kanıtı değil.

## Yaklaşımlar

| Yaklaşım | Artısı | Eksisi |
|---|---|---|
| **A. Kendi Rust motorumuz + açıklama katmanı (öneri)** | Tek kurulum, bağımsız araç, hız bizim elimizde | Daha fazla iş |
| B. Nmap çıktısını açıklayan ek araç | En az iş, Nmap'in doğruluğu | Nmap'e rakip değil, hız kazancı yok |
| C. Baştan tam Nmap alternatifi | En iddialı | Kapsam çok büyük, ilk sürüm çıkmayabilir |

## Örnek çıktı (hedef görünüm)

```
$ berzam 192.168.1.10 --lang tr

PORT     DURUM   SERVİS  AÇIKLAMA
22/tcp   açık    ssh     Bilgisayara uzaktan komut satırıyla bağlanma
80/tcp   açık    http    Şifrelenmemiş web sayfası sunuluyor

2 açık port bulundu. Açık port tek başına güvenlik açığı demek değildir.
Ayrıntı için: berzam --explain 22 --lang tr
```

## Sürümler

### v0.1: kullanılabilir çekirdek
- TCP connect taraması (root gerektirmez), eşzamanlılık sınırı ve zaman aşımı ayarı
- Hedef: IP, alan adı, CIDR. Port: tek, liste, aralık
- Durumlar: açık, kapalı, filtreli
- Banner okuma. Hedeften gelen metin güvenilmez sayılır ve terminal kontrol karakterleri temizlenir
- Servis adları elle derlenmiş yaygın adlardır (Nmap dosyalarından alınmaz; hepsi IANA adı değildir)
- Açıklamalar: en yaygın yaklaşık 100 port
- Diller: Türkçe, Azerbaycanca, İngilizce. `--lang` veya sistem dilinden
- Okunaklı tablo ve `--json`

### v0.2: hız ve derinlik
- SYN taraması (`CAP_NET_RAW` veya root ister, yoksa connect taramasına döner)
- Kendi küçük servis tanıma dosyamız
- Yeni diller (topluluk katkısıyla)

### Sonraya bırakılanlar
UDP taraması, işletim sistemi tespiti, betik/eklenti sistemi, grafik arayüz.

### v0.2 ölçümü (13.12.2026)

Aynı bilgisayarda iki yalıtılmış sanal ağ uç noktası, 65.535 port, 10 açık port, her ölçüm tek sefer.
Her taramada 10 açık portun hepsi bulundu. Gerçek ağda ve RustScan ile ölçülmedi.
"nmap ayarlı": `--min-rate 10000 --max-retries 1`. Gecikme ve kayıp `tc netem` ile üretildi.

| Senaryo | berzam | berzam `--syn` | `nmap -sS -T4` | nmap ayarlı |
|---|---|---|---|---|
| Temiz ağ | 1,9 sn | 9,9 sn | 1,6 sn | 0,6 sn |
| 40 ms gecikme, %1 kayıp | 8,1 sn | 10,0 sn | 103 sn | 6,9 sn |
| Açık olmayan her port sessiz (güvenlik duvarı) | 198 sn | 16,4 sn | 88 sn | 13,4 sn |

**Sonuç:** berzam şu anda ayarlı nmap'ten hızlı **değil**. Kayıplı ve güvenlik duvarlı senaryolarda
yalnızca nmap'in `-T4` ayarından hızlı. Kali başvurusunda "nmap'ten hızlı" denmemeli.

### Gerçek makinede ölçüm (13.12.2026, `bench/laptop.py`)

Dizüstünde `127.0.0.2`, 65.535 port, tek sefer. Ağ kartı ve gerçek ağ devrede değildir.
Her senaryoda `berzam`, `berzam --syn` ve ayarlı nmap aynı sayıda açık port buldu.

| Senaryo | berzam | berzam `--syn` | nmap ayarlı |
|---|---|---|---|
| Kural yok | 1,8 sn | 8,1 sn | 0,3 sn |
| 3 port engelli | 1,9 sn | 9,9 sn | 0,5 sn |
| Açık olmayan her port sessiz | 198 sn | 16,4 sn | 13,3 sn |

Temiz ağda `--syn` daha yavaş, çünkü hız sınırı (saniyede 10.000 paket) 65.535 port için
en az yaklaşık 6,5 saniye demek.

## v0.3 planı (START bekliyor)

Kaynak: yalnızca belgeler okunarak yapılmış harici bir inceleme ve gerçek makine testi.

### Yapılacaklar, sırayla

1. ✅ `git init`, ilk commit ve **v0.2.0** etiketi yapıldı. v0.1 kodu üzerine yazıldığı için etiketlenemedi.
2. **Hata:** "tümünü taramak için `-p 1-65535`" ipucu, hiç cevap vermeyen cihazda ve ağ
   taramalarında da çıkıyor. Yalnızca tek ve cevap veren cihazda gösterilecek.
   `192.168.1.0/24` için tüm portlar kabaca 14 saat sürer (hesap, ölçüm değil).
3. `--syn` olmadan uzun sürecek taramada başta uyarı: en kötü durum süresi ve `--syn` önerisi.
4. TLS portlarında (443, 8443 gibi) banner yoksa nedenini söyleyen not.
5. SYN testi: yanlış onay numaralı (cookie) cevabın reddedildiğini doğrula.
6. Ölçümü en az 3 kez tekrarla (yalnız kritik karşılaştırmalar) ve nmap sürümünü yaz.
7. `CONTRIBUTING.md` (`CHANGELOG.md` eklendi).

### İncelemedeki güncel olmayan veya yanlış noktalar

- "Varsayılan tarama 198 saniye bekliyor": yanlış. Sessiz cihazda varsayılan tarama 4,5 saniye.
  198 saniye yalnızca `-p 1-65535` ve `--syn` olmadan.
- "SYN motoru için tek test var": yanlış, beş test var. Eksik olan yalnız 5. madde.
- "nmap parametreleri belgelenmemiş": ayarlı nmap sütunu ve parametreleri bu dosyada var.
- "root'suz hızlı" diye tanıtma önerisi **alınmayacak**: ölçümler bunu desteklemiyor.

### Sizin yapmanız veya karar vermeniz gerekenler

- `lang/tr.txt` ve `lang/az.txt` açıklamalarını ana dili konuşan biri incelemeli.
- RustScan ile karşılaştırma için RustScan kurulmalı.
- Marka araması.
- Proje klasörü hâlâ `~/gurza`; istenirse adı değiştirilebilir.

## Teknik tercihler

- `tokio` (eşzamanlı tarama), `clap` (komut satırı), `serde_json` (JSON çıktısı)
- Dil dosyaları: her dil için bir metin dosyası, programın içine gömülü. Eksik çeviri İngilizce gösterilir
- Az bağımlılık: Debian paketlemesini kolaylaştırır
- Modüller: hedef çözümleme, tarama, banner, açıklama/dil, çıktı

## Hız hedefi nasıl ölçülecek

Aynı makine, aynı yerel ağ hedefi, 65.535 port. RustScan ve `nmap -T4` ile karşılaştırılır.
Süreyle birlikte **bulunan açık port sayısı** da karşılaştırılır. Port kaçıran hızlı tarama başarı sayılmaz.

Tekrarlanabilir ölçüm (RustScan henüz dahil değil): `bench/lab.py`, çalıştırma komutu dosyanın başında.

## Test

- Otomatik testler yalnızca `127.0.0.1` üzerinde açılan dinleyicilerle yapılır
- Her dil dosyasında eksik anahtar kontrolü
- Bozuk ve zararlı banner girdileri için test

## Lisans

Öneri: **GPL-3.0** (türevler açık kalır). Daha serbest kullanım istiyorsan MIT/Apache-2.0.
Nmap'in `nmap-service-probes` ve `nmap-os-db` dosyaları **kopyalanmayacak ve okunmayacak**:
bunlar Nmap'in kendi lisansına (NPSL) bağlı.

## Kali'ye giriş yolu

1. Etiketli sürümler yayınla (git'in son hali kabul edilmiyor)
2. `debian/` klasörü ekle, internetsiz derlenebildiğini doğrula
3. Kullanıcı ve geri bildirim topla, bakımı sürdür
4. bugs.kali.org'da "New Tool Requests" altında **tek** ve eksiksiz başvuru aç:
   ad, sürüm, sayfa, indirme, yazar, lisans, açıklama, bağımlılıklar, benzer araçlar,
   geliştirme durumu, kurulum, kullanım, Debian paketi durumu
5. Benzer araçlar alanında farkı açıkça yaz (RustScan, naabu, Nmap)

Kabul garanti değil; inceleme de uzun sürebilir.

## Riskler

- Asıl emek tarayıcıda değil, doğru ve sade açıklamaları yazıp çevirmekte
- Yanlış veya korkutucu açıklama yeni başlayanı yanıltır: metinler incelenmeli
- Aşırı eşzamanlılık port kaçırır veya küçük ağ cihazlarını zorlar: güvenli varsayılan gerekli

## İlk sürüm için kabul edilen kararlar

- Yaklaşım **A**
- Lisans **GPL-3.0**
- Diller: **Türkçe, Azerbaycanca, İngilizce**
- Ad: **Berzam** (komut: `berzam`). 13.12.2026'da crates.io, Debian kaynak paketleri, Kali paket takipçisi ve GitHub kullanıcı/kurum adlarında bu ada rastlanmadı; web aramasında aynı adlı bir yazılım çıkmadı. Marka araması yapılmadı

## Kaynaklar

- [Kali: araç başvurusu](https://www.kali.org/docs/tools/submitting-tools/)
- [Kali: araç kabul politikası](https://www.kali.org/docs/policy/penetration-testing-tools-policy/)
- [Kali: RustScan paketi](https://www.kali.org/tools/rustscan/)
- [Zenmap dil çevirileri](https://nmap.org/book/zenmap-lang.html)
- [Nmap lisansı (NPSL)](https://nmap.org/npsl/)
- [Tarayıcı karşılaştırması](https://levelup.gitconnected.com/nmap-vs-masscan-vs-rustscan-know-your-tools-90c5a0ce3352)
- [naabu ve RustScan](https://cybersectools.com/compare/naabu-vs-rustscan.md)
