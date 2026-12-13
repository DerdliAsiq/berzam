# Berzam: analiz ve plan (v0.4 yazıldı)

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

## v0.3 (yapıldı)

1. ✅ git deposu ve **v0.2.0** etiketi. v0.1 kodu üzerine yazıldığı için etiketlenemedi.
2. ✅ "Tümünü tara" ipucu yalnızca tek ve cevap veren cihazda gösteriliyor.
3. ✅ 30 saniyeyi aşabilecek taramada başta uyarı.
4. ✅ Banner okunamayan TLS portlarında açıklayıcı not.
5. ✅ Yanlış onay numaralı SYN cevabının reddedildiğini doğrulayan test.
6. ✅ Ölçüm tekrarlandı (aşağıda).
7. ✅ `CONTRIBUTING.md` ve `CHANGELOG.md`.

### v0.3 ölçümü (13.12.2026)

Sanal ağ (`bench/lab.py`), gecikme ve kayıp `tc netem` ile, 65.535 port, nmap 7.993.
Ortanca süre; 3 tekrar, `*` işaretliler tek sefer (bir dakikadan uzun). Her taramada 10 açık portun hepsi bulundu.
"nmap ayarlı": `-sS --min-rate 10000 --max-retries 1`.

| Senaryo | berzam | berzam `--syn` | `nmap -sS -T4` | nmap ayarlı |
|---|---|---|---|---|
| Temiz ağ | 2,0 sn | 9,9 sn | 1,6 sn | 0,6 sn |
| 40 ms gecikme, %1 kayıp | 8,2 sn | 10,0 sn | 103 sn* | 6,9 sn |
| Açık olmayan her port sessiz | 198 sn* | 16,4 sn | 89 sn* | 13,4 sn |

Tekrarlar arasında fark 0,2 saniyeden az. Sonuç değişmedi: berzam ayarlı nmap'ten hızlı değil.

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

## v0.4: TLS uyarıları ve hızlı ağ taraması (yapıldı)

### Kararlar

- Öncelik TLS bilgisi; asıl kullanıcı yeni başlayanlar.
- Sertifika her açık TLS portunda kendiliğinden okunur.
- Tabloda sertifika **yalnızca sorun varsa** görünür.
- Ağ taraması hızlandırması v0.4'e dahil.
- Açıklamaları GitHub topluluğu inceleyecek.
- Kali başvurusu için tarih yok, olgunlaşınca.

### Kullanıcının göreceği

```
PORT     DURUM  SERVİS  AÇIKLAMA
443/tcp  açık   https   Şifreli web sayfası (HTTPS)  [nginx/1.24]
         ! Sertifikanın süresi 12 gün sonra doluyor.

246 adres cevap vermedi, atlandı. Güvenlik duvarlı cihaz olabilir; hepsini taramak için --all-hosts
```

### Adımlar

0. v0.3.0'ı commit et, etiketle ve GitHub'a gönder. `yeniozellik.md` dışarıda kalır.
1. **Ağ taraması:** birden fazla adreste önce 22, 80, 443, 445, 139, 3389, 53, 8080, 23, 21, 62078
   portları denenir. Açık veya kapalı cevap veren ya da yerel ağda ARP tablosunda görünen adres
   "var" sayılır; yalnız onlar taranır. Tek adres asla atlanmaz. `--all-hosts` hepsini tarar.
2. **TLS:** açık TLS portunda el sıkışma ve sertifika okuma; HTTPS'te sunucu adı.
3. Üç dilde yeni metinler. `--json` çıktısında tüm sertifika bilgisi ve atlanan adres sayısı.
4. README'ye Türkçe ve Azerbaycanca "çeviri incelemesine yardım et" bölümü.
5. Testler, `bench/` ölçümü, belgeler, sürüm 0.4.0.

### "Sorun" ne demek (öneri, değiştirilebilir)

Süresi dolmuş veya 30 günden az kalmış sertifika. Kendi imzalı olmak tek başına sorun sayılmaz
(ev modemlerinde olağan) ve yalnız `--json` çıktısında görünür.

### Kurallar

- Sertifika **doğrulanmaz, yalnızca okunur**. Çıktı hiçbir zaman "güvenli" demez.
  Uyarı olmaması güvenli demek değildir; `--explain` metninde yazılır.
- Sertifikadaki her metin güvenilmezdir; banner gibi temizlenir.
- El sıkışma da banner okuma gibi zaman aşımına bağlıdır.

### Testler

- `127.0.0.1` üzerinde test sırasında üretilen sertifikayla TLS dinleyicisi: geçerli, süresi dolmuş,
  az kalmış, TLS konuşmayan, cevap vermeyen.
- ARP tablosu okuma ve "var mı" kararı ağsız birim testle.
- Sessiz adresli ağ taraması yalıtılmış ağda (`unshare`, `nft`).

### Yeni bağımlılıklar

`rustls`, `tokio-rustls`, `ring`, `x509-parser`; testte `rcgen`. Hepsinin Debian (sid) kaynak paketi var
(13.12.2026). Sürüm uyumu ve internetsiz derleme uygulama sırasında doğrulanacak.

### Sonuç (13.12.2026)

- Boş bir `/24` ağın varsayılan taraması 6,2 saniye (önce hesaba göre yaklaşık 14 dakika; o süre ölçülmemişti).
- Sertifika okuma OpenSSL (TLS 1.3) ve Python (yalnız TLS 1.2) sunucularıyla denendi.
- Çalışma bağımlılığı ağacı 34'ten 81 satıra çıktı. Yalnız doğrudan eklenen paketlerin Debian
  karşılığı kontrol edildi; dolaylı olanlar kontrol edilmedi.
- İlk v0.4 yapımı her taramayı yaklaşık 1,5 saniye yavaşlattı: TLS portunda önce hiç gelmeyecek
  selamlama, sonra ayrı bir el sıkışma bekleniyordu. Sertifika artık portu açan bağlantıda okunuyor.

Düzeltme sonrası ölçüm (`bench/lab.py`, 65.535 port, ortanca; `*` tek sefer). Her taramada 10 açık
portun hepsi bulundu:

| Senaryo | berzam | berzam `--syn` | nmap `-T4` | nmap ayarlı |
|---|---|---|---|---|
| Temiz ağ | 1,9 sn | 9,9 sn | 1,6 sn | 0,6 sn |
| 40 ms gecikme, %1 kayıp | 8,1 sn | 10,0 sn | 103 sn* | 6,9 sn |
| Açık olmayan her port sessiz | 198 sn* | 16,4 sn | 88 sn* | 13,4 sn |

v0.3 ile aynı düzeyde. berzam ayarlı nmap'ten hızlı **değil**. nmap bu ölçümde banner ve
sertifika okumuyor.

### Riskler

- Yerel ağ dışında, 11 portun hepsine sessiz kalan cihaz atlanır. Bu yüzden atlanan sayı
  her zaman yazılır.
- Bazı yönlendiriciler her adrese ARP cevabı verebilir; o zaman tarama yalnızca yavaşlar.

### Kapsam dışı

TLS 1.2'den eski sürümler, STARTTLS (25, 587, 143), sertifika zinciri doğrulaması, `debian/` klasörü.

## v0.5 planı: betik sistemi (START bekliyor)

### Kararlar (13.12.2026)

- Betikleri hem biz hem kullanıcılar yazar. Motor: Rhai, kapalı alanda.
- Bizim güvenli kontroller kendiliğinden çalışır (yeni başlayanlar komut bilmeden görsün).
  Kullanıcının betiği yalnız `--script dosya.rhai` ile çalışır.
- Bunun sonucu: **varsayılan taramada, 21 portu açık her cihazda parolasız (anonim) FTP girişi
  denenir** ve bu hedefin kayıtlarında görünür.
- Öneri (sorulmadı): `--no-checks` bütün kontrolleri kapatır.
- İlk kontroller: Redis parola durumu (6379), web sayfa başlığı (HTTP portları, 443, 8443),
  FTP anonim giriş (21), SMB imzalama (445). MySQL sürümü zaten selamlamada geliyor: betik
  gerekmez, yalnız yazısı temizlenecek (şu an `8.0.36abcdefgh!` gibi görünüyor).

### Çıktı

```
PORT      DURUM  SERVİS  AÇIKLAMA
80/tcp    açık   http    Web sayfası  [nginx]  «Modem yönetim paneli»
6379/tcp  açık   redis   Redis veritabanı
         ! Parola istemiyor: bu porta ulaşan herkes verileri okuyabilir.
```

Sorun varsa portun altında `!` satırı, bilgi varsa satırın sonunda. Betik sonucu port
açıklamasının yerine geçmez. `--json` içinde her portta `scripts` alanı (ad, düzey, metin).
Bizim metinler üç dildedir; kullanıcı betiğinin metni olduğu gibi, betiğin adıyla gösterilir.

### Betik yapısı

- Bizim kontroller de `.rhai` dosyasıdır (`scripts/`, programa gömülü): aynı arayüzü kullanır ve
  kullanıcıya örnek olur.
- Her betik `fn ports()` ve `fn check()` tanımlar.
- Arayüz küçük tutulur: `send`, `recv`, `http_get`, `warn`, `info`. Adres ve port seçilemez;
  yalnız o an taranan porta bağlanılır.

### Kontroller nerede çalışır

- Portu açan bağlantı üzerinde, `scan::identify` içinde. Kontrolün sahiplendiği portta boş yere
  selamlama beklemenin yerini alır; tarama bitince ayrı bir aşama yoktur (v0.4'teki yavaşlama
  buradan gelmişti). Bir kontrolün tamamı tek `--timeout` ile sınırlıdır.
- Rhai eşzamanlıdır: bağlantı `into_std()` ile devredilir ve betik `spawn_blocking` içinde çalışır.
- Sayfa başlığı ayrı istek açmaz: var olan `HEAD` yerine tek `GET` gönderilir; `Server` başlığı ve
  `<title>` boyutu sınırlı tek okumadan alınır (şifreli portlarda TLS bağlantısının içinde).
- Bizim betikler metin değil anahtar verir (`warn("redis_no_auth")`); karşılığı `lang/*.txt`
  dosyalarındadır ve `every_language_is_complete` testi bunları da kapsar.
- Redis'e yalnız `PING` gönderilir, `AUTH` veya `INFO` gönderilmez. `+PONG`: parola yok.
  `-NOAUTH`: parola var. `-DENIED` (korumalı kip): "parolasız" sayılmaz; metin Redis belgesinden
  doğrulanacak.

### Güvenlik

- `Engine::new_raw()` ve yalnız gereken paketler; `unchecked` özelliği açılmaz; `eval` ve
  `import` kapalıdır. Dosya ve işlem erişimi yoktur.
- İşlem sayısı, çağrı derinliği, metin ve dizi boyutu sınırlıdır. Rhai'de toplam bellek sınırı yok.
- Süre sınırı hem betiğe (`on_progress`) hem her okuma ve yazmaya konur.
- `print` ve `debug` doğrudan ekrana yazamaz; her metin banner gibi temizlenir.
- **Kullanıcı betiği hedef porta istediği baytı gönderebilir.** Kapalı alan taramayı yapan
  bilgisayarı korur, hedefi korumaz. README bunu açıkça söyler. Depoya yalnız bilgi toplayan
  betik alınır; sömürü ve parola deneme betiği alınmaz.
- FTP anonim kontrolü bir giriş denemesidir ve hedefin kayıtlarında görünür.
- SMB isteği yalnız Microsoft'un MS-SMB2 belgesinden yazılır. Nmap betikleri okunmaz.

### Adımlar

1. Motor ve kapalı alan; sınırların her biri için önce başarısız test.
2. Redis ve sayfa başlığı kontrolleri; çıktı, JSON, üç dil.
3. FTP anonim ve SMB imzalama.
4. `--script`, `--no-checks`, betik yazma kılavuzu (`scripts/README.md`), MySQL yazısı.
5. `bench/` ile hız ölçümü (hedef: temiz ağda varsayılan tarama yaklaşık 1,9 saniyede kalır),
   belgeler, 0.5.0.

### Maliyet ve riskler

- `rhai` 1.27.0 kilit dosyasına yaklaşık 33 paket ekler (bir kısmı Linux'ta derlenmez), C derleme
  aracı eklemez. Debian'da `rhai` kaynak paketi var; dolaylı paketler kontrol edilmedi.
- Kontroller açık porta fazladan bağlantı açar; süre `--timeout` ile sınırlı ve eşzamanlıdır.

### Kapsam dışı

Betik kategorileri ve ad kalıpları, betik indirme deposu, zafiyet ve parola deneme betikleri,
Nmap NSE uyumluluğu.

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

- `rustls`, `ring` sağlayıcısını 0.23.48'den beri "eski" sayıyor (kuantum sonrası anahtar değişimi yok).
  İleride kaldırılırsa `aws-lc-rs` gerekir; o da C derleyicisi ister ve Debian paketlemesini zorlaştırır.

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
