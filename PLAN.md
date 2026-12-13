# Berzam: analiz ve plan (v0.7 yazıldı)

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
UDP taraması, işletim sistemi tespiti, grafik arayüz. Sıralı hali için aşağıda "Yol haritası".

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

RustScan 2.4.1 ile karşılaştırma (aynı ağ; yalnız port bulur, banner okumaz). `c4500`:
`berzam --concurrency 4500`, yani RustScan'in varsayılan eşzamanlılığı:

| Senaryo | berzam (500) | berzam c4500 | RustScan (4500) |
|---|---|---|---|
| Temiz ağ | 1,9 sn | 1,9 sn | 1,9 sn |
| 40 ms gecikme, %1 kayıp | 8,1 sn | 3,2 sn (bir turda 1 port kaçtı) | 3,5 sn |
| Açık olmayan her port sessiz | 198 sn | 22,6 sn | 22,7 sn |

Fark motor değil, varsayılan eşzamanlılık. Varsayılanı yükseltmek "Yol haritası" v0.6'da
planlandı. Bedeli: zayıf cihazlara aynı anda daha çok bağlantı.

### Riskler

- Yerel ağ dışında, 11 portun hepsine sessiz kalan cihaz atlanır. Bu yüzden atlanan sayı
  her zaman yazılır.
- Bazı yönlendiriciler her adrese ARP cevabı verebilir; o zaman tarama yalnızca yavaşlar.

### Kapsam dışı

TLS 1.2'den eski sürümler, STARTTLS (25, 587, 143), sertifika zinciri doğrulaması, `debian/` klasörü.

## v0.5: betik sistemi (yapıldı)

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

- `scan::probe` içinde, selamlama okumasıyla **aynı anda**, kendi bağlantısından. Tarama bitince
  ayrı bir aşama yoktur; her kontrol tek `--timeout` ile sınırlıdır.
- İlk plandan sapma: betik portu açan bağlantıyı devralmıyor. İkinci bağlantı selamlamayı
  bozmuyor (FTP ve kullanıcı betikleri için gerekli) ve ek bekleme getirmiyor; bedeli kontrol
  edilen porta bir bağlantı daha açılması.
- Sayfa başlığı betik değil, Rust kodu: `HEAD` yerine `GET` gönderilir (şifreli portlarda TLS
  içinde). "Bizim kontroller de .rhai dosyasıdır" sözü Redis, FTP ve SMB için geçerli.
- Betikler TLS konuşamaz. `http_get` yerine `recv_line`, `recv_bytes` ve `hex` eklendi.
- Bizim betikler metin değil anahtar verir; karşılığı `lang/*.txt` dosyalarındadır.
- Redis'e yalnız `PING` gönderilir. `-DENIED` (korumalı kip) Redis belgesinden doğrulandı;
  `-NOAUTH` metni okunan sayfalarda geçmiyordu ve gerçek bir Redis'le denenmedi.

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

### v0.5 sonucu (13.12.2026)

- 54 test geçiyor (SYN dahil). Kapalı alan testleri sınırsız motorda düştü, sınırlı motorda geçti.
- `bench/lab.py` (65.535 port): temiz ağ 1,9 sn (`--syn` 9,9), kayıplı ağ 8,1 sn (10,0),
  güvenlik duvarlı cihaz 198 sn (16,4). v0.4 ile aynı; on portun hepsi her taramada bulundu.
- Dört kontrol sahte sunuculara karşı denendi. **Gerçek Redis, FTP ve Samba/Windows ile
  denenmedi** (bu bilgisayarda hiçbiri kurulu değil).
- Kontrollerin süresi: üç sessiz portta (21, 445, 6379) `--no-checks` ile 1,50 sn, varsayılanla
  1,53 sn. `bench/lab.py` bu portları açmıyor.
- Sayfa başlığı yalnız `2xx` cevabından alınır: yönlendirme ve hata sayfasının başlığı cihazın adı
  değildir.
- Çalışma bağımlılığı ağacı 81'den 97 satıra çıktı; `aws-lc-rs` yok. Dolaylı paketlerin Debian
  karşılığı kontrol edilmedi.
- SMB isteğinde `ClientGuid` sıfır. MS-SMB2 "istemcinin ürettiği bir GUID" diyor, sıfır olamayacağını
  söylemiyor; gerçek sunucuda denenmeli.

## v0.6: hız ve güvenilirlik

### Ölçüm (13.12.2026, temiz ağ, v0.5.0)

Varsayılan 1,92 sn; `--timeout 300` ile 0,73 sn; sessiz port hariç 1,91 sn; `--concurrency 4500`
ile 1,95 sn. Süreyi eşzamanlılık değil, iki ayrı 1,5 saniyelik bekleme belirliyor: sessiz porta
bağlanma ve selamlamayan açık port.

### Tasarım

- **Bağlanma süresi** cihaz cevap verdikçe ölçülür (RFC 6298 hesabı) ve beklemedeki yoklamalar da
  kısalır. Alt sınır `max(timeout/5, 300 ms)`, üst sınır `--timeout`. Hiç cevap vermeyen cihazda
  eski davranış aynen kalır.
- **Yeniden sorma:** 1 saniyeden az beklenen sessiz port bir kez daha sorulur. Daha uzun beklemede
  çekirdek SYN'i zaten tekrarlıyor; böylece her sessiz port en az iki SYN alır (bugünkü gibi).
- **Selamlama bekleme:** `max(timeout/3, 500 ms)`, en çok `timeout`. Yalnız sunucunun önce
  konuştuğu portlarda; HTTP, TLS ve betikler tam süreyi korur.
- **Açık dosya sınırı** izin verilen en yükseğe çıkarılır. Eşzamanlılık varsayılanı ölçümle seçilir.
- **`--syn`:** yeniden sorulan tur kayıp SYN bulursa (yanıt hangi tura ait, onay numarasından
  belli) hız yarıya iner ve bir tur daha sorulur; en çok 4 tur.
- **Bozuk veri testleri:** testlerin içinde küçük bir rastgele üreteç; yeni bağımlılık yok.

Hedef süreler (temiz 1 sn, kayıplı 4 sn, güvenlik duvarlı 25 sn) **varsayılan connect taraması**
içindir.

### v0.6 sonucu (13.12.2026)

`bench/lab.py`, 65.535 port, ortanca, üç tekrar; her taramada 10 açık portun hepsi bulundu.
nmap sütunları aynı düzenekteki v0.5 ölçümünden.

| Senaryo | hedef | berzam 0.5 | berzam 0.6 | berzam `--syn` | nmap `-T4` | nmap ayarlı |
|---|---|---|---|---|---|---|
| Temiz ağ | 1 sn | 1,9 sn | **1,6 sn** | 9,9 sn | 1,6 sn | 0,6 sn |
| 40 ms gecikme, %1 kayıp | 4 sn | 8,1 sn | **2,3 sn** | 13,0 sn | 106 sn | 6,9 sn |
| Açık olmayan her port sessiz | 25 sn | 198 sn | **20,0 sn** | 16,4 sn | 88 sn | 13,4 sn |

- **Temiz ağ hedefi tutmadı.** Düzenekte 80, 443 ve 8080 HTTP ya da TLS isteğine hiç cevap
  vermiyor ve 1,5 sn bekleniyor; bu üçü çıkınca 1,05 sn. Yavaş modem sayfalarının adı kaçmasın diye
  web beklemesi kısaltılmadı.
- `--syn` kayıplı ağda 10 sn'den 13 sn'ye çıktı: kayıp bulunca yavaşlayıp bir tur daha soruyor.
- Eşzamanlılık 2000 seçildi: kayıplı ağda 500'de 6,5 sn, 1000'de 3,9 sn, 2000'de 2,8 sn; 4500
  daha hızlı ama üç taramanın birinde port kaçırdı.
- Berzam ayarlı nmap'ten hâlâ hızlı **değil** (temiz ve güvenlik duvarlı ağda).
- Zayıf bir ev modeminde 2000 eşzamanlı bağlantı **denenmedi**; sanal ağ bunu göstermez.

### v0.6.1: v0.6.0 VPN üzerinde port kaçırıyordu (13.12.2026)

Gerçek bir VPN hedefinde v0.6.0 ilk 10.000 portta nmap'in bulduğu beş açık porttan üçünü
kaçırdı (445, 3389, 5985) ve portların çoğunu "filtreli" gösterdi. VPN arabiriminde 131 bin paket
gönderilmiş, 18 bin alınmış, yerelde paket düşmemişti: yol, aynı anda gelen SYN yığınını
taşımıyordu. `bench/lab.py` böyle bir senaryo içermediği için görülmedi; artık içeriyor (`dar`).

Düzeltme: ikinci denemede cevap veren sessiz port kayıp sayılır, eşzamanlılık yarıya iner (256 ile
başlar, kayıpsız yolda ikiye katlanır).

| Senaryo | berzam 0.6.0 | berzam 0.6.1 | 0.6.1 `--syn` |
|---|---|---|---|
| Temiz ağ | 1,6 sn | 1,6 sn | 9,9 sn |
| 40 ms gecikme, %1 kayıp | 2,3 sn | **12,0 sn** | 13,0 sn |
| Açık olmayan her port sessiz | 20 sn | 21 sn | 16,4 sn |
| Dar yol, saniyede 300 SYN (10.004 port) | ölçülmedi | 44 sn | 57 sn |
| Dar yol, saniyede 1000 SYN | 10 açık porttan 5'i kaçtı | 23 sn | 22 sn |
| Dar yol, saniyede 3000 SYN | ölçülmedi | 18 sn | 10 sn |

Aynı gerçek VPN hedefinde v0.6.1: ilk 10.000 portta nmap ile aynı beş açık port, 21 sn; 65.535
portta 13 açık, 0 filtreli, 111 sn. v0.6.0 bunların 8'ini kaçırmıştı.

v0.6.1 bu senaryoların hiçbirinde port kaçırmadı. Kayıplı ağ hedefi (4 sn) artık tutmuyor:
düzeneğin 1000 paketlik kuyruğu gerçekten taşıyor. Hızlandırmak sonraki iş.

**Bozuk veri testlerinin kapsamı** (`src/fuzz.rs`, sabit tohumlar, çökme ve temizlenmemiş metin
yok): banner ve sayfa başlığı (20.000 tur, üç örnek), sertifika (20.000), SYN cevabı (100.000),
port, CIDR ve ARP girdileri (20.000), hazır kontroller (her biri 100 tur).

## Eksiklerin tamamı: aşamalar (START: hepsi; yazıldı, 6. aşamanın `.deb` denemesi kaldı)

13.12.2026'da "eksik olan her şeyi ekle" istendi. Açık maddelerin hepsi aşağıda, yapılacağı sırayla.
Her aşama kendi testleriyle biter ve tek başına yayınlanabilir. Ayrıntılar ilgili bölümlerde ve
`TODO.md` içinde. Sıra ve sürüm numaraları önerimdir, değiştirilebilir.

| Aşama | Sürüm | İçerik | Bitti sayılır |
|---|---|---|---|
| 1 | 0.7.1 | Denetimden kalanlar (5-12) | Her hatanın düzeltmesiz başarısız olan testi var |
| 2 | 0.8 | Servisi cevabından tanımak, "tanındı / tahmin / farklı" etiketi, imzaları genişletmek ve biçimini belgelemek | 21 numaralı porttaki yedi deneme doğru |
| 3 | 0.8 | "Peki ne yapayım?" satırları, `--my-network`, HTML rapor, `--save`/`--compare`, XML/CSV/grep çıktısı, renk ve ilerleme, `--list-checks`, `--skip-check`, işletim sistemi tahmini | Her uyarının eylem satırı üç dilde; her seçeneğin testi var |
| 4 | 0.9 | Kontroller 15'e: Telnet, SMBv1, VNC, RDP, MongoDB, Elasticsearch, memcached, Docker, MQTT, eski SSH algoritmaları, HTTP başlıkları; protokol probları; betiklerde TLS, kategoriler, `--script-timeout`, `--script-dir`, `PROVENANCE.md` | 15 kontrol, her biri testli ve üç dilde |
| 5 | 0.10 | UDP (DNS, NTP, SNMP, mDNS, SSDP, NetBIOS), cihaz ve üretici adı, STARTTLS ve eski TLS, sertifika algoritmaları, IPv6 SYN, `fe80::` desteği, zamanlama şablonları, `--source-port`, `--fragment` | Her biri yalnız yerel sahte servisle testli |
| 6 | 0.11 | `debian/`, internetsiz derleme, man sayfası, kabuk tamamlamaları, GitHub'da otomatik test, `SECURITY.md`, katkı şablonları, mimari belgesi, TR ve AZ `--help` | `.deb` kurulup çalışıyor |

**İşletim sistemi tahmini** daha önce 1.0 sonrasına bırakılmıştı; öne aldım. Açık portlardan ve cevap
TTL'inden, kendi kurallarımızla, "Windows'a benziyor" gibi tahmin olduğu belli bir cümle. Nmap'in
veri dosyası okunmaz.

**Yalnız sen yapabilirsin:** Türkçe ve Azerbaycanca metinlerin ana dil incelemesi, marka araması,
gerçek kullanıcılardan geri bildirim, kendi cihazlarında deneme, Kali başvurusunu göndermek. 1.0 ve
başvuru bunlara bağlı.

**Eklenmeyecekler** (değişmedi): sömürü ve parola denemesi, sahte kaynak adres, Nmap betikleriyle
uyumluluk, Nmap veri dosyaları. Grafik arayüz 1.0 sonrası.

## Denetim: bulunan hatalar (13.12.2026; 1-12 yapıldı)

70 test geçiyor, `clippy` ve `fmt` temiz; aşağıdakileri testler görmüyor. Denemeler ağ ad alanında
(`unshare -rn`) yapıldı.

**Sıra önerisi (değiştirilebilir):** 1-4 v0.7.0'a girdi, kalanı v0.8'den önce. Önce 1 (denenmiş çözümü var, kod siliyor),
sonra 2-4, sonra 5-7. 

### Hatalar (yapıldı)

Dördünün de düzeltmesiz başarısız olan testi var. 3 numaranınki yalnız `unshare -rn` içinde çalışır,
rotası olan makinede atlanır. 3 numara yalnız ilk adrese ve "ağa ulaşılamıyor" hatasına bakar.

1. **Büyük ağda kontrol uyarıları sessizce kayboluyor** (`script::run`). Süre sınırı iş sıraya
   girince başlıyor; 512 iş parçacığı dolunca bekleyenlerin sonucu atılıyor. Yavaş cevap veren
   (1,2 sn) sahte Redis: 4.094 açık portta 2.816, 8.190'da yine 2.816 uyarı.
   - Çözüm: `timeout_at` sınırını kaldır; her betiğin kendi süresi var. Kopyada denendi: 4.094/4.094
     ve 8.190/8.190, süre aynı.
   - Bitti: açık port sayısı kadar uyarı.
2. **Yerel IPv6 adresi (`fe80::1%eth0`) hep "filtreli"** (`main::resolve`). Ağ kartı bilgisi atılıyor.
   - Çözüm (öneri): açık bir mesajla reddet. Tam destek adresin bağlantılara kadar taşınmasını
     ister, sonraya.
   - Bitti: böyle bir adreste "cevap yok" denmiyor.
3. **Bu bilgisayardan hedefe yol yokken "cihaz kapalı olabilir" deniyor** (`scan::probe`, Wi-Fi
   kapalı veya VPN düşmüş).
   - Çözüm: taramadan önce yol var mı bak, ayrı mesaj yaz (üç dil dosyasına).
   - Bitti: rotasız adreste yeni mesaj çıkıyor. Yerel ağda cevapsız cihaz bugünkü gibi kalır.
4. **Çıktı yazılamazsa çıkış kodu 0** (`main::print`; `--json > /dev/full` sessiz).
   - Çözüm: yalnız kapanan boruyu yok say, diğer hatada mesaj yaz ve 1 ile çık.
   - Bitti: `/dev/full` denemesi testte; `closed_pipe_is_not_a_crash` geçiyor.

### Düzeltilse iyi

5. **Ağ taramasında istenen port bulunamayabiliyor.** `-p 5432` istendi, açık 5432'si olup 11 yoklama
   portunu engelleyen cihaz atlandı; `--all-hosts` buldu. Sorun yerel ağın dışında (ARP orada yok).
   - Çözüm: istenen port sayısı 11 veya daha azsa ön elemeyi atla.
6. **Her cevapsız port bellekte tam sonuç kaydı tutuyor** (`scan::scan`, `silent`). Port başına
   yaklaşık 160 bayt: 254 bin sessiz portta 210 MB, 1 milyonda 328 MB. Güvenlik duvarlı bir /24'te
   tüm portlar için hesapla yaklaşık 2,7 GB (ölçülmedi).
   - Çözüm: yalnız adresi tut, filtreli sayısını say.
7. **0.6.1'in "cevapsızları yeniden sor" döngüsünün testi yok.** Döngü tek tura indirilince 70 testin
   hepsi geçiyor.
   - Çözüm: `tests/timing.rs` içinde, döngü olmadan başarısız olan bir test.

### Küçük işler

8. `tls::read` yalnız testlerde kullanılıyor: sil, testler `read_on` çağırsın.
9. Boş `Finding` üç yerde ayrı kuruluyor: tek `Finding::new`.
10. `--explain 50000` başlığında `?` görünüyor: servis adı yoksa yazma.
11. `--explain` ile `--json` sessizce yok sayılıyor.
12. Alan adıyla taramada tabloda hangi adresin tarandığı yazmıyor.

**Sonuç, aşama 1 (0.7.1):** 5-12 yapıldı. Bellek aynı ölçümde 1 milyon sessiz portta 328 MB
yerine 194 MB (254 binde 170 MB). 6 ve 9 için ayrı test yok; 6 ölçümle doğrulandı.

**Bakılmadı:** `bench/lab.py` ve `laptop.py`, gerçek yerel ağ ve VPN, gerçek SMB ve FTP sunucuları,
Debian paketleriyle derleme, Azerbaycanca ve İngilizce metinlerin tamamı.

## v0.8: servisi port numarasından değil cevabından tanımak (yapıldı)

**Sonuç:** 21 numaralı porttaki yedi deneme (FTP, SSH, web, SMTP, MariaDB, tanınmayan, sessiz)
tek tek çalıştırıldı ve hiçbiri yanlış yere "FTP" demedi; sessiz port "ftp, tahmin" diyor.
Testler 2121 numaralı portta ve saf fonksiyonla aynı kuralları denetliyor.

**Ölçüm (13.12.2026, 21 numaralı porta sahte servisler):**

| 21'de çalışan | Berzam'ın dediği | |
|---|---|---|
| FTP | FTP | doğru |
| SSH | SSH | doğru |
| web sunucusu | FTP, banner yok | yanlış |
| SMTP (Postfix) | FTP, banner SMTP diyor | yanlış |
| MariaDB | FTP, banner MariaDB diyor | yanlış |
| bilinmeyen program | FTP | yanlış |
| hiç konuşmayan | FTP | tahmin, ama kesin gibi yazılıyor |

**Neden:** portun kendi açıklamasını yalnız SSH banner'ı geçebiliyor (`lang::identify`); web sunucusu
ilk sözü istemciden bekliyor ve 21'de ona soru sorulmuyor; tahmin ile tanıma aynı görünüyor.

**Yapılacak:**
1. Kendini selamıyla tanıtan protokoller (FTP, SSH, SMTP, POP3, IMAP, MySQL, VNC): porttan beklenen
   ile gelen cevap farklıysa gelen gösterilir ve uyarılır: "21'de genelde FTP olur, burada e-posta
   sunucusu cevap veriyor". Diğer portların notu bugünkü gibi kalır (5985, 9200 HTTP konuşsa da
   adını korur).
2. Selam beklenen veya hiç bilinmeyen portta ses yoksa ikinci bağlantıyla HTTP isteği gönderilir.
   9100-9107'ye gönderilmez (yazıcı, gelen her baytı kâğıda basar). `--no-checks` kapatır.
3. Her satırda kaynağı sade sözle: cevabından tanındı / yalnız port numarasından tahmin /
   beklenenden farklı.
4. `signatures.txt` genişler ve biçimi belgelenir. Tek başına satır eklemek 21 sorununu çözmez;
   önce 1-3.

**Sınır:** FTP selamını taklit eden bir program yine FTP görünür.

**Bitti sayılır:** yukarıdaki yedi deneme testte ve hiçbiri yanlış "FTP" demiyor.

## Güncelleme: `berzam --update` (yapıldı)

**İstek (13.12.2026):** araç çalıştırılınca git'ten güncellemeleri kendiliğinden çeksin.

**Öneri (değiştirilebilir): her çalıştırmada değil, yalnız `berzam --update` denince.** Kendiliğinden
çekmenin sakıncaları:
- `--syn` için araç root ile çalışıyor. Kendiliğinden indirilen kod da root olur; GitHub hesabı ele
  geçirilirse her kullanıcının makinesi ele geçer.
- Debian ve Kali paketlerinde programın kendini güncellemesi kabul görmez; güncellemeyi `apt` yapar.
- Tarayıcı internetsiz ağlarda da kullanılır: her açılışta bekler, ve GitHub kimin ne zaman
  çalıştırdığını görür.
- Git'ten gelen kaynaktır: derlemek gerekir (temiz derleme bu makinede 2 dakika sürdü).

**Yapılacak:**
1. `--update`: `git ls-remote --tags` ile en yeni `vX.Y.Z` etiketine bakar. Yenisi yoksa söyler ve
   çıkar.
2. Kurulum `cargo install` ile yapılmışsa (program `~/.cargo/bin` içinde)
   `cargo install --git https://github.com/DerdliAsiq/berzam --tag vX.Y.Z` çalıştırır. Başka
   kurulumda dokunmaz, nasıl güncelleneceğini yazar.
3. Root iken çalışmaz. Yalnız etiketli sürüm kurar, `main` dalının son halini değil.
4. Normal tarama ağa güncelleme için hiç bağlanmaz. Yeni bağımlılık yok; mesajlar üç dilde.

**Sınır:** etiket imzası doğrulanmıyor, güven GitHub hesabına. `git` ve `cargo` kurulu olmalı.

**Bitti sayılır:** sürüm karşılaştırmasının ve root/paket reddinin testi var (testler ağa çıkmaz);
eski sürümden `--update` yeni etiketi kuruyor; internet yokken açık mesaj ve çıkış kodu 1.

**Sonuç (13.12.2026):** yazıldı. Kurulum, cargo'nun kurulum klasöründeki `.crates2.json` ile
tanınıyor. Yerel bir ayna depoyla uçtan uca denendi: 0.6.0 kopyası v0.6.1 etiketini kurdu;
internetsiz mesaj ve çıkış kodu 1; root iken ret. Yayınlanmış ilk hali v0.7.0 etiketi olacak.

**Kod yazmadan bugün:** `cargo install --git https://github.com/DerdliAsiq/berzam` komutunu yeniden
çalıştırmak son hali kurar.

**Yine de kendiliğinden istenirse:** varsayılan kapalı bir ayar; root iken ve paket kurulumunda asla;
yalnız etiketli sürümler; taramayı bekletmez. Önerilmez.

## DeepSeek ikinci inceleme: analiz (13.12.2026)

**Haklı olduğu yerler:** farkımız açıklama ama Windows hedefte sekiz açık port `?` çıktı; sürümlerin
"bitti" ölçütü yok; man sayfası ve `debian/` geç; Kali için kullanıcı kitlesi gerekiyor.

**Katılmadığım yerler:** sürüm numaralarını sıkıştırmak tek başına bir şey kazandırmaz; `cargo-fuzz`
Debian'a uymaz; "17 imza = ürünün çekirdeği" eksik bir okuma, açıklamalar `lang/*.txt` içinde 96
port için var, `signatures.txt` yalnız banner ipuçları.

**Kali iddiaları (13.12.2026'da bakıldı):** RustScan'in Kali 2026.3'e girdiği ve politikanın işlev,
çakışma, lisans (serbest dağıtım) ve kaynak sorularını sorduğu doğrulandı. Lufa'nın reddi, zscan ve
RustScan başvurularının durumu **doğrulanamadı**.

**Önerilen sıra (karar bekliyor):**

| Sürüm | İçerik | Bitti sayılır |
|---|---|---|
| 0.6.1 | Kaçan port düzeltmesi | Gerçek hedefte nmap ile aynı portlar (sağlandı), yayınlanmış |
| 0.7 | Açıklama içeriği: eksik port açıklamaları, "ne yapmalı" satırları, imzalar, man sayfası | Bir Windows ve bir Linux hedefte her açık portun açıklaması var |
| 0.8 | Dağıtım: `debian/`, hazır ikili, XML ve CSV, `--list-checks`, `--my-network`, rapor | `.deb` kurulup çalışıyor, hazır ikili GitHub'da |
| 0.9 | Derinlik: protokol probları, 15 kontrole tamamlama, kategoriler, UDP, IPv6 | 15 kontrol, her biri testli ve üç dilde |
| 1.0 | Ana dil incelemesi, kararlı komutlar ve JSON, sonra Kali başvurusu | Gerçek kullanıcılardan geri bildirim var |

Kabul edilene kadar aşağıdaki yol haritası geçerlidir.

## Yol haritası (v0.6 – 1.0)

13.12.2026'da "sonraki özellikleri sormadan planla" isteğiyle yazıldı. Buradaki seçimler
**önerilen kararlardır**, istediğin an değiştirilebilir. Her sürüm yine ayrı ayrıntılanır ve kodu
**START** ile başlar.

Sıranın gerekçesi: Kali çakışmaya bakıyor, bizim farkımız açıklama. Önce hız açığı kapanır (ilk
itiraz o olur), sonra yeni başlayanın "peki ne yapayım?" sorusu cevaplanır.

**13.12.2026:** 0.7.0, denetim düzeltmeleri, yeni port açıklamaları ve `--update` oldu; sonraki
sürüm numaraları birer kaydı.

### v0.6: hız ve güvenilirlik (yapıldı)

- Eşzamanlılık varsayılanı yükseltilir, açık dosya sınırı izin verilen en yükseğe çıkarılır. Sayı
  ölçümle seçilir: 1000, 2000 ve 4500 denenir, kayıplı ağda hiç port kaçırmayan en hızlısı alınır.
- Sessiz portlar bir kez daha denenir; zaman aşımı ölçülen bağlantı süresine göre ayarlanır.
- Selamlama bekleme süresi bağlantı zaman aşımından ayrılır (alt sınır 500 ms). Bedeli: çok geç
  selamlayan servisin adı kaçabilir; `--timeout` yükseltilince uzar.
- `--syn` saniyedeki paket sayısını kayba göre kendisi ayarlar.
- Banner, sayfa başlığı, sertifika, ARP ve betik girdileri için bozuk veri (fuzz) testleri.
- **Bitti sayılır:** `bench/lab.py` üç senaryoda on portun hepsini bulur; hedef temiz ağda 1 sn,
  güvenlik duvarlı cihazda 25 sn altı, kayıplı ağda 4 sn altı.

### v0.8: "peki ne yapayım?" (yapıldı)

**Sonuç (0.8.0):** maddelerin hepsi ve işletim sistemi tahmini yapıldı. `--explain` tavsiyesi port
başına değil, `lang/advice.txt` gruplarına göre. Temiz ağda `bench/lab.py` 10 sessiz açık portla
2,2 sn yerine 2,8 sn ölçtü (sessiz porta web sorusu yüzünden; `--no-checks` ile eski süre);
güvenlik duvarlı cihaz 21,5 sn, her taramada on port bulundu.

- Her uyarının altında bir eylem satırı, üç dilde ("Redis ayarında parola belirle"). `--explain`
  çıktısına "bu port açıksa ne yapmalı" bölümü.
- `--my-network`: bulunduğun yerel ağı kendisi bulup tarar; hedefsiz çalıştırınca bunu önerir.
- Sonucu dosyaya rapor olarak yazma (tek HTML sayfası, dış bağlantısız).
- İki taramayı karşılaştırma: "geçen seferden beri yeni açılan port" (`--save`, `--compare`).
- Renkli çıktı (`NO_COLOR` saygı görür), taramada ilerleme göstergesi.
- `--list-checks` ve tek kontrolü kapatma (`--skip-check ad`).

### v0.9: daha çok kontrol (yapıldı)

**Sonuç (0.9.0):** 16 kontrol (3'ü eskiydi). SNMP denemesi yok. Kategoriler `info` ve `login`;
seçme `--only-check` ve `--skip-check` ile, `--script` dosya almayı sürdürüyor. Her kontrol
yalnız kendi yazdığımız sahte sunucuya karşı denendi; gerçek Telnet, RDP, VNC, MongoDB,
Elasticsearch, memcached, Docker, MQTT ya da SMB sunucusuna karşı denenmedi.

Hepsi yalnız bilgi toplar; parola denemesi ve sömürü yok. Kendiliğinden çalışma kuralı: parola
göndermeyen ve veri değiştirmeyen kontroller.

- Telnet açık uyarısı, SMBv1 açık mı, VNC parolasız mı, RDP ağ düzeyinde doğrulama kapalı mı.
- Veritabanı ve servisler: MongoDB, Elasticsearch, memcached, Docker API (2375), MQTT anonim.
- Yönetim panelinin şifresiz HTTP'den sunulması; SSH'ta eski algoritmalar.
- SNMP `public` denemesi varsayılan parola denemesi sayılır: yalnız `--script` ile.
- Betik klasörü (`--script-dir`) ve betiklere TLS bağlantısı.

### v0.10: ağ kapsamı

- Az sayıda UDP portu: DNS, NTP, SNMP, mDNS, SSDP, NetBIOS (ev cihazlarının çoğu buradan görünür).
- Cihaz adı (ters DNS, mDNS, NetBIOS) ve üretici adı (Debian'ın `ieee-data` paketi varsa oradan).
- STARTTLS (25, 587, 143) ve 1.2'den eski TLS'in uyarılması.
- IPv6 için SYN taraması.
- Güvenlik duvarı sınaması, varsayılan kapalı ve yalnız `--syn` ile: `--source-port` ve
  `--fragment`. İkisi de yalnız kendi paketlerimizi değiştirir.

**Sonuç (13.12.2026): yapıldı.** `--udp`, `--names`, STARTTLS (110 da), eski TLS betiği, zayıf
sertifika, IPv6 SYN, `fe80::1%kart`, `--timing`, `--source-port`, `--fragment`. Gerçek araçla
denenenler: eski TLS yoklaması (`openssl s_server`), DNS ve ad okuma (`dnsmasq`). NTP, SNMP, SSDP,
NetBIOS ve STARTTLS yalnız kendi sahte sunucularımıza karşı denendi.

### v0.11: Kali hazırlığı

- `debian/` klasörü, internetsiz derleme, dolaylı bağımlılıkların ve `rustc` sürümünün Debian'la
  uyumu. man sayfası, kabuk tamamlamaları.
- GitHub'da otomatik test, lisans denetimi, `SECURITY.md`.
- `--help` ve hata metinlerinin Türkçe ve Azerbaycancası.

**Sonuç (13.12.2026): yazıldı, `.deb` henüz derlenip kurulmadı.** `debian/`, man sayfası, bash/zsh/
fish tamamlamaları, TR/AZ `--help`, GitHub testi, `SECURITY.md`, katkı şablonları, mimari belgesi.
Denenen: `vendor` klasörüyle ağsız derleme; bağımlılık lisansları GPL-3 ile uyumlu; 25 Debian
özellik paketi adı sid'de var (sources.debian.org). Bu makinede `dpkg` yok: `.deb` derlemesi,
`lintian` ve GitHub testi ancak push'tan sonra görülür. En az `rustc` 1.88 gerekiyor (kilitli `time` crate'i; Debian trixie'deki
1.85 yetmez, forky ve sid yeter). 1.88 ile derleme denenmedi. Komut satırı hata metinleri İngilizce kaldı (`clap`'inkiler).

### 1.0 ve başvuru

Ölçütler: kararlı komutlar ve JSON biçimi, üç dilin ana dil incelemesinden geçmiş olması,
çalışan Debian paketi, fuzz testlerinde bilinen çökme olmaması, ad için marka araması. Sonra
bugs.kali.org'da tek başvuru.

### Yapılmayacaklar

Sömürü ve parola deneme, sahte kaynak adres (decoy), Nmap betikleriyle uyumluluk, Nmap veri
dosyaları. İşletim sistemi tespiti
ve grafik arayüz 1.0 sonrasına kalır.

## Teknik tercihler

- `tokio` (eşzamanlı tarama), `clap` (komut satırı), `serde_json` (JSON çıktısı)
- Dil dosyaları: her dil için bir metin dosyası, programın içine gömülü. Eksik çeviri İngilizce gösterilir
- Az bağımlılık: Debian paketlemesini kolaylaştırır
- Modüller: hedef çözümleme, tarama, banner, açıklama/dil, çıktı

## Hız hedefi nasıl ölçülecek

Aynı makine, aynı yerel ağ hedefi, 65.535 port. RustScan ve `nmap -T4` ile karşılaştırılır.
Süreyle birlikte **bulunan açık port sayısı** da karşılaştırılır. Port kaçıran hızlı tarama başarı sayılmaz.

Tekrarlanabilir ölçüm: `bench/lab.py`, çalıştırma komutu dosyanın başında; `--rustscan <yol>` ile
RustScan de ölçülür.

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
