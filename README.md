# AiConvertor

AiConvertor, API yönetimi ve entegrasyon için bir gateway platformudur. Kontrol düzlemi proxy'leri, politikaları, ortamları ve dağıtımları yönetir. Worker'lar yapılandırmayı kontrol düzleminden alır ve trafiği politikalardan geçirip backend'lere iletir. Ürün tek bir çalıştırılabilir dosyadır; yapılandırma deposu gömülü SQLite'tır ve ayrı bir veritabanı kurulumu gerekmez.

## Modüller
Kaynak kod `src/` altındaki 12 projedir. Hepsi `AiConvertor.slnx` çözümündedir.

- `AiConvertor.Host`: tek çalıştırılabilir dosya (`aiconvertor`); rol seçimi, süreç barındırması ve `credentials new` komutu.
- `AiConvertor.Core`: ortak model ve araçlar; snapshot modeli, hata kataloğu, Outbound Guard, zarf şifreleme ve metrik yazıcısı.
- `AiConvertor.Spi`: eklenti sözleşmeleri; politika, log hedefi, konektör, kimlik kaynağı ve sayaç deposu.
- `AiConvertor.Agent`: Worker tarafındaki Agent bileşeni; kayıt, sertifika yenileme, senkron istemcisi, şifreli yerel snapshot ve log gönderimi.
- `AiConvertor.Api.Contracts`: `/v1` yönetim API sözleşmesi; istek ve yanıt tipleri, hata kodları ve gömülü OpenAPI belgesi.
- `AiConvertor.Storage`: yapılandırma deposunun altyapısı; SQLite bağlantısı, işlem ve şema göçü.
- `AiConvertor.Identity`: kimlik alanı; tüketici ve kimlik bilgisi modeli, secret özeti, JWT üretme ve doğrulama.
- `AiConvertor.Gateway`: veri düzlemi; dinleyiciler, rota tablosu, politika hattı, upstream yönetimi ve YARP ile iletim.
- `AiConvertor.Policies`: yerleşik politikalar ve Worker kimlik uçları (token, JWKS, introspect).
- `AiConvertor.Analytics`: trafik logu alımı, log deposu, log araması ve istek izi.
- `AiConvertor.ControlPlane`: yönetim API'si (`/v1`); ortamlar, proxy'ler, içe aktarma, dağıtım, audit, iç CA ve senkron sunucusu.
- `AiConvertor.Console`: yönetim konsolu; Blazor statik SSR, yönetim dinleyicisinin `/console` yolunda.

Yerleşik politika türleri: `api-key`, `basic-auth`, `jwt`, `oauth2-introspection`, `mtls`, `proxy-key`, `ip-filter`, `rate-limit`, `quota`, `concurrency-limit` ve `header-transform`.

## Gereksinimler
- **.NET 10 SDK:** en az 10.0.405. Daha eski SDK, CVE-2026-128145 açığını taşıyan çalışma zamanını programa gömer. `global.json` bu sürümü `rollForward: latestFeature` ile ister; daha yeni bir 10.0 SDK'sı da kullanılır. SDK yalnız derleme ve yayın için gerekir.
- **Linux'ta libicu:** Debian/Ubuntu'da `libicu*`, Alpine'de `icu-libs` ve `icu-data-full` paketleri. .NET Linux'ta kültür verisini ICU'dan okur. Paket derleme makinesinde ve ikiliyi çalıştıran makinede gerekir.
- **Çalışma zamanı:** yayınlanan tek dosya ikili .NET çalışma zamanını içinde taşır. İkiliyi çalıştıran makinede .NET kurulu olması gerekmez.

## Derleme
Komutu depo kökünde çalıştırın:
```bash
dotnet build AiConvertor.slnx -c Release
```
- Bütün projeler `net10.0` hedefler. Nullable açıktır ve uyarılar hata sayılır; uyarılı derleme başarısız olur.
- Paket sürümleri `Directory.Packages.props`'ta merkezîdir. Paket kaynağı `NuGet.config`'deki nuget.org'dur.
- Geliştirmede ikiliyi derlemeden çalıştırmak için [Çalıştırma (geliştirme)](#çalıştırma-geliştirme) bölümüne bakın.

## Yayın
Yayın `aiconvertor` ikilisini kendi kendine yeten tek dosya olarak üretir. RID `linux-x64` ya da `win-x64`'tür. Adımlar `linux-x64` içindir; Windows için `linux-x64` yerine `win-x64` yazın.

1. Eski çıktıyı silin. Çıktı klasöründe yalnız yeni yayının dosyaları kalmalıdır.
   ```bash
   rm -rf artifacts/yayin/linux-x64
   ```
2. Yayını depo kökünde çalıştırın:
   ```bash
   dotnet publish src/AiConvertor.Host/AiConvertor.Host.csproj -c Release -r linux-x64 -o artifacts/yayin/linux-x64 --nologo -warnaserror -p:AiConvertorRelease=true
   ```
3. Çıktıyı denetleyin. `artifacts/yayin/linux-x64/` klasöründe tam iki dosya vardır: `aiconvertor` (Windows'ta `aiconvertor.exe`) ve `appsettings.json`.
4. Sürümü denetleyin. İkiliyi yayınlandığı platformda çalıştırın:
   ```bash
   ./artifacts/yayin/linux-x64/aiconvertor --version
   ```
   Komut tek satır yazar ve 0 koduyla çıkar. Satır ürün sürümüyle başlar, gömülü .NET sürümünü ve RID'i taşır (ör. `aiconvertor 0.9.0 (.NET 10.0.16; linux-x64)`). Kaynak bir git deposundaysa sürüme `+<commit>` eki gelir.

Yayının özellikleri:
- RID verilince `AiConvertor.Host.csproj` şu ayarları açar: `PublishSingleFile`, `SelfContained`, `IncludeNativeLibrariesForSelfExtract` ve gömülü PDB. Yerel kütüphaneler ve hata ayıklama bilgisi ikilinin içindedir.
- Kırpma (trimming), ReadyToRun ve Native AOT kullanılmaz.
- `-warnaserror` uyarılı yayını başarısız sayar.
- `-p:AiConvertorRelease=true` kaynak kökünü `/_/` ile eşler (`PathMap`). Böylece ikili ve yığın izleri derleme makinesinin yolunu taşımaz.
- RID'siz derleme (`dotnet build`, `dotnet run`) bu ayarlardan etkilenmez.

## Hızlı başlangıç
Bu bölüm tek dosya ikilisini `all` rolüyle tek makinede çalıştırır: kontrol düzlemi ve Worker aynı süreçtedir. Adımlar bir OpenAPI belgesini içe aktarır, `api-key` politikasıyla dağıtır ve bir deneme isteği gönderir.

Adımlar şu varsayılan adresleri kullanır:

| Anahtar | Varsayılan | Hızlı başlangıçta |
|---|---|---|
| `ControlPlane:DataDirectory` | `data` | Veri dizini. Kaynak klasörünün dışında bir dizin verin; yeniden başlatmada aynı dizini verin. |
| `ControlPlane:ManagementUrl` | `http://127.0.0.1:5000` | Yönetim API'si ve konsol (`/console`). |
| `ControlPlane:InternalUrl` | `https://127.0.0.1:5443` | İç dinleyici. Gömülü Worker buraya bağlanır. |
| `Gateway:Listeners:Traffic` | `0.0.0.0:8080` | Trafik dinleyicisi. |
| `Gateway:Listeners:Operations` | `0.0.0.0:9090` | İşletim dinleyicisi (`/health/ready`). |

Öteki anahtarlar: [Kontrol düzlemini çalıştırma](#kontrol-düzlemini-çalıştırma), [Worker'ı çalıştırma](#workerı-çalıştırma) ve [Bağımsız gateway'i çalıştırma](#bağımsız-gatewayi-çalıştırma).

1. **Yayın:** tek dosyayı üretin ([Yayın](#yayın)). Çıktı `artifacts/yayin/<rid>/` klasöründedir: `aiconvertor` (Windows'ta `aiconvertor.exe`) ve `appsettings.json`.
2. **İlk başlatma:** çıktı klasöründe süreci başlatın. Windows'ta klasör `win-x64`, ikili `aiconvertor.exe`'dir.
   ```bash
   cd artifacts/yayin/linux-x64
   ```
   ```bash
   ./aiconvertor --role all --ControlPlane:DataDirectory=<kaynak klasörü dışında bir dizin>
   ```
   - Süreç her dinleyiciyi `Listener bound: <düzlem> <dinleyici> <port>` satırıyla bildirir ([Çalıştırma (geliştirme)](#çalıştırma-geliştirme) "Dinleyici raporu").
   - Worker henüz kayıtlı değildir ve `/health/ready` 503 döner. Yönetim API'si çalışır.
3. **Giriş:** `admin` kullanıcısının parolası `<veri dizini>/initial-admin-password` dosyasındadır. Oturum token'ı 8 saat geçerlidir ve yeniden başlatmadan sonra da geçerlidir. Komutları ikinci bir terminalde çalıştırın.
   - Parola ve token curl argümanına yazılmaz: argümanlar süreç listesinde görünür. Giriş gövdesi `giris.json`'dan (`--data @giris.json`), token başlığı `yetki.txt`'ten (`-H @yetki.txt`) okunur.
   - İki dosyayı `umask 077` ile yalnız size açık oluşturun ve işten sonra silin (10. adım). `printf` ve `read` kabuğun iç komutlarıdır; değerleri süreç listesine girmez.
   ```bash
   umask 077
   printf '{"username":"admin","password":"%s"}\n' "$(< <veri dizini>/initial-admin-password)" > giris.json
   ```
   ```bash
   curl -s -X POST http://127.0.0.1:5000/v1/auth/login -H "Content-Type: application/json" --data @giris.json
   ```
   Yanıttaki `token`'ı okuyun ve `Authorization` başlığını `yetki.txt`'e yazın. `read -s` değeri ekranda göstermez. Sonraki istekler başlığı `-H @yetki.txt` ile gönderir.
   ```bash
   read -rs -p "Giriş token'ı: " TOKEN && printf 'Authorization: Bearer %s\n' "$TOKEN" > yetki.txt
   ```
   PowerShell'de (Windows) iki dosyayı `$env:TEMP`'te oluşturun: bu dizin yalnız sizin kullanıcı profilinizdedir. `curl` yerine `curl.exe` yazın; Windows PowerShell 5.1'de `curl` başka bir komutun takma adıdır. Sonraki adımlarda `@yetki.txt` yerine `"@$yetki"` yazın.
   ```powershell
   $giris = Join-Path $env:TEMP "giris.json"; $yetki = Join-Path $env:TEMP "yetki.txt"
   Set-Content -LiteralPath $giris -Encoding ASCII -NoNewline -Value ('{"username":"admin","password":"' + (Get-Content -LiteralPath "<veri dizini>\initial-admin-password" -TotalCount 1) + '"}')
   curl.exe -s -X POST http://127.0.0.1:5000/v1/auth/login -H "Content-Type: application/json" --data "@$giris"
   $token = Read-Host "Giriş token'ı"; Set-Content -LiteralPath $yetki -Encoding ASCII -NoNewline -Value "Authorization: Bearer $token"; Remove-Variable token
   ```
   Kalıcı kurulumda parolayı hemen değiştirin ([Kontrol düzlemini çalıştırma](#kontrol-düzlemini-çalıştırma) "İlk giriş").
4. **Ortam ve kayıt token'ı:** `hizli` ortamını oluşturun. Sonra bu ortam için bir kayıt token'ı üretin. Yanıttaki `token` tek kullanımlıktır ve 15 dk geçerlidir.
   ```bash
   curl -s -X POST http://127.0.0.1:5000/v1/environments -H @yetki.txt -H "Content-Type: application/json" -d '{"name":"hizli","type":"test","protocol_family":"http"}'
   ```
   ```bash
   curl -s -X POST http://127.0.0.1:5000/v1/environments/hizli/enrollment-tokens -H @yetki.txt -H "Content-Type: application/json" -d '{}'
   ```
5. **Kayıt:** süreci durdurun (Ctrl+C). Süreci aynı veri diziniyle yeniden başlatın; kayıt token'ını `Agent__EnrollmentToken` ortam değişkeninde verin. Token'ı komut satırına yazmayın, çünkü komut satırı süreç listesinde görünür.
   ```bash
   Agent__EnrollmentToken=<kayıt token'ı> ./aiconvertor --role all --ControlPlane:DataDirectory=<aynı dizin>
   ```
   PowerShell'de değişkeni önce `$env:Agent__EnrollmentToken = "<kayıt token'ı>"` ile tanımlayın. Worker kayıt olur ve ortamın Worker listesinde `in_sync` görünür:
   ```bash
   curl -s -X GET http://127.0.0.1:5000/v1/environments/hizli/workers -H @yetki.txt
   ```
   Sonraki başlatmalarda token gerekmez; ortam değişkenini kaldırın. Worker'ın kimliği `<veri dizini>/agent` dizinindedir.
6. **İçe aktarma:** API'nizin OpenAPI 3 ya da Swagger 2.0 belgesinden `katalog` proxy taslağını oluşturun. Hedef `servers[0].url`'nin origin'i ve yoludur; `base_path` de o URL'nin yoludur. Örneğin `https://<API sunucusu>/katalog` adresinde backend `/katalog/urunler` yolunu görür. Backend bu yolu tanımıyorsa istekte `targets` verin. Belge dosyadaysa `source.url` yerine `source.content` alanına belgenin metnini JSON dizesi olarak yazın.
   ```bash
   curl -s -X POST http://127.0.0.1:5000/v1/proxies/import -H @yetki.txt -H "Content-Type: application/json" -d '{"proxy_id":"katalog","source":{"url":"https://<API sunucusu>/openapi.json"}}'
   ```
   Backend loopback adresinde olamaz (Outbound Guard). Backend aynı makinedeyse makinenin loopback dışı adresini kullanın.
7. **Politika:** taslağı ETag'iyle okuyun. Gövde `katalog.json` dosyasına, başlıklar ekrana yazılır.
   ```bash
   curl -s -X GET http://127.0.0.1:5000/v1/proxies/katalog -H @yetki.txt -D - -o katalog.json
   ```
   `katalog.json`'daki `policies` dizisini `[{"id":"anahtar","type":"api-key","config":{}}]` yapın. Taslağı başlıklardaki `ETag` değeriyle yazın. ETag'i tırnaklarıyla birlikte yazın: başlıklarda `ETag: "1"` varsa `<ETag>` yerine `"1"` yazın. Komut `If-Match` başlığını tek tırnak içinde verir, bu yüzden kabuk ETag'in tırnaklarını silmez. Tırnaksız değer 412 ERR-605 alır.
   ```bash
   curl -s -X PUT http://127.0.0.1:5000/v1/proxies/katalog -H @yetki.txt -H 'If-Match: <ETag>' -H "Content-Type: application/json" -d @katalog.json
   ```
   Tüketiciyi ve onun API anahtarını oluşturun. Yanıttaki `secret` anahtarın tam metnidir (`aik_…`) ve yalnız bu yanıtta görünür.
   ```bash
   curl -s -X POST http://127.0.0.1:5000/v1/consumers -H @yetki.txt -H "Content-Type: application/json" -d '{"id":"acme"}'
   ```
   ```bash
   curl -s -X POST http://127.0.0.1:5000/v1/environments/hizli/consumers/acme/credentials -H @yetki.txt -H "Content-Type: application/json" -d '{"type":"api_key"}'
   ```
8. **Dağıtım:** taslağı `hizli` ortamına dağıtın. İlk dağıtımda `expected_revision` 0'dır. Yanıt yeni `revision`'ı taşır.
   ```bash
   curl -s -X POST http://127.0.0.1:5000/v1/environments/hizli/deployments -H @yetki.txt -H "Content-Type: application/json" -d '{"action":"deploy","proxy_id":"katalog","expected_revision":0}'
   ```
   Revizyonun Worker'da uygulandığını denetleyin: `status` `succeeded` olur. Sonra `http://127.0.0.1:9090/health/ready` 200 döner.
   ```bash
   curl -s -X GET http://127.0.0.1:5000/v1/environments/hizli/revisions/1/workers -H @yetki.txt
   ```
9. **Deneme isteği:** isteği API anahtarıyla trafik dinleyicisine gönderin. Yol `base_path` ile belgedeki yoldur (ör. `/katalog/urunler`). Anahtarsız istek 401 alır.
   ```bash
   curl -s -X GET http://127.0.0.1:8080/katalog/urunler -H "X-API-Key: aik_…"
   ```
   Düz trafik dinleyicisinde anahtar ağda şifresiz gider. Canlı kullanımda HTTPS trafik dinleyicisini kullanın ([HTTPS trafik dinleyicisi](#https-trafik-dinleyicisi)).
10. **Log:** isteğin kaydını ortamın log aramasında bulun. Kayıtlar en yeni önce gelir. Kayıt yöntemi, yolu, durumu, proxy'yi ve tüketiciyi taşır; istek ve yanıt gövdesi kayıtta yoktur.
    ```bash
    curl -s -X GET http://127.0.0.1:5000/v1/environments/hizli/logs -H @yetki.txt
    ```
    İş bitince giriş gövdesini ve token başlığını silin: `rm -f giris.json yetki.txt` ve `unset TOKEN`. PowerShell'de: `Remove-Item -LiteralPath $giris, $yetki`.

## Çalıştırma (geliştirme)
```bash
dotnet run --project src/AiConvertor.Host
```

Rol `--role <rol>` ya da `--role=<rol>` ile seçilir; verilmezse `all` çalışır. Dört rol vardır:

| Rol | İçerik | Bölüm |
|---|---|---|
| `all` | Kontrol düzlemi ve Worker aynı süreçte, iki ayrı uygulama olarak (geliştirme, PoC) | [Kontrol düzlemini çalıştırma](#kontrol-düzlemini-çalıştırma) |
| `control-plane` | Yalnız kontrol düzlemi: yönetim API'si (`/v1`) ve Worker'ların bağlandığı iç dinleyici | [Kontrol düzlemini çalıştırma](#kontrol-düzlemini-çalıştırma) |
| `worker` | Veri düzlemi ve Agent; yapılandırmayı kontrol düzleminden alır | [Worker'ı çalıştırma](#workerı-çalıştırma) |
| `gateway-standalone` | Yalnız veri düzlemi; yapılandırmayı yerel bir snapshot dosyasından okur | [Bağımsız gateway'i çalıştırma](#bağımsız-gatewayi-çalıştırma) |

- `--role` anahtarı büyük/küçük harfe duyarsız, rol adı duyarlıdır.
- Yapılandırmadaki karşılığı `AiConvertor:Role`'dür: `--AiConvertor:Role=<rol>` ya da `AiConvertor__Role` ortam değişkeni de rol seçer. Komut satırı ortam değişkenine üstün gelir. `ROLE` ortam değişkeni rol seçmez.
- Değersiz `--role` (sonda ya da ardından `-` ile başlayan bir argüman gelirse) ve `--role=` reddedilir.
- Şu durumlarda süreç hatayı stderr'e yazar ve 2 koduyla çıkar:
  - geçersiz rol;
  - geçersiz gateway, kontrol düzlemi ya da Agent yapılandırması;
  - kontrol düzleminin başlatma hatası (ör. veritabanıyla uyuşmayan master key).
- **İçerik kökü:** `appsettings.json` ve göreli yollar (ör. `data`, `Gateway:SnapshotPath`) içerik köküne göre çözülür. İçerik kökü çalışma dizinidir; `dotnet run` ile `src/AiConvertor.Host` olur.
  - Unix'te çalışma dizini `/` ise (ör. `WorkingDirectory=` verilmemiş bir systemd hizmeti) içerik kökü çalıştırılabilir dosyanın dizinidir. Böylece `appsettings.json` okunur ve `data` `/data`'ya çözülmez.
  - `--contentRoot <dizin>`, `DOTNET_CONTENTROOT` ya da `ASPNETCORE_CONTENTROOT` ile açıkça verilen içerik kökü bu kuraldan önce gelir.
- **Yapılandırma değişikliği yeniden başlatma gerektirir:** `appsettings.json` ve `appsettings.<ortam>.json` başlangıçta bir kez okunur. Çalışan süreç dosya değişikliğini izlemez ve uygulamaz; değişiklikten sonra süreci yeniden başlatın.
  - Böylece çalışma anında yazılan bir ayar (ör. `Kestrel:Endpoints`) başlangıç denetimlerini atlatamaz.
  - `--hostBuilder:reloadConfigOnChange=true` ile yeniden yükleme açılmaz: süreç başlamaz, hatayı stderr'e yazar ve 2 koduyla çıkar.
  - Yeniden yüklemeyi kapatan argüman komut satırının başına eklenir. Bu yüzden sondaki değersiz bir anahtar (ör. `--ad` ya da `/ad`) onu değer olarak alamaz; komut satırı sağlayıcısı böyle bir anahtarı yok sayar.
- **Aynı anahtarı veren ortam değişkenleri:** Linux'ta ortam değişkeni adları harfe duyarlıdır. Yapılandırma sağlayıcısı adlardaki `__`'yu `:` yapar ve anahtarları harfe duyarsız birleştirir.
  - Bu yüzden aynı kaynaktaki iki ad aynı yapılandırma anahtarını verebilir (ör. `AiConvertor__Role` ile `AICONVERTOR__ROLE`). O zaman hangisinin kazanacağı rastgele olurdu.
  - Bu durumda süreç başlamaz, anahtarı (değeri değil) stderr'e yazar ve 2 koduyla çıkar.
  - Denetlenen adlar `AiConvertor`, `ControlPlane`, `Agent`, `Gateway`, `Kestrel` ya da `Logging` bölümündekiler ile `AllowedHosts` ve `ForwardedHeaders_Enabled`'dır.
  - `ASPNETCORE_` ve `DOTNET_` önekli adlarda çerçevenin barındırma anahtarları da denetlenir (ör. `DOTNET_ENVIRONMENT` ile `DOTNET_Environment`). Öneksiz ve önekli adlar ayrı ayrı denetlenir; `http_proxy` ile `HTTP_PROXY` gibi diğer çiftlere dokunulmaz.
  - Katmanlama değişmez: `appsettings.json`'daki bir anahtarı tek bir ortam değişkeniyle ezmek (ör. systemd `Environment=`) reddedilmez; ortam değişkeni kazanır.
- **Sürüm (`--version`):** `aiconvertor --version` stdout'a tek satır yazar ve 0 koduyla çıkar. Satır ürün sürümünü, gömülü .NET sürümünü ve RID'i taşır (ör. `aiconvertor 0.9.0 (.NET 10.0.16; linux-x64)`).
  - Tek dosya yayınında .NET sürümü ikiliye gömülü olandır; makinede kurulu sürümden farklı olabilir.
  - `--version` başka bir argümanla birlikte verilirse süreç başlamaz, stderr'e `The --version option must be used alone.` yazar ve 2 koduyla çıkar.
- **Dinleyici raporu:** süreç her bağlı dinleyiciyi başlayınca bir log olayıyla bildirir: `Listener bound: <düzlem> <dinleyici> <port>`. Port 0 ile açılan dinleyicinin gerçek portu buradan okunur.
  - Düzlemler `control-plane`, `worker` ve `gateway`'dir (`gateway-standalone` rolü). Dinleyiciler `management`, `internal`, `traffic`, `operations` ve `https`'tir; `https` yalnız `Gateway:Listeners:Https` verilince yazılır.
  - Olayın kategorisi `AiConvertor.Host.ListenerReport`, olay kimliği `1`'dir (`ListenerBound`). JSON konsol biçiminde olay adı yazılmaz; okuyucular olayı kategori ve olay kimliğiyle tanır.
- **Windows Hizmeti:** Windows'ta süreç hizmet denetim yöneticisi (SCM) altında başladığını kendisi algılar ve Windows Hizmeti olarak çalışır.

### Çıkış kodları
Süreç sonucunu çıkış koduyla bildirir; servis yöneticisi (systemd, Windows Hizmeti) yeniden başlatma kararını bu koda göre verir. Hata stderr'e tek satır olarak yazılır, yığın izi yazılmaz; ayrıntı logdadır.

| Kod | Anlamı | Yeniden başlatma |
|---|---|---|
| `0` | Normal durma. Başlatma sırasında gelen durdurma isteği (SIGTERM) de normal durmadır. | Gerekmez |
| `1` | Beklenmeyen hata ya da hatayla biten bir barındırılan servis (`all` rolünde gömülü Worker'ınki dâhil). | İşe yarayabilir |
| `2` | Yapılandırma hatası: geçersiz rol ya da ayar, okunamayan ya da bozuk yapılandırma dosyası, harfle ayrışan ortam değişkenleri, kontrol düzleminin başlatma hatası (ör. uyuşmayan master key). | İşe yaramaz; yapılandırma düzeltilir |
| `3` | Dinleyici bağlanamadı: port kullanımda, adres makinede yok ya da yetki yok (ör. Linux'ta root olmayan kullanıcıyla 1024 altı port). | Geçici olabilir (ör. port henüz boşalmamıştır) |

Kodun sınırları:
- **Kod 3 yalnız başlatmada verilir.** Başlatma tamamlandıktan sonra durmada görülen aynı türden bir hata barındırılan servisin hatasıdır ve kod 1'dir. Başlatma sırasında gelen durdurma isteği (SIGTERM) kod 0'dır; durdurmayı hatayla biten bir barındırılan servis istediyse kod 1'dir.
- **Dispose hatası sonucu ezmez.** Süreç durduktan sonra bir servis dispose sırasında hata verirse stderr'e `A service failed while being disposed (<istisna türü>).` yazılır. Kod 1, 2 ve 3 korunur; yalnız 0 1 olur.
- **Durma isteği olmadan biten servis hatalı sayılmaz.** Kod yalnız hatayla (istisnayla) biten barındırılan servisten 1 olur. Hatasız biten bir servis süreci durdurmaz; süreç o servis olmadan çalışmayı sürdürür.
  - İptalle (`OperationCanceledException`) biten bir servisi çerçeve loglar ve süreci durdurur, ama kod 0'dır. Agent'ın servisi böyle bitmez: yalnız durma isteğiyle biter.
- **`all` rolünde gömülü Worker'ın servis hatası başlatmayı iptal edebilir.** Worker'ın bir servisi Worker başlarken hatayla biterse Worker'ı durdurur. Worker'ın dinleyici başlatması (Kestrel) bu yüzden iptal edilebilir.
  - Süreç yine 1 koduyla çıkar. stderr'deki satır o zaman iptali (`OperationCanceledException`) anar; asıl hata logdadır.

systemd biriminde şu satırları kullanın. Birim yapılandırma hatasında (2) yeniden başlatma döngüsüne girmez; diğer hatalarda süreci 5 sn sonra yeniden başlatır.
```ini
Restart=on-failure
RestartPreventExitStatus=2
RestartSec=5
```

## Kontrol düzlemini çalıştırma
`control-plane` rolü kontrol düzlemini, yani yönetim API'sini (`/v1`) ve Worker'ların bağlandığı iç dinleyiciyi çalıştırır. Varsayılan `all` rolü buna ek olarak aynı süreçte bir Worker çalıştırır.
```bash
dotnet run --project src/AiConvertor.Host -- --ControlPlane:DataDirectory=<kaynak klasörü dışında bir dizin>
```

- **`all` rolünde Worker:** kontrol düzlemi başladıktan sonra aynı süreçte ikinci bir uygulama olarak, kendi dinleyicileri ve DI kabıyla başlar.
  - Trafik `Gateway:Listeners:Traffic`'te (varsayılan `0.0.0.0:8080`), sağlık uçları `Gateway:Listeners:Operations`'ta (varsayılan `0.0.0.0:9090`) dinlenir. HTTPS trafiği isteğe bağlıdır: `Gateway:Listeners:Https` ([HTTPS trafik dinleyicisi](#https-trafik-dinleyicisi)).
  - Worker kontrol düzlemine iç dinleyici üzerinden, mTLS ile bağlanır. `Agent:ControlPlaneUrl` verilmezse iç dinleyicinin adresi, `Agent:DataDirectory` verilmezse `<veri dizini>/agent` kullanılır.
  - Worker'ın kayıt olması için bir kayıt token'ı gerekir ([Worker'ı çalıştırma](#workerı-çalıştırma) "İlk kayıt"). Token verilmezse Worker hazır olmaz (`/health/ready` 503); yönetim API'si yine çalışır.
  - Worker'ın yapılandırması kontrol düzlemi kurulmadan doğrulanır; hatada süreç 2 koduyla çıkar. İki uygulama birlikte durur: biri durursa süreç kapanır.
  - Worker'ın trafik ya da işletim portu kullanımdaysa süreç 3 koduyla çıkar. Worker'da hatayla biten bir barındırılan servis süreci durdurur ve süreç 1 koduyla çıkar ([Çıkış kodları](#çıkış-kodları)).
- **Veri dizini:** varsayılanı `data`'dır ve içerik köküne göre çözülür. `dotnet run` ile `src/AiConvertor.Host/data/` olur; `.gitignore` bu klasörü dışlar. Kalıcı kullanımda kaynak klasörünün dışında bir dizin verin.
  - Dizinde `config.db` (yapılandırma deposu), `master.key` ve ilk başlatmadan sonra `initial-admin-password` bulunur.
  - Unix'te `config.db`, `config.db-wal`, `config.db-shm` ve `master.key` 0600'dür. Dizin grup ya da diğerlerine açıksa (ör. 0755) başlangıçta bir uyarı yazılır; dizinin modu değiştirilmez.
  - Dizini `chmod 700 <veri dizini>` ile daraltın. Dosya sistemi izinleri uygulamıyorsa (ör. WSL'de `/mnt/c`) süreç başlamaz; veri dizinini izinleri uygulayan bir dosya sisteminde tutun.
- **İlk giriş:** ilk başlatmada `admin` kullanıcısı kurulur ve parolası `<veri dizini>/initial-admin-password` dosyasına yazılır. Bu parolayla giriş yapın; yanıttaki `token` sonraki isteklerde `Authorization: Bearer <token>` olarak gönderilir.
  - Parola ve token curl argümanına yazılmaz: argümanlar süreç listesinde görünür. Gövde `--data @<dosya>` ile, token başlığı `-H @yetki.txt` ile okunur.
  - Dosyaları `umask 077` ile oluşturun ve işten sonra silin. `giris.json` ve `yetki.txt`'in yazımı ve Windows örneği (`$env:TEMP`): [Hızlı başlangıç](#hızlı-başlangıç) 3. adım.
  ```bash
  curl -s http://127.0.0.1:5000/v1/auth/login -H "Content-Type: application/json" --data @giris.json
  ```
  Parolayı hemen değiştirin (12–128 karakter); değişiklikten sonra `initial-admin-password` dosyası silinir. Gövdeyi `parola.json`'a yazın; yeni parola ekranda görünmez. Bu tarif `"` ve `\` içermeyen parola içindir: iki karakter JSON'da kaçış ister.
  ```bash
  umask 077
  read -rs -p "Yeni parola: " YENI_PAROLA
  printf '{"current_password":"%s","new_password":"%s"}\n' "$(< <veri dizini>/initial-admin-password)" "$YENI_PAROLA" > parola.json
  ```
  ```bash
  curl -s http://127.0.0.1:5000/v1/auth/password -H @yetki.txt -H "Content-Type: application/json" --data @parola.json
  ```
  İşten sonra silin: `rm -f giris.json parola.json yetki.txt` ve `unset TOKEN YENI_PAROLA`.
- **Dinleyici:** yönetim API'si varsayılan olarak yalnız loopback'te, düz HTTP ile dinler (`ControlPlane:ManagementUrl`, varsayılan `http://127.0.0.1:5000`). Düz HTTP loopback dışındaki bir adreste reddedilir. `--urls` ve `ASPNETCORE_URLS` bu rollerde yok sayılır.
  - Yönetim ya da iç dinleyici bağlanamazsa süreç hatayı stderr'e yazar ve 3 koduyla çıkar ([Çıkış kodları](#çıkış-kodları)). Nedenler: port kullanımda, adres makinede yok ya da yetki yok (ör. Linux'ta root olmayan kullanıcıyla port 80).
- **HTTPS ile uzaktan yönetim:** yönetim API'sini başka makinelere açmak için `https` bir adres ve işletmecinin PEM sertifikası verilir. Dinleyici TLS 1.2 ve 1.3 ile, yalnız HTTP/1.1 konuşur.
  ```bash
  dotnet run --project src/AiConvertor.Host -- --ControlPlane:DataDirectory=<kaynak klasörü dışında bir dizin> \
    --ControlPlane:ManagementUrl=https://0.0.0.0:5001 \
    --ControlPlane:ManagementCertificate:CertificateFile=/etc/aiconvertor/cp.crt.pem \
    --ControlPlane:ManagementCertificate:KeyFile=/etc/aiconvertor/cp.key.pem \
    --ControlPlane:ManagementHostNames=cp.example
  ```
  - Sertifika dosyasında önce sunucu sertifikası, ardından varsa ara sertifikalar bulunur. Anahtar dosyası şifresiz PEM'dir.
  - **Windows ve özel PKI:** Windows'ta sunucu ara sertifikayı yalnız zinciri güvenilen bir köke kurabildiğinde gönderir. Özel PKI kullanan kurulumda ara sertifika sunucu makinesinin `CA` deposunda, kök `Root` deposunda bulunmalıdır. Aksi halde yalnız köke güvenen istemci zinciri kuramayabilir.
  - Sertifikanın anahtarı RSA ≥ 2048 bit ya da EC ≥ 256 bit olmalıdır. Sertifika ve ara sertifikalar SHA-256 ya da daha güçlü bir algoritmayla imzalı olmalıdır. SHA-1 ya da MD5 imzalı, RSA-1024 ya da DSA anahtarlı sertifikayla süreç başlamaz.
  - Unix'te anahtar dosyası yalnız sahibine açık olmalıdır. Dosyanın sahibi hizmet hesabı ya da root'tur; grup ve diğerleri için izin biti yoktur (0600 ya da 0400).
    - Düzeltme: `chown <hizmet hesabı> /etc/aiconvertor/cp.key.pem` ve `chmod 600 /etc/aiconvertor/cp.key.pem`. Kurala uymayan dosyayla süreç başlamaz. Sahip yalnız Linux'ta denetlenir.
  - Host denetimi loopback adlarını, dinleyicinin bağlantıyı aldığı IP adresini ve `ControlPlane:ManagementHostNames`'teki adları kabul eder. İstemciler sertifikadaki bir DNS adıyla bağlanacaksa o ad bu listeye yazılır.
  - Sertifika ve anahtar dosyaları değişince süreç yeniden başlatılmadan yeni sertifikaya geçilir. Dosyalar 60 sn'de bir yoklanır; açık bağlantılar kesilmez.
  - Bitişe 30, 14 ve 7 gün kala `ManagementCertificateExpiring` uyarısı, bitişte `ManagementCertificateExpired` hatası yazılır.
- **İç dinleyici:** Worker'ların senkron protokolü (`/internal/sync/v1`) ayrı bir TLS dinleyicisindedir (`ControlPlane:InternalUrl`, varsayılan `https://127.0.0.1:5443`).
  - Worker'lar burada iç CA'dan aldıkları istemci sertifikasıyla (mTLS) kimlik kanıtlar. Sunucu sertifikası iç CA'dan otomatik üretilir. Port yönetim portundan farklı olmalıdır.
  - Başka makinedeki Worker'lar için iç dinleyici o makinelerden erişilebilir bir adreste açılır (ör. `https://0.0.0.0:5443`).
  - Loopback dışına açılan iç dinleyiciye yalnız Worker'ların bulunduğu ağlardan erişilebilmelidir (güvenlik duvarı ya da yük dengeleyici). Kimliksiz yüzeyinde (TLS el sıkışması, `GET ca`, `POST enroll`) istek hızı sınırı yoktur.
  - Bağlantı sayısı yalnız adres başına (IPv6'da /64) ve toplamda sınırlıdır.
- **Master key:** varsayılan yolu `<veri dizini>/master.key`'dir ve ilk başlatmada üretilir. Anahtarı veri dizini dışında tutmak için `ControlPlane:MasterKeyFile` ile yolunu verin.
  - Açıkça verilen anahtar hiçbir zaman üretilmez; dosya yoksa süreç başlamaz. Bu yüzden anahtarı bir kez varsayılan yolda ürettirip süreç durmuşken taşıyın.
- **Yedekleme:** süreç durmuşken `config.db` (varsa `config.db-wal` ile) ve master key'i yedekleyin. Master key'i veri diziniyle aynı yedeğe koymayın; aynı yedeği ele geçiren bütün secret'ları çözebilir. Anahtar kaybolursa secret değerler ve revizyonlar okunamaz.
  - `config.db` sayaç satırlarını da içerir. `key_by: client_ip` ve `sync_mode: local+merge` (varsayılan) ile bu satırlar istemci adresinin kendisini taşımaz. Satırlar kuruluma özgü anahtarla üretilen `h1:` özetini pencere ömrü boyunca (en çok 32 gün) taşır.
  - Anahtar kontrol düzleminde olduğu için özet hukuken hâlâ kişisel veridir; yedeklerin saklama süresi buna göre belirlenir.
- **OpenAPI belgesi:** yönetim API'sinin belgesi `docs/api/yonetim-api-v1.json`'dır. Belge derlemeye gömülür; çalışan süreç onu `GET /v1/openapi.json`'da sunar.

## Yönetim konsolu
Konsol kontrol düzleminin yönetim dinleyicisinde, `/console` yolundadır (`all` ve `control-plane` rolleri). Ayrı port açmaz; Worker'da konsol yoktur.

- **Adres:** varsayılan `http://127.0.0.1:5000/console`'dur. `/` adresi `/console`'a yönlendirir.
  - Konsolu başka makinelere açmak için yönetim dinleyicisi HTTPS ile açılır ([Kontrol düzlemini çalıştırma](#kontrol-düzlemini-çalıştırma) "HTTPS ile uzaktan yönetim"). Adres `https://<ad>:<port>/console` olur.
- **İlk giriş:**
  1. Kullanıcı adı `admin`'dir. Parola `<veri dizini>/initial-admin-password` dosyasındadır.
  2. Girişten sonra parolayı **Parola** sayfasında (`/console/account/password`) değiştirin. Değişiklikten sonra dosya silinir.
  - Oturum bir tarayıcı çerezindedir (`aic_console`). Kontrol düzlemi yeniden başlayınca oturumlar geçersiz olur; yeniden giriş yapın.
  - Konsol yönetim API'sini (`/v1`) oturumun token'ıyla çağırır. Bu yüzden konsoldaki her işlem API'nin yetkilendirmesinden geçer.
- **Dil:** Türkçe ve İngilizce. Sayfadaki dil bağlantıları (`?lang=tr`, `?lang=en`) seçimi `aic_lang` çerezine yazar. Çerez yoksa tarayıcının dili (`Accept-Language`), o da uymazsa İngilizce kullanılır.
- **Erişim adresi şablonu:** `ControlPlane:AccessUrlTemplate` her ortamın erişim adresini üretir; `{environment}` ortam adıyla değiştirilir (ör. `https://{environment}.api.example.com`).
  - Konsol adresi ortam listesinde ve dağıtım sayfasında gösterir. Konsolun istek deneme sayfası isteği bu adrese gönderir. Şablon yoksa deneme isteği çalışmaz (409 ERR-808).
  ```bash
  dotnet run --project src/AiConvertor.Host -- --ControlPlane:DataDirectory=<kaynak klasörü dışında bir dizin> \
    --ControlPlane:AccessUrlTemplate=http://192.168.1.10:8080
  ```
- **İstek deneme sayfası (konsolda "Test konsolu") ve loopback:** deneme isteğini tarayıcı değil, kontrol düzlemi gönderir; bağlantı Outbound Guard'dan geçer. Loopback adresi (`localhost`, `127.0.0.1`) hedef olamaz: istek 422 ERR-809 alır.
  - Tek makinede (PoC) şablonda makinenin loopback dışı adresini kullanın (yukarıdaki örnekte `192.168.1.10`). Worker'ın trafik dinleyicisi o adresi dinlemelidir: `all` rolünde varsayılan `Gateway:Listeners:Traffic` `0.0.0.0:8080`'dir.
  - Kontrol düzleminin giden kuralları da uygulanır: adres `ControlPlane:Outbound:Deny` listesindeki bir ağdaysa istek reddedilir.

## Worker'ı çalıştırma
`worker` rolü veri düzlemini ve Agent'ı çalıştırır. Yapılandırmayı kontrol düzleminin iç dinleyicisinden senkron protokolüyle alır. Yapılandırma deposuna bağlanmaz ve yönetim portu açmaz; yalnız trafik ve işletim dinleyicileri açılır.
```bash
dotnet run --project src/AiConvertor.Host -- --role worker --Agent:ControlPlaneUrl=https://<kontrol düzlemi>:5443 --Agent:DataDirectory=<kaynak klasörü dışında bir dizin>
```

| Anahtar | Varsayılan | Açıklama |
|---|---|---|
| `Agent:ControlPlaneUrl` | `worker` rolünde zorunlu; `all` rolünde iç dinleyicinin adresi | Kontrol düzleminin iç adresi (`ControlPlane:InternalUrl`): mutlak `https` URL'si; yol, sorgu ve fragment yok. |
| `Agent:DataDirectory` | `data/agent`; `all` rolünde `<ControlPlane:DataDirectory>/agent` | Agent'ın veri dizini. Göreli yol içerik köküne göre çözülür. |
| `Agent:WorkerName` | yok | Kayıtta bildirilen Worker adı (`[a-z0-9-]`, 1–64 karakter). Token üretilirken verilen ad önce gelir. |
| `Agent:EnrollmentToken` | yok | İlk kayıt için tek kullanımlık kayıt token'ı (`aic1.…`). Worker'ın geçerli bir kimliği varsa yok sayılır. |
| `Agent:EnrollmentTokenFile` | yok | Kayıt token'ını içeren dosyanın yolu. `Agent:EnrollmentToken` ile birlikte verilmez; iki anahtar birbirini dışlar. Kurallar tablonun altındadır. |

- **`Agent:EnrollmentTokenFile` kuralları:**
  - Yol tam nitelikli olmalıdır (ör. `/run/credentials/aiconvertor.service/enrollment-token`, `C:\ProgramData\AiConvertor\enrollment-token`).
  - Dosya yoksa token verilmemiş sayılır: kayıttan sonra yalnız dosyayı silin.
  - Unix'te dosya yalnız sahibine açık olmalıdır (0600; sahibi hizmet kullanıcısı ya da root).
  - systemd `LoadCredential=` dosyasında (dizini `CREDENTIALS_DIRECTORY`) yalnız sahip denetlenir, mod bitleri denetlenmez. Windows'ta izin denetimi yoktur.
- Geçersiz değerde ya da `worker` rolünde `Agent:ControlPlaneUrl` yokken süreç başlamaz ve 2 koduyla çıkar. Mesaj değeri, özellikle token'ı, içermez.
- Trafik ya da işletim dinleyicisi bağlanamazsa (port kullanımda, adres makinede yok, yetki yok) süreç hatayı stderr'e yazar ve 3 koduyla çıkar ([Çıkış kodları](#çıkış-kodları)).
- `Gateway:Listeners:*` anahtarları ve reddedilen çerçeve ayarları [Bağımsız gateway'i çalıştırma](#bağımsız-gatewayi-çalıştırma) bölümündekiyle aynıdır. `Gateway:SnapshotPath` bu rolde okunmaz.
- **Veri dizini:** Worker'ın kimliği (`identity.bin`), son uygulanan snapshot (`snapshot.bin`) ve ikisini şifreleyen, Worker'a özel anahtar (`agent.key`) buradadır.
  - Dizin ilk kayıtta oluşur; her Worker'ın kendi dizini olur. Kontrol düzlemi kapalıyken de Worker son revizyonla başlar ve trafik işler.
- **İlk kayıt:**
  1. Yönetim API'sinde ortamı oluşturun ve o ortam için bir kayıt token'ı üretin (`admin`). Yanıttaki `token` tek kullanımlıktır ve 15 dk geçerlidir.
     ```bash
     curl -s http://127.0.0.1:5000/v1/environments/<ortam>/enrollment-tokens -H @yetki.txt -H "Content-Type: application/json" -d '{}'
     ```
  2. Worker'ı token'la başlatın: `Agent__EnrollmentToken=<kayıt token'ı>` ortam değişkeniyle ya da `--Agent:EnrollmentToken=<kayıt token'ı>` ile. Komut satırı süreç listesinde görünür; ortam değişkenini tercih edin. Worker iç CA'yı token'daki özetle doğrular, kayıt olur ve ortamın etkin revizyonunu uygular.
     - **systemd altında** token birimdeki `Environment=` satırıyla ya da `ExecStart` argümanıyla verilmez. `Environment=` değerleri yerel kullanıcılara D-Bus üzerinden açıktır; argümanlar süreç listesinde görünür.
     - Token `Agent__EnrollmentToken=<kayıt token'ı>` satırı olarak sahibi root ve modu 0600 olan bir dosyaya yazılır. Dosya birime `EnvironmentFile=` ile verilir. Kayıttan sonra dosyayı silin ve `EnvironmentFile=` satırını kaldırın.
  3. Sonraki başlatmalarda token gerekmez; ortam değişkenini kaldırın. 24 saatlik Worker sertifikası ömrünün yarısında kendiliğinden yenilenir. Kontrol düzlemi erişilemezken yenileme sertifikanın bitişine dek denenir (bkz. "Kontrol düzlemi kesintisi").
  - `all` rolünde aynı akış geçerlidir: ortam ve token yönetim API'siyle oluşturulur, süreç `Agent__EnrollmentToken` ve aynı veri diziniyle yeniden başlatılır.
- **Durum:** `GET /v1/environments/<ortam>/workers` Worker'ları `in_sync` ya da `degraded` (nedenleriyle) gösterir. Worker `DELETE /v1/environments/<ortam>/workers/<id>` ile iptal edilir. İptal edilen Worker yeni revizyon almaz, son revizyonla trafik işlemeyi sürdürür.
- **Kontrol düzlemi kesintisi:** Worker trafiği etkin revizyonla işlemeyi sürdürür ve sertifikasını bitişine dek yenilemeyi dener. Kontrol düzlemi sertifika hâlâ geçerliyken dönerse senkron kendiliğinden toparlanır. Tolerans, kesintinin başladığı andaki kalan sertifika ömrüdür: en kötü ~12 sa, en iyi ~24 sa.
  - Aşılırsa sertifikanın süresi dolar: senkron ve rapor durur, trafik etkin revizyonla sürer ve Worker `degraded` (`heartbeat_lost`) görünür.
  - Worker bitişten sonraki 7 gün boyunca (grace) süresi dolmuş sertifikayla yenilemeyi dener. Kontrol düzlemi bu sürede dönerse senkron kendiliğinden toparlanır.
  - Grace de aşılırsa (bitiş + 7 gün) kontrol düzlemi döndükten sonra şu adımlarla kurtarın:
    1. Ortam için yeni bir kayıt token'ı üretin ("İlk kayıt" 1. adım).
    2. Worker'ı `Agent__EnrollmentToken=<yeni token>` ile yeniden başlatın. Kayıt bitene dek Worker trafik almaz.
    3. Eski Worker kaydını `DELETE /v1/environments/<ortam>/workers/<eski id>` ile silin.
  - `aiconvertor.agent.certificate.remaining` 6 sa'in altına inince alarm verin. Değer 0 ise Worker grace'tedir. Kurtarma adımları yalnız grace'in 7 günü aşılırsa gerekir.
- **Sayaç birleştirme:** `sync_mode: local+merge` olan rate-limit ve quota sayaçları (varsayılan mod) `worker` ve `all` rollerinde Worker'lar arasında kontrol düzlemi üzerinden birleşir. Birleştirme yalnız Worker'larda olur: `gateway-standalone`'da her süreç kendi sayacını tutar.
  - **Saklama:** birleştirilen anahtarlar, istemci başına olanlar (`key_by: client_ip`) dâhil, kontrol düzleminin deposunda pencere ömrü boyunca saklanır ve yedeklere girer. Bölüm `h1:` özetiyle saklanır ve özet hukuken hâlâ kişisel veridir.
  - **Alarm:** bekleyen sayaç verisi varken 15 sn boyunca uygulanan onay olmazsa `aiconvertor.gateway.counters.merge_stale` 1 olur. O zaman bir kez `CounterMergeStale` Warning'i yazılır (kategori `AiConvertor.Gateway.Policies.LocalCounterStore`).
    - İlk uygulanan onaydan sonra gösterge 0 olur ve `CounterMergeRecovered` Information'ı yazılır.
    - Onaylar sürerken kuyruğun birikmesi bu alarmı üretmez. Kirli kuyruk 15 sn boyunca her turda bir gönderime sığmazsa aynı kategoride bir kez `CounterMergeBacklog` Warning'i yazılır. Kuyruk yetişince `CounterMergeBacklogCleared` Information'ı yazılır.
  - **Kontrol düzlemi kesintisinde yerel limit:** trafik reddedilmez; her Worker bilinen son toplam ve kendi sayımıyla karar verir. Pencere dönünce yalnız kendi sayımı kalır; uzun bir kesintide izin verilen toplam `limit × Worker sayısı`na dek çıkabilir.
  - **Ortam silme:** `DELETE /v1/environments/<ortam>` ortamın sayaçlarını da siler. Aynı adla yeniden oluşturulan ortam eski kota pencerelerini görmez.
  - **Doğruluk sınırı:** fazla izin normalde öteki Worker'ların bir tur aralığındaki (5 sn) trafiğiyle sınırlıdır.
    - İstisna: Worker bir anahtarı ilk gördüğünde ya da yeniden başladığında, ilk onaydan önceki kendi trafiği yerel kararla izin alır.
    - Token bucket kovası yeniden başlatmada dolu başlar ve taban çizgisinden önceki tüketim borç yazılmaz.
    - Worker başına verim tavanı ≈ 1 024 delta / 5 sn'dir. Kirli girişler bundan hızlı oluşursa (ör. çok sayıda istemcide `key_by: client_ip`) birleşme ≈ ⌈kuyruk / 1 024⌉ tur gecikir ve doğruluk yerel limite yaklaşır.
  - **Saat eşitlemesi:** Worker ve kontrol düzlemi saatlerini NTP ile eşitleyin. Pencereler UTC'ye hizalıdır ve Worker'ın saatiyle hesaplanır. CP saatine göre süresi geçmiş ya da 1 günden çok ileride olan giriş yazılmaz; o anahtar Worker'da süreli olarak yalnız yerel sayılır.

## Worker kimlik uçları
`worker` ve `all` rollerinde Worker, trafik dinleyicisinde ayrılmış `/.aiconvertor/` önekinde üç uç sunar:
- token: `POST /.aiconvertor/oauth2/token` (OAuth2 `client_credentials`);
- JWKS: `GET /.aiconvertor/oauth2/jwks`;
- introspect: `POST /.aiconvertor/oauth2/introspect`.

Uçlar Worker'ın etkin kimlik kümesiyle çalışır; kontrol düzlemi kapalıyken de token verilir.
- **Ayrılmış önek:** önek bütün rollerde rota tablosuna girmez. Proxy yolları öneki kullanamaz (dağıtım `reserved_path` ile reddedilir). `base_path` `/` olan catch-all bir proxy de bu yolları yakalayamaz ve backend'e iletmez.
  - `gateway-standalone`'da kimlik uçları yoktur: ayrılmış yollar 404 `ERR-101` alır. Kimlik politikalı rotalar yerel kimlik kümesi dosyası etkinleşene dek 503 `ERR-501` döner ([Yerel kimlik kümesi dosyası](#yerel-kimlik-kümesi-dosyası)).
- **Düz HTTP uyarısı:** düz trafik dinleyicisi (`Gateway:Listeners:Traffic`, varsayılan 8080) yalnız düz HTTP/1.1'dir. Orada API anahtarı, Basic parolası, istemci secret'ı ve token ağda şifresiz gider.
  - Canlı kullanımda istemcileri HTTPS trafik dinleyicisine yönlendirin ([HTTPS trafik dinleyicisi](#https-trafik-dinleyicisi); kimlik uçları ve rotalar orada da çalışır). Ya da trafik dinleyicisinin önüne TLS sonlandıran bir yük dengeleyici koyun.
  - Düz dinleyici kapatılamaz; yalnız güvenilir bir ağa açın.
- **Örnek akış** (yönetim API'si `operator` ister; `<ortam>` Worker'ın ortamı, `<worker>` Worker'ın trafik adresidir):
  1. Tüketiciyi oluşturun. Tüketici ortamlar üstüdür; kimlik bilgileri her ortamda ayrıdır ve bir ortamın Worker'ı yalnız o ortamınkileri alır.
     ```bash
     curl -s http://127.0.0.1:5000/v1/consumers -H @yetki.txt -H "Content-Type: application/json" -d '{"id":"acme"}'
     ```
  2. **API anahtarı:** kimlik bilgisini oluşturun. Yanıttaki `secret` anahtarın tam metnidir (`aik_…`) ve yalnız bu yanıtta bir kez görünür; kontrol düzlemi yalnız özetini saklar.
     ```bash
     curl -s http://127.0.0.1:5000/v1/environments/<ortam>/consumers/acme/credentials -H @yetki.txt -H "Content-Type: application/json" -d '{"type":"api_key"}'
     ```
     Proxy'ye `{"id":"key","type":"api-key","config":{}}` politikasını ekleyip dağıtın. İstemci anahtarı `X-API-Key` başlığında gönderir; başlık backend'e iletilmez.
     ```bash
     curl -s http://<worker>:8080/<proxy yolu> -H "X-API-Key: aik_…"
     ```
  3. **Token:** `client` kimlik bilgisini oluşturun (`token_ttl_seconds` 60–86 400, verilmezse 3 600). Yanıtta `client_id` (`cl-…`) ve bir kez görünen `secret` vardır. Ortamın imza anahtarı ilk `client` kimlik bilgisiyle kendiliğinden üretilir.
     ```bash
     curl -s http://127.0.0.1:5000/v1/environments/<ortam>/consumers/acme/credentials -H @yetki.txt -H "Content-Type: application/json" -d '{"type":"client"}'
     curl -s http://<worker>:8080/.aiconvertor/oauth2/token -u 'cl-…:<secret>' -d grant_type=client_credentials
     ```
     Yanıttaki `access_token`, `jwt` politikalı (`{"id":"bearer","type":"jwt","config":{}}`) proxy'de `Authorization: Bearer <access_token>` ile kullanılır. Token yalnız verildiği ortamda geçerlidir; aynı ortamın bütün Worker'ları onu doğrular.
  4. **Worker'a yayılma:** şu işlemler ortamın kimlik neslini 1 artırır: kimlik bilgisi oluşturma ve silme, tüketici silme, imza anahtarı döndürme.
     - Ortamın Worker'ları yeni kümeyi senkronla çeker ve etkinleştirir (`IdentitySetApplied` logu, `aiconvertor.agent.identity.generation` metriği).
     - Silinen kimlik bilgisi yeni küme etkinleşince reddedilir; önceden alınmış token da geçersiz olur. Kimlik bilgisi `DELETE /v1/environments/<ortam>/consumers/acme/credentials/<id>` ile silinir.
- **Yeni Worker:** kimlik kümesi ilk çekimle etkinleşene dek kimlik politikalı rotalar 503 `ERR-501`, token ucu 503 `temporarily_unavailable` döner.
  - Kimlik bilgisi hiç oluşturulmamış ortamda da küme ilk çekimle etkinleşir (boş küme); o ortamda kimlik politikalı rotalar 401 alır.
  - Küme Worker'ın veri dizininde (`identity-set.bin`) şifreli saklanır. Worker kontrol düzlemi kapalıyken yeniden başlarsa son kümeyle açılır.

## Bağımsız gateway'i çalıştırma
`gateway-standalone` rolü yalnız veri düzlemini çalıştırır. Yapılandırmayı yerel bir snapshot dosyasından, isteğe bağlı kimlik kümesini yerel bir kimlik kümesi dosyasından okur; kontrol düzlemi gerekmez.
```bash
dotnet run --project src/AiConvertor.Host -- --role gateway-standalone --Gateway:SnapshotPath=<yol>
```

| Anahtar | Varsayılan | Kapsam | Açıklama |
|---|---|---|---|
| `Gateway:Listeners:Traffic` | `0.0.0.0:8080` | Rolden bağımsız; `worker` ve `all` rollerinde de geçerli | Trafik dinleyicisi. IPv4 için `adres:port`, IPv6 için `[adres]:port`; port açıkça yazılır. |
| `Gateway:Listeners:Operations` | `0.0.0.0:9090` | Rolden bağımsız; `worker` ve `all` rollerinde de geçerli | İşletim dinleyicisi: `GET /health/live`, `GET /health/ready`, `GET /metrics` (Prometheus metin biçimi). |
| `Gateway:Listeners:Https` | yok (kapalı) | Rolden bağımsız: `gateway-standalone`, `worker` ve `all` | HTTPS trafik dinleyicisi (ör. `0.0.0.0:8443`); verilmezse açılmaz. Port trafik ve işletim portlarından farklı olmalıdır. Ayrıntı: [HTTPS trafik dinleyicisi](#https-trafik-dinleyicisi). |
| `Gateway:Listeners:Limits:MaxConnections` | yok (sınırsız) | Rolden bağımsız: `gateway-standalone`, `worker` ve `all` | Düz ve HTTPS trafik dinleyicilerinin toplam eşzamanlı bağlantısı; aralık 1–1 000 000. Sınırı aşan bağlantı el sıkışmadan önce kapanır ve `aiconvertor.gateway.connections.rejected{reason="total_limit"}` 1 artar. İşletim dinleyicisi sayılmaz. Tek başına verilirse tek bir kaynak bütün yuvaları boşta bağlantılarla tutabilir; `MaxConnectionsPerAddress` ile birlikte verin. Yük dengeleyici arkasında öndeki cihazın sınırını kullanın. |
| `Gateway:Listeners:Limits:MaxConnectionsPerAddress` | yok (sınırsız) | Rolden bağımsız: `gateway-standalone`, `worker` ve `all` | Bir uzak adresten eşzamanlı trafik bağlantısı; aralık 1–1 000 000 ve `MaxConnections`'tan büyük olamaz. Aşımda `reason="address_limit"` sayılır. Adresin tanımı tablonun altında, "Bağlantı sınırlarının adresi" maddesindedir. |
| `Gateway:Listeners:Limits:MinRequestBodyBytesPerSecond` | Kestrel'in değeri: 240 | Rolden bağımsız: `gateway-standalone`, `worker` ve `all` | İstek gövdesinin en düşük veri hızı (bayt/sn); aralık 1–1 000 000 000. Ödemesiz süreden sonra hızın altında kalan istek kesilir. **Sunucu geneli.** |
| `Gateway:Listeners:Limits:MinRequestBodyGraceSeconds` | Kestrel'in değeri: 5 | Rolden bağımsız: `gateway-standalone`, `worker` ve `all` | İstek gövdesi hızının ödemesiz süresi (sn); aralık 2–300. **Sunucu geneli.** |
| `Gateway:Listeners:Limits:MinResponseBytesPerSecond` | Kestrel'in değeri: 240 | Rolden bağımsız: `gateway-standalone`, `worker` ve `all` | Yanıtın en düşük veri hızı (bayt/sn; istemcinin okuma hızı); aralık 1–1 000 000 000. **Sunucu geneli.** |
| `Gateway:Listeners:Limits:MinResponseGraceSeconds` | Kestrel'in değeri: 5 | Rolden bağımsız: `gateway-standalone`, `worker` ve `all` | Yanıt hızının ödemesiz süresi (sn); aralık 2–300. **Sunucu geneli.** |
| `Gateway:Listeners:Limits:Http2MaxStreamsPerConnection` | Kestrel'in değeri: 100 | Rolden bağımsız: `gateway-standalone`, `worker` ve `all` | HTTP/2 bağlantısı başına eşzamanlı akış (HTTPS trafik dinleyicisi); aralık 1–1 000. **Sunucu geneli.** |
| `Gateway:Listeners:Limits:RequestHeadersTimeoutSeconds` | Kestrel'in değeri: 30 | Rolden bağımsız: `gateway-standalone`, `worker` ve `all` | İstek başlıklarının alınma süresi (sn); aralık 1–300. Başlıkları bu sürede tamamlanmayan istek kesilir. **Sunucu geneli.** |
| `Gateway:ResponseReadAhead:Enabled` | `false` (kapalı) | Rolden bağımsız: `gateway-standalone`, `worker` ve `all` | Yanıt ön okumasını açar ([HTTPS trafik dinleyicisi](#https-trafik-dinleyicisi) "Yavaş okuyucular"). Ayar deneyseldir; sonraki sürümlerde değişebilir ya da kalkabilir. Değer kuralları tablonun altındadır. |
| `Gateway:SnapshotPath` | `gateway.json` (`appsettings.json`) | Yalnız `gateway-standalone` | Snapshot dosyası. Göreli yol içerik köküne göre çözülür; `dotnet run` ile içerik kökü `src/AiConvertor.Host`'tur. |
| `Gateway:IdentitySetPath` | yok | Yalnız `gateway-standalone`; `worker`, `all` ve `control-plane` rollerinde verilirse süreç 2 koduyla durur | Yerel kimlik kümesi dosyası (aşağıda "Yerel kimlik kümesi dosyası"). Göreli yol içerik köküne göre çözülür; snapshot dosyası olamaz. Verilmezse kimlik politikalı rotalar 503 `ERR-501` döner. |
| `Gateway:SnapshotPollSeconds` | `2` | Yalnız `gateway-standalone` | Snapshot ve kimlik kümesi dosyalarının yoklanma aralığı; 1–60 arası tam saniye. |

- Dosya yoksa ya da geçersizse süreç çalışır ama hazır olmaz (`/health/ready` 503). Geçerli bir dosya okununca hazır olur. Sonraki geçersiz dosyalar etkin revizyonu bozmaz.
- Uygulanan dosyada rota çakışması varsa (iki proxy'nin aynı yol, host, başlık ve metot ölçütleri) süreç loga tek bir uyarı yazar ve çalışmayı sürdürür; istekler dosyada önce gelen proxy'ye gider.
- Dinleyiciler yalnız `Gateway:Listeners:*` ile açılır; `--urls` ve `ASPNETCORE_URLS` bu rolde yok sayılır.
- **`Gateway:ResponseReadAhead:Enabled` kuralları:** değer `true` ya da `false`'tır; değer ve anahtar adı büyük/küçük harf duyarsızdır.
  - Başka bir değer (boş dize, boşluklu yazım, `1`, `yes`, `on`) süreci 2 koduyla durdurur.
  - `Enabled` altındaki alt anahtar, `Gateway:ResponseReadAhead` bölümüne verilen değer ve bu bölümde bilinmeyen anahtar da süreci 2 koduyla durdurur. İleti değeri yazmaz.
  - `all` rolünde değer kontrol düzlemi kurulmadan denetlenir.
- **Bilinmeyen dinleyici anahtarı:** `Gateway:Listeners` altında yalnız `Traffic`, `Operations`, `Https` ve `Limits` anahtarları vardır; ad büyük/küçük harf duyarsızdır. Şunlar süreci 2 koduyla durdurur:
  - başka bir anahtar (ör. yazım hatalı `Gateway:Listeners:Trafic` ya da `Gateway:Listeners:HandshakeTimeout`);
  - `Traffic`, `Operations` ya da `Https` altındaki bir alt anahtar (ör. `Gateway:Listeners:Https:Url`): bu üç anahtar yalnız değer taşır;
  - `Gateway:Listeners:Limits` bölümüne verilen değer (ör. `Gateway__Listeners__Limits=100`): sınırlar yalnız alt anahtarlarla verilir;
  - `Gateway:Listeners` bölümüne verilen değer (ör. `Gateway__Listeners=0.0.0.0:80`): dinleyiciler yalnız alt anahtarlarla verilir. İleti `Gateway:Listeners must be a section, not a value.`'dır. Boş bölüm (JSON'da `"Listeners": {}`) değer sayılmaz.
  - İleti anahtarın yolunu yazar, değeri yazmaz. Gerekçe: yok sayılan anahtar işletmeciyi var sanılan bir dinleyici ya da sınırla çalıştırırdı.
- **Dinleyici sınırları (`Gateway:Listeners:Limits:*`):** anahtarların hepsi isteğe bağlıdır. Anahtar verilmezse davranış değişmez: Kestrel'in değeri kalır, bağlantı sınırı yoktur.
  - Değer yalnız rakamlardan oluşan bir tam sayıdır: işaret, boşluk, ondalık ayırıcı ve üs yoktur. Geçersiz ya da aralık dışı değer ve bilinmeyen `Limits` anahtarı süreci 2 koduyla durdurur. İleti anahtarı ve aralığı yazar.
  - Hızla ödemesiz süreden yalnız biri verilirse öteki Kestrel'in değerinde kalır (240 bayt/sn ya da 5 sn).
  - **Sunucu geneli:** veri hızı, HTTP/2 akış ve istek başlıkları zaman aşımı sınırları Kestrel'in sunucu geneli ayarlarıdır. Trafik dinleyicileriyle birlikte işletim dinleyicisini de kapsar. Bağlantı sınırları (`MaxConnections`, `MaxConnectionsPerAddress`) yalnız trafik dinleyicilerine uygulanır.
  - **Bağlantı yuvasının süresi (`MaxConnections` ile):** iki durum ayrıdır.
    - Hiç bayt göndermeyen bağlantı `MaxConnections` yuvasını Kestrel'in `KeepAliveTimeout`'u (130 sn) kadar tutar. `RequestHeadersTimeoutSeconds` bu durumu kısaltmaz.
    - Başlığı yarım kalan bağlantı yuvayı en çok `RequestHeadersTimeoutSeconds` kadar tutar (varsayılan Kestrel'in 30 sn'si).
  - **Bağlantı sınırlarının adresi:** sınırlayıcı TLS'ten ve istekten önce çalışır. Bu yüzden adres TCP eşidir, `trusted_proxies` ile çözülen istemci IP'si değildir.
    - Adres IPv4 adresidir ya da IPv6 /64 önekidir; IPv4'e eşlenmiş IPv6 IPv4 sayılır. `trusted_proxies` ve `X-Forwarded-For` bu adresi değiştirmez.
    - L7 ters vekil ya da kaynak adresi çeviren (SNAT) L4 yük dengeleyici arkasında bütün bağlantılar vekilin adresinden gelir ve tek bölümde sayılır.
    - O durumda `MaxConnectionsPerAddress`'i vermeyin ya da vekilin bağlantı havuzundan büyük seçin. İstemcinin kaynak adresini koruyan L4 dengeleyicide adres istemcinindir.
  - **Adres başına sınırın çarpımı:** sınır yalnız tek adresin bağlantılarını sınırlar. Adres sayısı × `MaxConnectionsPerAddress` bir proxy'nin `max_concurrent_requests`'ine ulaşınca çok adresten gelen yavaş istemciler o proxy'nin bulkhead'ini yine doldurur.
    - IPv6'da adres bir /64 önekidir: /48 ya da daha geniş bir ağı olan istemci çok sayıda /64 kullanabilir.
  - `all` rolünde sınırlar yalnız Worker düzlemine uygulanır; kontrol düzleminin dinleyicileri etkilenmez.
- `ForwardedHeaders_Enabled=true` ve `Kestrel:Endpoints` ayarları reddedilir; süreç başlamaz. İstemci IP'si yalnız snapshot'taki `trusted_proxies` ile belirlenir.
- `AllowedHosts` gateway dinleyicilerinde yalnız `*` olabilir (tanımsız ya da boş da geçerlidir). Başka her değer (ör. `example.com`, `a.example;b.example`) reddedilir ve süreç başlamaz.
  - Gerekçe: çerçevenin host filtresi rota tablosundan önce çalışır ve katalog dışı bir 400 döndürürdü. Host eşleşmesini rota tablosu ve snapshot'taki `trusted_forwarded_hosts` yapar. Host'un `appsettings.json`'ındaki `*` geçerlidir.
- Gateway rollerinde `Yarp.ReverseProxy` ve `Microsoft.AspNetCore.Hosting.Diagnostics` log kategorileri tüm log sağlayıcılarında kapalıdır. Gerekçe: bu kategoriler isteğin URL'sini sorgu dizesiyle yazar.
  - Sağlayıcıya özgü düzeyler (ör. `Logging:Console:LogLevel:Default`) bu kapamayı ezmez.
  - Bu kategorilerden daha uzun bir kategori adıyla yazılan sağlayıcı kuralı (ör. `Logging:Console:LogLevel:Yarp.ReverseProxy.Forwarder`) korumayı o kategori için kaldırır.
- **Snapshot dosyası:** dosyanın JSON modeli `src/AiConvertor.Core/Configuration/ConfigSnapshot.cs`'tedir. Kontrol düzlemindeki bir revizyonun snapshot'ı `GET /v1/environments/<ortam>/revisions/<revizyon>/snapshot` ile (`admin`) alınır. Bu çıktıda secret değişkenler ve proxy key'lerin `secret_hash`'i `***` ile maskelidir; dosyayı kullanmadan önce bu değerleri doldurun.
- Keystore, secret başvurusu (ör. `client_secret`), `proxy_key` ya da dolu `variables` taşıyan snapshot dosyası Unix'te yalnız sahibine açık olmalıdır. Dosyanın sahibi hizmet hesabı ya da root'tur; grup ve diğerleri için izin biti yoktur (0600 ya da 0400).
  - Düzeltme: `chown <hizmet hesabı> <dosya>` ve `chmod 600 <dosya>`. Kurala uymayan dosya yüklenmez (`snapshot_file_permissions`). Sahip yalnız Linux'ta denetlenir; Windows'ta denetim yoktur.
  - İleti `Snapshot file with private keys or secrets must be accessible only by its owner (chmod 600) and owned by the service user or root.`'dır.
  - Anahtar ve secret değerleri `variables`'ta düz metindir. `proxy_key`'in `secret_hash`'i çevrimdışı tahmin denemesine malzemedir.
  - **`variables` kuralı:** `variables` alanı dolu dosya, değişken hiçbir alanda kullanılmasa da kurala girer. Gerekçe: `variables`'ta secret bayrağı yoktur; değer secret taşıyabilir. Boş `variables` nesnesi kuralı tetiklemez.
  - Önceki sürümde kurala girmeyen 0644 dosya yükseltmeden sonra reddedilir.
- **Proxy key:** `proxy-key` politikası istemciyi proxy'nin anahtarıyla doğrular. Bağımsız modda anahtarı işletmeci üretir ve snapshot'taki proxy'nin `proxy_key` alanına yazar.
  - `client_id` `pk-` ve 16 rastgele baytın küçük harf hex yazımıdır (32 karakter). Secret 32 rastgele bayttır ve dolgusuz base64url yazılır (43 karakter).
  - Kendi seçtiğiniz secret'ı kullanmayın: hızlı `s1` özeti düşük entropili secret'ı korumaz.
  - **Üretim (birincil yol):** anahtarı ürünün komutuyla üretin ([Yerel kimlik kümesi dosyası](#yerel-kimlik-kümesi-dosyası) "Kimlik bilgisi üretimi"):
    ```bash
    aiconvertor credentials new --type proxy-key
    ```
    Çıktının ilk satırı istemcinin Basic kimlik çiftidir: `pk-<32 hex>:<secret>`. İkinci satır `proxy_key` alanına konacak nesnedir: `{"client_id":"pk-<32 hex>","secret_hash":"s1:<43>"}`.
  - **Yedek (POSIX kabuğu, OpenSSL):** komutu çalıştıramadığınız bir makinede aynı biçimi şu tarifle üretin:
    ```bash
    client_id="pk-$(openssl rand -hex 16)"
    secret=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')
    secret_hash="s1:$(printf '%s' "$secret" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=')"
    ```
  - İstemciye `client_id` ve secret verilir. Snapshot'a yalnız `"proxy_key":{"client_id":"<client_id>","secret_hash":"<secret_hash>"}` yazılır; secret yazılmaz. İstemci `Authorization: Basic base64(client_id:secret)` gönderir.

### Yerel kimlik kümesi dosyası
`api-key`, `basic-auth` ve yerel kipteki `jwt` politikaları kimlik kümesiyle doğrular. Bağımsız gateway'de küme `Gateway:IdentitySetPath` dosyasından gelir. Bu rolde token ucu yoktur; `api_key` ve `basic` kimlik bilgileri kullanılır.
- **Biçim:** sıkıştırılmamış JSON. `environment` snapshot'ın `environment.name`'iyle aynı olmalıdır.
  ```json
  {"schema_version":1,"environment":"dev","generation":1,
   "consumers":[{"id":"acme","credentials":[{"id":"<id>","type":"api_key","hash":"<özet>"}]}],
   "signing_keys":[]}
  ```
- **Kimlik bilgisi üretimi (birincil yol):** `aiconvertor credentials new --type <tür>` kimlik bilgisini ürünün kendi biçim koduyla üretir. Tür `api-key`, `basic` ya da `proxy-key`'dir; `--type=<tür>` yazımı da geçerlidir. Geliştirmede komut `dotnet run --project src/AiConvertor.Host -- credentials new --type <tür>`'dür.
  ```bash
  aiconvertor credentials new --type api-key
  ```
  Komut stdout'a tam iki satır yazar. İlk satır secret'tır ve istemciye verilir. İkinci satır dosyaya konacak tek satırlık JSON parçasıdır ve yalnız özeti taşır.

  | Tür | İlk satır | İkinci satır | Parçanın yeri |
  |---|---|---|---|
  | `api-key` | API anahtarı `aik_<id>_<secret>` | `{"id":"<id>","type":"api_key","hash":"s1:<43>"}` | Kümede tüketicinin `credentials` dizisi |
  | `basic` | Parola (43 karakter) | `{"id":"<32 hex>","type":"basic","hash":"s1:<43>"}` | Kümede tüketicinin `credentials` dizisi |
  | `proxy-key` | Basic kimlik çifti `pk-<32 hex>:<43 karakter>` | `{"client_id":"pk-<32 hex>","secret_hash":"s1:<43>"}` | Snapshot'ta proxy'nin `proxy_key` alanı ("Proxy key" maddesi) |

  - Secret bir kez gösterilir: komut onu saklamaz ve ikinci satıra yazmaz. Kaybolan secret geri alınamaz; yeni kimlik bilgisi üretin.
  - `basic` kimlik bilgisinde istemci kullanıcı adı olarak tüketici `id`'sini, parola olarak ilk satırı gönderir.
  - Parçayı dosyaya işletmeci ekler ve `generation`'ı artırır. Komut kümeyi ya da snapshot'ı düzenlemez.
  - Komut yapılandırma okumaz, log yazmaz, dosya ve dizin oluşturmaz; bozuk `appsettings.json` ile de çalışır. Satır sonu her platformda LF'dir.
  - Argümanlar büyük/küçük harfe duyarlıdır. Hatalı argümanda komut stderr'e ileti ve kullanım satırını yazar ve 2 koduyla çıkar; stdout boş kalır. Hatalı argümanlar: eksik, değersiz ya da iki kez verilen `--type`, bilinmeyen tür ve fazla argüman.
  - stdout'a yazılamazsa çıkış kodu 1'dir.
- **API anahtarı ve `s1` özeti:** anahtar `aik_<id>_<secret>`'tır: `id` 32 küçük harf hex, `secret` 32 rastgele baytın dolgusuz base64url yazımıdır (43 karakter).
  - Özet `s1:` + anahtarın tam metninin SHA-256'sının dolgusuz base64url yazımıdır. Kümedeki kimlik bilgisinin `id`'si anahtardaki `id`'dir.
  - **Yedek (POSIX kabuğu, OpenSSL):** komutu çalıştıramadığınız bir makinede aynı biçimi şu tarifle üretin:
    ```bash
    id=$(openssl rand -hex 16)
    secret=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=')
    key="aik_${id}_${secret}"
    hash="s1:$(printf '%s' "$key" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=')"
    ```
    `$key` istemciye verilir, kümeye yalnız `$id` ve `$hash` yazılır. `basic` kimlik bilgisinde kullanıcı adı tüketici `id`'si, özet `secret`'ın özetidir.
- **İzin:** dosya Unix'te yalnız sahibine açık olmalıdır. Dosyanın sahibi hizmet hesabı ya da root'tur; grup ve diğerleri için izin biti yoktur (0600 ya da 0400).
  - Düzeltme: `chown <hizmet hesabı> <dosya>` ve `chmod 600 <dosya>`. Kurala uymayan dosya yüklenmez (`identity_set_file_permissions`). Sahip yalnız Linux'ta denetlenir; Windows'ta denetim yoktur.
- **Nesil kuralı:** her değişiklikte `generation`'ı artırın. Etkin kümeden daha düşük nesil (`identity_set_generation_stale`) ve aynı nesille değişen içerik (`identity_set_generation_unchanged`) reddedilir.
  - Böylece eski bir dosya silinmiş bir anahtarı geri getiremez. Süreç yeniden başlayınca ilk geçerli dosya hangi nesilde olursa olsun etkinleşir.
- **Yükleme:** dosya her yoklamada okunur. Yeni nesil sonraki yoklamada etkinleşir. Dosya silinirse etkin küme sürer.
  - Reddedilen dosya etkin kümeyi değiştirmez. Gateway logu ret kodunu (`identity_set_*`) ve nesli yazar, içeriği yazmaz.
- **Ortam değişimi:** snapshot'ın ortamını değiştirirken kimlik kümesi dosyasını da yeni ortamınkiyle değiştirin.
  - Etkin kümenin ortamı etkin snapshot'ınkinden farklıyken kimlik politikalı rotalar 503 `ERR-501` döner. Önceki ortamın kimlik bilgileri kabul edilmez.

## HTTPS trafik dinleyicisi
`gateway-standalone`, `worker` ve `all` rollerinde trafik, düz dinleyiciye ek olarak bir HTTPS dinleyicisinde de sunulabilir. Dinleyici `Gateway:Listeners:Https` verilince açılır:
```bash
dotnet run --project src/AiConvertor.Host -- --role worker --Gateway:Listeners:Https=0.0.0.0:8443 <diğer ayarlar>
```

- **Protokol:** TLS 1.2 ve 1.3; HTTP/1.1 ve HTTP/2 ALPN ile seçilir. İşletim uçları (`/health/*`) bu portta yoktur.
  - Rotalar, Worker kimlik uçları (`/.aiconvertor/`) ve hata yanıtları düz trafik dinleyicisindekiyle aynıdır. Backend `X-Forwarded-Proto: https` görür.
- **Sertifika:** sunucu sertifikası ortamın snapshot'ından gelir.
  - `environment.tls.keystores` altındaki bir keystore'un `certificate_chain`'i yaprak ve bütün ara sertifikaları taşır. `environment.tls.server_certificate` o keystore'un adını taşır.
  - **Windows ve özel PKI:** Windows'ta sunucu ara sertifikayı yalnız zinciri güvenilen bir köke kurabildiğinde gönderir. Özel PKI kullanan kurulumda ara sertifika sunucu makinesinin `CA` deposunda, kök `Root` deposunda bulunmalıdır. Aksi halde yalnız köke güvenen istemci zinciri kuramayabilir.
  - **Özel anahtar** keystore'un `private_key` alanında yalnız bir değişken başvurusudur (`${WEB_KEY}`); değer ortamın değişkenidir.
    - Kontrol düzlemi dağıtımda değişkenin secret olmasını zorlar. Anahtar kontrol düzleminde zarf şifreli, Worker'da `agent.key` ile şifreli durur ve API'de gösterilmez.
  - **Rotasyon:** yeni sertifika yeni bir revizyonla dağıtılır. Yeni bağlantılar yeni sertifikayı görür; açık bağlantılar kesilmez. Eski sertifika 10 dk sonra bırakılır.
  - Snapshot'ta sunucu sertifikası yoksa HTTPS el sıkışmaları kesilir; düz dinleyici etkilenmez.
    - Her revizyon için bir kez `HttpsListenerWithoutCertificate` Warning'i yazılır ve `aiconvertor.gateway.tls.handshakes.rejected` (`reason=no_certificate`) sayacı artar.
- **İstemci sertifikası:** ortamın `environment.tls.client_certificate_mode`'u belirler.
  - `none`'da (varsayılan) istemci sertifikası istenmez.
  - `optional`'da istenir ama zorunlu değildir: sertifikasız istemci de el sıkışır. Sertifikanın zorunluluğuna ve doğrulamasına rotanın `mtls` politikası karar verir.
  - İstemcinin zinciri kurulurken ağdan hiçbir şey indirilmez (AIA yok).
  - **Güven kipi:** el sıkışmadaki zincir yalnız el sıkışmanın tamamlanması içindir ve güven kararı vermez. Zincir boş bir özel kök deposuyla (`CustomRootTrust`) kurulur; sistemin kök deposu kullanılmaz. Güven kararını `mtls` politikası kendi truststore'uyla verir.
  - **Artık risk (`optional`):** kimliksiz bir istemci her el sıkışmada bir sertifika zinciri sunabilir ve Worker bu zinciri işler.
    - Zincirli el sıkışma sertifikasız olandan çok daha fazla CPU harcar; ölçümde 4 sertifikalı zincirde oran yaklaşık 29'dur. Sunulan zincirin uzunluğu el sıkışmada sınırlanamaz.
    - Önlemler: `optional`'ı yalnız `mtls` kullanan ortamda açın. Önde bağlantı ve oran sınırı olan bir yük dengeleyici kullanın.
    - `Gateway:Listeners:Limits:MaxConnectionsPerAddress` tek adresin eşzamanlı el sıkışmasını sınırlar, çok adresli seli sınırlamaz. `none` kipte (varsayılan) sertifika istenmez ve zincir işlenmez.
- **Yavaş okuyucular ve önerilen yapılandırma:** dinleyici sınırlarının varsayılanları değişmez. Anahtar verilmezse Kestrel'in değerleri kalır: bağlantı başına 100 HTTP/2 akışı, 240 bayt/sn, 5 sn ödemesiz süre.
  - Bu değerler pencereyi açmayan HTTP/2 okuyucularının akışlarını kesmez. Yanıt ön okuması varsayılan olarak kapalıdır (`Gateway:ResponseReadAhead:Enabled`): durmuş akış bulkhead yuvasını iletim sonuna dek tutar.
  - Önerilen yapılandırma: `Gateway:Listeners:Limits:Http2MaxStreamsPerConnection=16`, `Gateway:Listeners:Limits:MinResponseBytesPerSecond=1000` ve `Gateway:Listeners:Limits:MinResponseGraceSeconds=2` ([Bağımsız gateway'i çalıştırma](#bağımsız-gatewayi-çalıştırma) tablosu). Bu yapılandırma ön okumayı açmaz.
  - **Açık kipin riski:** ön okuma açıkken gateway baskı altında ≤ 128 KiB'lık yanıtları bellek bütçesi içinde ön okur ve bulkhead yuvasını erken bırakır.
    - Bu, çok adresten gelen durmuş akış selinde bulkhead'i korumaz: ön okumanın bıraktığı yuvaları öteki durmuş akışlar alabilir.
    - Ön okunan yanıtları `aiconvertor.gateway.upstream.read_ahead` sayacı gösterir. Daha büyük, `Content-Length`'siz ya da bütçeyi aşan yanıtlar ön okunmaz.
  - Ödünleşim: 16 akış sınırı uzun akışlı yanıtlarda (SSE, LLM akışı) tek bağlantıdaki 17. isteği istemcide kuyruğa sokar. Çözüm değeri yükseltmek ya da istemcide birden çok HTTP/2 bağlantısı kullanmaktır.
  - Ödünleşim: yanıt hızı sınırı sunucu genelidir. Yavaş meşru HTTP/1.1 istemcilerini ve işletim dinleyicisinin isteklerini de keser.
- **Bağımsız gateway:** özel anahtar snapshot dosyasının `variables`'ında **düz metindir**. Keystore taşıyan dosya Unix'te yalnız sahibine açık olmalıdır.
  - Dosyanın sahibi hizmet hesabı ya da root'tur; grup ve diğerleri için izin biti yoktur (0600 ya da 0400). Düzeltme `chown` ve `chmod 600` adımlarıdır.
  - Kurala uymayan dosyanın yüklemesi `snapshot_file_permissions` ile reddedilir.
- Port kullanımdaysa süreç 3 koduyla çıkar ([Çıkış kodları](#çıkış-kodları)). El sıkışma süresi 10 sn'dir ve yapılandırmayla değiştirilmez.

## Upstream mTLS ve yönlendirme
Gateway, backend'e istemci sertifikası sunabilir ve backend'in yönlendirmelerini izleyebilir. Üç alan proxy'nin `upstream.connection` nesnesindedir. Alanlar isteğe bağlıdır; yazılmayan alan davranışı değiştirmez.

| Alan | Etki | Koşul |
|---|---|---|
| `client_certificate` | Gateway, adı yazılan keystore'un sertifikasını trafikte ve aktif sağlık yoklamasında sunar. | Bütün hedefler `https`'tir. `redirect_origins` ile birlikte yazılmaz. |
| `redirect_preserve_method` | `true` iken aynı origin'e yönlendirmede metot ve gövde korunur. | `http_version` `http1`'dir ve `max_redirects` en az 1'dir. İstek gövdesi en çok 10 MiB'tır. |
| `redirect_origins` | Gateway, sonuç isteği gövdesiz `GET` ya da `HEAD` olan yönlendirmeyi listedeki farklı origin'lere de izler. `Authorization`, `Cookie` ve `X-Forwarded-*` başlıkları o origin'e gitmez. | `max_redirects` en az 1'dir. |

Örnek (snapshot'ın ilgili alanları):
```json
{
  "environment": {
    "tls": {
      "keystores": {
        "siparis-istemci": {
          "certificate_chain": "<yaprak ve ara sertifikaların PEM'i>",
          "private_key": "${SIPARIS_KEY}"
        }
      }
    }
  },
  "proxies": [
    {
      "id": "siparis",
      "upstream": {
        "targets": [{"url": "https://siparis.example.com"}],
        "connection": {
          "http_version": "http1",
          "client_certificate": "siparis-istemci",
          "max_redirects": 2,
          "redirect_preserve_method": true
        }
      }
    },
    {
      "id": "belge",
      "upstream": {
        "targets": [{"url": "https://belge.example.com"}],
        "connection": {
          "max_redirects": 2,
          "redirect_origins": ["https://dosya.example.com"]
        }
      }
    }
  ]
}
```

- **Özel anahtar** yalnız değişken başvurusudur (`${SIPARIS_KEY}`). Değişkeni kontrol düzleminde secret olarak tanımlayın; secret olmayan değişkenle dağıtım reddedilir.
- **Rotasyon:** yeni sertifikayı ortama yazın ve ortamı yeniden dağıtın. Süren istek eski sertifikayla tamamlanır; sonraki istek yeni sertifikayı sunar.
- **Hata:** `client_certificate` yazılı upstream'de TLS el sıkışması düşerse istemci 502 `ERR-304` alır. TLS 1.3'te backend istemci sertifikasını geç reddederse kod `ERR-301` olabilir.

**Yükseltme sırası.** Eski Worker bu alanları taşıyan revizyonu reddeder ve önceki revizyonda kalır. Bu yüzden sıra şudur:
1. Kontrol düzlemini yükseltin.
2. Ortamın bütün Worker'larını yükseltin.
3. Yeni alanları yazın ve dağıtın.

## Sticky session, bağlantı sınırı ve ham iletim
Aşağıdaki alanlar istemciyi bir hedefe bağlar, hedefin bağlantılarını sınırlar ve yolun ve sorgunun iletim biçimini seçer. Alanlar isteğe bağlıdır; yazılmayan alan davranışı değiştirmez.

| Alan | Etki |
|---|---|
| `upstream.sticky_session` | İstemciyi aynı primary hedefe bağlar (`ip_hash`, `cookie` ya da `hybrid`). |
| `upstream.connection.max_connections`, `pool_wait_timeout_ms` | Bir Worker'ın bir hedefe aynı anda bağlantı kullandırdığı istek sayısını ve boş yer beklemesini sınırlar. Süre dolarsa istemci 503 `ERR-307` alır. |
| `upstream.connection.stream_idle_timeout_seconds` | SSE akışının hareketsiz kalabildiği süreyi sınırlar. |
| `raw_path` | İstemcinin yazdığı yol baytlarını (ör. `%2F`) olduğu gibi iletir. |
| `upstream.query_encoding` | Sorgunun iletim kipini seçer (`raw`, `rfc3986` ya da `standard`). |

- **İmza anahtarı:** `cookie` ve `hybrid` tiplerinde `signing_key` yalnız değişken başvurusudur. Değişkeni secret olarak tanımlayın; anahtar değişince her istemcinin bağlılığı bir kez sıfırlanır.

**Yükseltme sırası.** Eski Worker bu alanlardan birini taşıyan revizyonu reddeder ve önceki revizyonda kalır. Bu yüzden sıra şudur:
1. Kontrol düzlemini yükseltin.
2. Ortamın bütün Worker'larını yükseltin.
3. Yeni alanları yazın ve dağıtın.

## Linux'ta çalıştırma (systemd notları)
Süreç bir systemd hizmeti olarak çalışabilir. Birim dosyasını yazarken şu notları uygulayın.

- **Log (journald):** stderr journald'a bağlıysa konsol logu systemd biçiminde yazılır. Her satır düzey önekini (`<4>` Warning, `<3>` Error) taşır; Warning ve Error kayıtları journald'da kendi önceliğini alır. Uyarıları ve hataları süzmek için:
  ```bash
  journalctl -p warning -u <hizmet>
  ```
  - Karar `JOURNAL_STREAM` ortam değişkenine ve stderr'e göre verilir: değişken tanımlı olmalı ve stderr'in inode'u değişkendekiyle aynı olmalıdır.
  - Değişken üst süreçten miras kalmışsa ama stderr başka yere yönlendirilmişse (ör. dosyaya) düz biçim kalır.
- **İçerik kökü ve veri dizinleri:** birimin `WorkingDirectory=` değeri içerik köküdür, yani `appsettings.json`'ın dizinidir (ör. `/etc/aiconvertor`). Yazılmazsa çalışma dizini `/` olur ve içerik kökü çalıştırılabilir dosyanın dizinine düşer ([Çalıştırma (geliştirme)](#çalıştırma-geliştirme) "İçerik kökü").
  - Veri dizinlerini mutlak yolla verin: `ControlPlane:DataDirectory` ve `Agent:DataDirectory` (ör. `/var/lib/aiconvertor/cp` ve `/var/lib/aiconvertor/agent`).
  - Göreli varsayılan `data` içerik köküne çözülür. `ProtectSystem=strict` kullanan birimde o dizin salt okunurdur.
- **Yapılandırma değişikliği:** `appsettings*.json` değişince hizmeti yeniden başlatın (`systemctl restart <hizmet>`); çalışan süreç dosyayı yeniden okumaz.
- **Çıkış kodları ve yeniden başlatma:** birimi `Restart=on-failure`, `RestartPreventExitStatus=2` ve `RestartSec=5` ile yazın. Yapılandırma hatası (2) yeniden başlatılmaz; bağlama hatası (3) ve beklenmeyen hata (1) yeniden başlatılır ([Çıkış kodları](#çıkış-kodları)).
- **DNS:** uygulama ad çözümlemesini önbelleklemez; Linux'ta glibc de önbelleklemez. Önbellek ancak makinede yerel bir çözücü hizmeti (`systemd-resolved`, `nscd`) varsa vardır.
  - glibc'nin varsayılan DNS bekleme süresi 5 sn'dir: kaybolan tek bir DNS paketi upstream bağlantısının 5 sn'lik bağlanma süresini tüketebilir.
  - Öneri: `systemd-resolved` gibi yerel ve önbellekli bir çözücü kullanın ya da `/etc/resolv.conf`'a şu satırı ekleyin:
    ```
    options timeout:1 attempts:3
    ```
- **Saat dilimi:** `TZ` tanımsız olmalı ya da bir IANA adı olmalıdır (ör. `Europe/Istanbul`). `UTC-3` ya da `<+03>-3` gibi POSIX dizeleri kullanılmaz.
  - Gerekçe: .NET ile glibc bu dizeleri farklı yorumlayabilir. Saat dilimleri ayrışınca sistem güveniyle doğrulanan TLS bağlantılarında (upstream, içe aktarma) sertifika geçerlilik denetimi kayar.
  - Sistem saat dilimi değişirse (ör. `timedatectl set-timezone`) kontrol düzlemi, Worker ve Gateway süreçlerini yeniden başlatın. Çalışan süreç yeni saat dilimini tutarlı uygulamaz.
  - Uyarı: süreç başlayınca .NET'in yerel saat ofsetini sistemin (glibc) ofsetiyle bir kez karşılaştırır. İkisi ayrışırsa `AiConvertor.Host.PlatformChecks` kategorisinde, olay kimliği 1 ile bir Warning yazılır: `The .NET time zone offset … differs from the operating system offset …`.
  - Uyarı başlatmayı durdurmaz. `TZ`'yi bir IANA adı yapın ya da kaldırın, sonra hizmeti yeniden başlatın. Uyarıyı `journalctl -p warning -u <hizmet>` gösterir.
- **Kayıt token'ı:** systemd altında token `EnvironmentFile=` ile verilir ([Worker'ı çalıştırma](#workerı-çalıştırma) "İlk kayıt" 2. adım).
