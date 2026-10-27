using System.Reflection;
using AiConvertor.Host;

// AiConvertor tek çalıştırılabilir dosyadır; hangi modüllerin çalışacağı rol yapılandırmasıyla seçilir
// (bkz. docs/mimari.md §3). Süreç sonucunu çıkış koduyla bildirir; servis yöneticileri (systemd Restart=on-failure,
// RestartPreventExitStatus=2) yalnız koda bakar (K-011 notu):
// 0 normal durma (başlatma sırasında gelen SIGTERM dahil); 1 beklenmeyen hata ya da hatayla biten barındırılan servis;
// 2 yapılandırma hatası (yeniden başlatmak düzeltmez); 3 dinleyici bağlanamadı (port kullanımda, adres yok, yetki yok).
// Hiçbir istisna buradan taşmaz: taşan istisna süreci abort() ile (134, çekirdek dökümü) bitirirdi. stderr'e yığın izi
// değil tek satırlık mesaj yazılır. Tek başına --version ürün ve gömülü .NET sürümünü stdout'a yazar ve 0 ile çıkar.
// Süreç hazırlığı (Windows'ta sahipsiz TLS anahtarlarının temizliği ve süreç anahtar günlüğü) yalnız buradadır ve yalnız
// ürünün kendi sürecinde yapılır: sürecin giriş derlemesi Host'tur. Süreç geneli durum yalnız süreci sahiplenen
// programındır. Giriş noktasını başka bir süreçte çağıran araçlar (WebApplicationFactory, EF ve OpenAPI araçlarının
// HostFactoryResolver'ı) hazırlık yapmaz; süreç içi testler süreç geneli günlüğü açmaz.
var prepareProcess = AiConvertorApp.IsProductProcess(Assembly.GetEntryAssembly())
    ? AiConvertorApp.PrepareProductProcess
    : (Action?)null;
return await AiConvertorApp.RunAsync(args, Console.Out, Console.Error, prepareProcess);

public partial class Program;
