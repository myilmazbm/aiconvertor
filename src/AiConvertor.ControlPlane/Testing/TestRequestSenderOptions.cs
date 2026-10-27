using System.ComponentModel;

namespace AiConvertor.ControlPlane.Testing;

/// <summary>
/// Test konsolu göndericisinin bağlantı süresi (TLS el sıkışması dahil). Yalnız testler DI'a kaydeder; ürün onu kaydetmez
/// ve yapılandırmadan okunmaz (K-012, K-029 emsali). Kayıt yoksa ürünün süresi
/// (<see cref="AiConvertor.ControlPlane.TestConsole.TestRequestSender.DefaultConnectTimeout"/>) geçerlidir. Süre
/// 1–60 sn'dir; aralık dışı değer göndericinin kurulumunda <see cref="ArgumentOutOfRangeException"/> verir.
/// </summary>
[EditorBrowsable(EditorBrowsableState.Never)]
public sealed class TestRequestSenderOptions
{
    /// <summary>Göndericinin bağlantı süresi; değer verilmezse sıfırdır ve kurulum reddedilir.</summary>
    public TimeSpan ConnectTimeout { get; init; }
}
