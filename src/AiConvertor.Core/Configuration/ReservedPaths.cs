using System.Text;

namespace AiConvertor.Core.Configuration;

/// <summary>
/// Trafik dinleyicisinde Worker kimlik uçlarına ayrılmış yol öneki (K-013). Önek bütün rollerde rota tablosuna girmez;
/// snapshot doğrulaması önekin altındaki taban yollarını ve endpoint yollarını reddeder (<c>reserved_path</c>).
/// </summary>
public static class ReservedPaths
{
    /// <summary>Ayrılmış önek.</summary>
    public const string Prefix = "/.aiconvertor";

    /// <summary>Worker'ın token ucu (<c>client_credentials</c>).</summary>
    public const string TokenPath = Prefix + "/oauth2/token";

    /// <summary>Worker'ın token inceleme (introspect) ucu.</summary>
    public const string IntrospectPath = Prefix + "/oauth2/introspect";

    /// <summary>Worker'ın genel imza anahtarları ucu (JWKS).</summary>
    public const string JwksPath = Prefix + "/oauth2/jwks";

    /// <summary>
    /// Yol ayrılmış önekin kendisi ya da altındaysa true: ilk <see cref="Prefix"/> uzunluğundaki karakterler önekle
    /// ASCII büyük/küçük harf duyarsız eşittir ve yol orada biter ya da sonraki karakter <c>/</c>'dir.
    /// </summary>
    /// <remarks>
    /// Karşılaştırma yalnız ASCII harfleri eşler: noktasız <c>ı</c> gibi ASCII dışı bir karakter hiçbir zaman eşleşmez.
    /// <c>OrdinalIgnoreCase</c> Unicode büyük harf eşlemesi yapar ve <c>/.aıconvertor</c>'u da ayrılmış sayardı; sonuç
    /// böylece kültürden ve Unicode eşlemesinden bağımsızdır. <c>/.aiconvertorx</c> ve <c>/a/.aiconvertor</c> ayrılmış
    /// değildir.
    /// </remarks>
    /// <exception cref="ArgumentNullException"><paramref name="path"/> null.</exception>
    public static bool IsReserved(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        return path.Length >= Prefix.Length
            && Ascii.EqualsIgnoreCase(path.AsSpan(0, Prefix.Length), Prefix)
            && (path.Length == Prefix.Length || path[Prefix.Length] == '/');
    }
}
