namespace AiConvertor.Console.Components;

/// <summary>
/// Girişten sonra bu sayfaya dönülmez (T-M8-DZ-02 Kapsam 3): oturumsuz istek dönüş adressiz <c>/console/login</c>'e
/// yönlenir. Yalnız eylem olan sayfa taşır (bugün <c>Logout</c>). Kuralın tek kaynağı
/// <see cref="Session.ConsoleSessionGate.ReturnsAfterLogin"/>'dir; <see cref="ConsolePage"/> da onu kullanır.
/// </summary>
[AttributeUsage(AttributeTargets.Class, Inherited = false)]
internal sealed class NoLoginReturnAttribute : Attribute;
