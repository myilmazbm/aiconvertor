namespace AiConvertor.Host.Hosting;

/// <summary>
/// Windows Hizmeti kimliği (9M2-3): hizmet adı (<c>sc.exe create</c>) ve Application olay günlüğü kaynağı. Barındırma
/// dosya grubu ürün adı taşımaz; değeri her ince host kendisi verir (<see cref="ServiceHosting"/>).
/// </summary>
/// <param name="ServiceName">SCM'deki hizmet adı; <c>WindowsServiceLifetimeOptions.ServiceName</c>'e yazılır.</param>
/// <param name="EventLogSource">Olay günlüğü kaynağı; kurulum betiği kaynağı kaydeder.</param>
internal sealed record ServiceIdentity(string ServiceName, string EventLogSource);
