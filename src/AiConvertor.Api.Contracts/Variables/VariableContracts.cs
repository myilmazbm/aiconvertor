using System.Text;

namespace AiConvertor.Api.Contracts.Variables;

// Değişken değeri secret olabilir; ToString (PrintMembers) değeri yazmaz.

/// <summary><c>PUT …/variables/{name}</c> gövdesi.</summary>
public sealed record VariableWrite
{
    public required string Value { get; init; }

    /// <summary>true ise değer şifreli saklanır ve geri okunamaz.</summary>
    public bool Secret { get; init; }

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Secret = ").Append(Secret ? "true" : "false");
        return true;
    }
}

/// <summary>Bir değişken; secret değişkenin değeri yazılmaz.</summary>
public sealed record VariableResource
{
    public required string Name { get; init; }

    /// <summary><c>VariableScopes</c> değerlerinden biri.</summary>
    public required string Scope { get; init; }

    /// <summary>Yalnız ortama özel kapsamda: ortamın adı.</summary>
    public string? Environment { get; init; }

    public required bool Secret { get; init; }

    /// <summary>Secret olmayan değişkenin değeri; secret değişkende null.</summary>
    public string? Value { get; init; }

    /// <summary>Değişkenin güçlü ETag'i (tırnaklı, opak).</summary>
    public required string Etag { get; init; }

    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("Name = ").Append(Name).Append(", Scope = ").Append(Scope)
            .Append(", Secret = ").Append(Secret ? "true" : "false");
        return true;
    }
}
