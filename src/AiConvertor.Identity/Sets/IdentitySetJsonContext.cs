using System.Text.Json;
using System.Text.Json.Serialization;

namespace AiConvertor.Identity.Sets;

// Katı okuma: bilinmeyen alan, yinelenen anahtar, eksik zorunlu alan, izinsiz null, yanlış tip, yorum ve sondaki
// virgül reddedilir. Yazımda null alanlar yazılmaz. En derin geçerli yol kök → consumers → tüketici → credentials →
// kimlik bilgisidir (5 düzey).
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower,
    UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    ReadCommentHandling = JsonCommentHandling.Disallow,
    AllowTrailingCommas = false,
    MaxDepth = 8,
    RespectNullableAnnotations = true,
    AllowDuplicateProperties = false,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    WriteIndented = false)]
[JsonSerializable(typeof(IdentitySet))]
internal sealed partial class IdentitySetJsonContext : JsonSerializerContext;
