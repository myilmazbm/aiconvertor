namespace AiConvertor.Core.Configuration;

// Upstream dayanıklılık ve bağlantı alanlarının kuralları (FR-2.4–2.9); tablo docs/snapshot-bicimi.md "Kural → kod → Path".
// null alan yazılmamıştır ve denetlenmez: varsayılanı (UpstreamDefaults) aralıktadır ve Gateway derlemesi uygular.
public static partial class SnapshotValidator
{
    private const int MinDeadlineSeconds = 1;
    private const int MaxDeadlineSeconds = 300;
    private const int MaxConcurrentRequestLimit = 10000;
    private const int MaxHealthCheckPathLength = 1024;
    private const int MaxPeriodSeconds = 3600;
    private const int MaxActiveTimeoutSeconds = 60;
    private const int MaxActiveThreshold = 10;
    private const int MaxFailureThreshold = 100;
    private const int MaxCountThreshold = 1000;
    private const int MaxPercentThreshold = 100;
    private const int MaxStatusCount = 32;
    private const int MinErrorStatus = 400;
    private const int MaxErrorStatus = 599;
    private const int MinDistinctTargets = 2;
    private const int MaxRetryCount = 5;
    private const int MaxRetryDelayMs = 10000;
    private const int MinMultiplier = 2;
    private const int MaxMultiplier = 10;
    private const int MaxRetryMaxDelayMs = 30000;
    private const int MaxRetryStatusCount = 16;
    private const int MaxFailureStatusCount = 20;
    private const int MinServerErrorStatus = 500;
    private const int MaxConnectTimeoutSeconds = 60;
    private const int MaxRedirectLimit = 20;

    private static void ValidateUpstreamResilience(Upstream upstream, string path, List<ConfigError> errors)
    {
        ValidateRange(upstream.MaxConcurrentRequests, 1, MaxConcurrentRequestLimit, path + ".max_concurrent_requests",
            "Max concurrent requests must be between 1 and 10000.", errors);

        // Tek hedefli upstream'de pasif dışlama ya da açık devre upstream'i kendi kendine kapatırdı. Hedef sayısı
        // hatalıysa o alan zaten raporlanmıştır; ikinci bir hata üretilmez.
        var tooFewTargets = (upstream.HealthCheck?.Passive is not null || upstream.CircuitBreaker is not null)
            && IsValidTargetCount(upstream.Targets)
            && CountDistinctTargets(upstream.Targets) < MinDistinctTargets;

        if (upstream.HealthCheck is { } healthCheck)
        {
            ValidateHealthCheck(healthCheck, path + ".health_check", tooFewTargets, errors);
        }

        if (upstream.CircuitBreaker is { } circuitBreaker)
        {
            ValidateCircuitBreaker(circuitBreaker, path + ".circuit_breaker", tooFewTargets, errors);
        }
    }

    private static void ValidateHealthCheck(
        HealthCheckSettings healthCheck, string path, bool tooFewTargets, List<ConfigError> errors)
    {
        if (healthCheck.Active is null && healthCheck.Passive is null)
        {
            Add(errors, path, ConfigErrorCodes.InvalidValue, "Health check must define active, passive or both.");
            return;
        }

        if (healthCheck.Active is { } active)
        {
            ValidateActiveHealthCheck(active, path + ".active", errors);
        }

        if (healthCheck.Passive is { } passive)
        {
            var passivePath = path + ".passive";
            ValidateRange(passive.FailureThreshold, 1, MaxFailureThreshold, passivePath + ".failure_threshold",
                "Failure threshold must be between 1 and 100.", errors);
            ValidateRange(passive.ReactivationSeconds, 1, MaxPeriodSeconds, passivePath + ".reactivation_seconds",
                "Reactivation must be between 1 and 3600 seconds.", errors);
            if (tooFewTargets)
            {
                Add(errors, passivePath, ConfigErrorCodes.InsufficientTargets,
                    "Passive health check requires at least two distinct primary or failover_only targets.");
            }
        }
    }

    private static void ValidateActiveHealthCheck(ActiveHealthCheckSettings active, string path, List<ConfigError> errors)
    {
        // Bu alanda değişken çözülmez; değişken sanılan başvuru sessizce var olmayan bir yolu yoklardı.
        if (active.Path.Contains("${", StringComparison.Ordinal))
        {
            Add(errors, path + ".path", ConfigErrorCodes.InvalidVariable,
                "Variables are not allowed in the health check path.");
        }
        else if (!IsValidHealthCheckPath(active.Path))
        {
            Add(errors, path + ".path", ConfigErrorCodes.InvalidValue,
                "Health check path must be 1-1024 characters, start with a single '/' and must not contain " +
                "whitespace, control characters, '#' or '\\'.");
        }

        var intervalInRange = ValidateRange(active.IntervalSeconds, 1, MaxPeriodSeconds, path + ".interval_seconds",
            "Interval must be between 1 and 3600 seconds.", errors);
        var timeoutInRange = ValidateRange(active.TimeoutSeconds, 1, MaxActiveTimeoutSeconds,
            path + ".timeout_seconds", "Timeout must be between 1 and 60 seconds.", errors);

        // Timeout interval'e eşit ya da uzunsa yoklama sonraki tikle çakışır ve tik atlanır; FR-2.5 tespit süresi
        // korunmaz. Karşılaştırma etkin (varsayılanı uygulanmış) değerlerle yapılır.
        if (intervalInRange
            && timeoutInRange
            && (active.TimeoutSeconds ?? UpstreamDefaults.ActiveTimeoutSeconds)
                >= (active.IntervalSeconds ?? UpstreamDefaults.ActiveIntervalSeconds))
        {
            Add(errors, path + ".timeout_seconds", ConfigErrorCodes.OutOfRange, "Timeout must be less than the interval.");
        }

        ValidateRange(active.UnhealthyThreshold, 1, MaxActiveThreshold, path + ".unhealthy_threshold",
            "Unhealthy threshold must be between 1 and 10.", errors);
        ValidateRange(active.HealthyThreshold, 1, MaxActiveThreshold, path + ".healthy_threshold",
            "Healthy threshold must be between 1 and 10.", errors);
    }

    // Yoklama URL'si hedef URL'sine dize olarak eklenir (T-M3-07). '/' ile başlayan ama '//' ile başlamayan, '\', '#'
    // ve boşluk içermeyen yol, URL'nin authority kısmını değiştiremez; yoklama hedefin host'unda kalır.
    private static bool IsValidHealthCheckPath(string path)
    {
        if (path.Length is 0 or > MaxHealthCheckPathLength || path[0] != '/' || (path.Length > 1 && path[1] == '/'))
        {
            return false;
        }

        foreach (var c in path)
        {
            if (c is '#' or '\\' || char.IsWhiteSpace(c) || char.IsControl(c))
            {
                return false;
            }
        }

        return true;
    }

    private static void ValidateCircuitBreaker(
        CircuitBreakerSettings circuitBreaker, string path, bool tooFewTargets, List<ConfigError> errors)
    {
        ValidateRange(circuitBreaker.WindowSeconds, 1, MaxPeriodSeconds, path + ".window_seconds",
            "Window must be between 1 and 3600 seconds.", errors);

        var count = circuitBreaker.ThresholdType == CircuitThresholdType.Count;
        ValidateRange(circuitBreaker.Threshold, 1, count ? MaxCountThreshold : MaxPercentThreshold, path + ".threshold",
            count ? "Count threshold must be between 1 and 1000." : "Percent threshold must be between 1 and 100.", errors);

        ValidateRange(circuitBreaker.SleepSeconds, 1, MaxPeriodSeconds, path + ".sleep_seconds",
            "Sleep must be between 1 and 3600 seconds.", errors);

        if (circuitBreaker.FailureStatuses is { } failureStatuses)
        {
            ValidateFailureStatuses(failureStatuses, path + ".failure_statuses", errors);
        }

        if (tooFewTargets)
        {
            Add(errors, path, ConfigErrorCodes.InsufficientTargets,
                "Circuit breaker requires at least two distinct primary or failover_only targets.");
        }
    }

    private static void ValidateErrorHandling(ErrorHandlingSettings? errorHandling, string path, List<ConfigError> errors)
    {
        if (errorHandling is null)
        {
            return;
        }

        RejectUnsupported(errorHandling.Type == ErrorHandlingType.Condition, path + ".type", errors);

        var statuses = errorHandling.Statuses;
        var listPath = path + ".statuses";
        var listValid = ValidateStatuses(statuses, listPath, MaxStatusCount, LevelListMessage, errors);

        // Boş status_list hiçbir yanıtı hata saymazdı; öteki tipler listeyi sessizce yok sayardı.
        if (listValid && (errorHandling.Type == ErrorHandlingType.StatusList) != (statuses.Count > 0))
        {
            Add(errors, listPath, ConfigErrorCodes.InvalidValue,
                "Statuses must be non-empty for status_list and empty for other types.");
        }

        // Ret tipe bağlı değildir: öteki tiplerde yazılmış koşul da sessizce yok sayılırdı.
        RejectUnsupported(errorHandling.Condition is not null, path + ".condition", errors);
    }

    private static void ValidateRetry(RetrySettings? retry, string path, List<ConfigError> errors)
    {
        if (retry is null)
        {
            return;
        }

        ValidateRange(retry.Count, 0, MaxRetryCount, path + ".count", "Retry count must be between 0 and 5.", errors);
        var delayInRange = ValidateRange(retry.DelayMs, 0, MaxRetryDelayMs, path + ".delay_ms",
            "Retry delay must be between 0 and 10000 milliseconds.", errors);

        // Sabit gecikmede çarpan ve üst sınır kullanılmaz; yazılmışsa yapılandırma yanlış anlaşılmıştır.
        if (retry.Backoff == BackoffType.Fixed)
        {
            RejectIfSet(retry.Multiplier, path + ".multiplier", "Multiplier is allowed only with exponential backoff.",
                errors);
            RejectIfSet(retry.MaxDelayMs, path + ".max_delay_ms", "Max delay is allowed only with exponential backoff.",
                errors);
        }
        else
        {
            ValidateRange(retry.Multiplier, MinMultiplier, MaxMultiplier, path + ".multiplier",
                "Multiplier must be between 2 and 10.", errors);
            var maxInRange = ValidateRange(retry.MaxDelayMs, 0, MaxRetryMaxDelayMs, path + ".max_delay_ms",
                "Max delay must be between 0 and 30000 milliseconds.", errors);

            // Üst sınır gecikmeden küçükse gecikme sessizce kısalırdı. Karşılaştırma etkin (varsayılanı uygulanmış)
            // değerlerle ve yalnız iki değer de kendi aralığındaysa yapılır.
            if (delayInRange
                && maxInRange
                && (retry.MaxDelayMs ?? UpstreamDefaults.RetryMaxDelayMs) < (retry.DelayMs ?? UpstreamDefaults.RetryDelayMs))
            {
                Add(errors, path + ".max_delay_ms", ConfigErrorCodes.OutOfRange, "Max delay must not be less than the delay.");
            }
        }

        ValidateStatuses(retry.Statuses, path + ".statuses", MaxRetryStatusCount, "List must have at most 16 entries.",
            errors);
        ValidateRange(retry.BudgetPercent, 1, MaxPercentThreshold, path + ".budget_percent",
            "Retry budget must be between 1 and 100 percent.", errors);
    }

    private static void ValidateConnection(Upstream upstream, string path, List<ConfigError> errors)
    {
        if (upstream.Connection is not { } connection)
        {
            return;
        }

        var connectionPath = path + ".connection";
        ValidateRange(connection.ConnectTimeoutSeconds, 1, MaxConnectTimeoutSeconds,
            connectionPath + ".connect_timeout_seconds", "Connect timeout must be between 1 and 60 seconds.", errors);
        ValidateRange(connection.MaxRedirects, 0, MaxRedirectLimit, connectionPath + ".max_redirects",
            "Max redirects must be between 0 and 20.", errors);

        // Hedef sayısı ya da bir URL hatalıysa o alan raporlanmıştır; şema kuralı ikinci bir hata üretmez.
        var versionPath = connectionPath + ".http_version";
        if (connection.HttpVersion is BackendHttpVersion.H2c or BackendHttpVersion.Http2
            && IsValidTargetCount(upstream.Targets)
            && upstream.Targets.All(t => IsValidUrl(t.Url))
            && upstream.Targets.Any(t => IsHttps(t.Url) == (connection.HttpVersion == BackendHttpVersion.H2c)))
        {
            Add(errors, versionPath, ConfigErrorCodes.InvalidValue,
                "HTTP version h2c requires http targets and http2 requires https targets.");
        }
        else if (connection.HttpVersion == BackendHttpVersion.H2c && upstream.HealthCheck?.Active is not null)
        {
            // Sağlık yoklamaları daima HTTP/1.1'dir; yalnız ön bilgili HTTP/2 konuşan backend onları reddeder ve tüm
            // hedefler sağlıksız görünürdü.
            Add(errors, versionPath, ConfigErrorCodes.InvalidValue,
                "HTTP version h2c cannot be combined with an active health check; health checks use HTTP/1.1.");
        }
    }

    // Kalan tek ret, tanımsız sticky türünündür (SnapshotValidator.Sticky.cs). query_encoding'in doğrulama kuralı yoktur:
    // üç kip de geçerlidir ve küme dışı değeri okuyucu reddeder (K-042 "Sözleşme").
    private static void RejectUnsupportedUpstreamFields(Upstream upstream, string path, List<ConfigError> errors)
    {
        ValidateStickySession(upstream, path + ".sticky_session", errors);
    }

    // Liste uzunluğu, öğe aralığı (400–599) ve tekrar; liste hatası öğeleri gizler. Hata yoksa true döner.
    private static bool ValidateStatuses(
        IReadOnlyList<int> statuses, string listPath, int maxCount, string countMessage, List<ConfigError> errors)
    {
        if (statuses.Count > maxCount)
        {
            Add(errors, listPath, ConfigErrorCodes.OutOfRange, countMessage);
            return false;
        }

        var valid = true;
        Span<bool> seen = stackalloc bool[MaxErrorStatus - MinErrorStatus + 1];
        for (var k = 0; k < statuses.Count; k++)
        {
            var status = statuses[k];
            if (status is < MinErrorStatus or > MaxErrorStatus)
            {
                Add(errors, Item(listPath, k), ConfigErrorCodes.OutOfRange, "Status must be between 400 and 599.");
                valid = false;
            }
            else if (seen[status - MinErrorStatus])
            {
                Add(errors, Item(listPath, k), ConfigErrorCodes.InvalidValue, "Status must not repeat.");
                valid = false;
            }
            else
            {
                seen[status - MinErrorStatus] = true;
            }
        }

        return valid;
    }

    // 3G-5: liste 1–20 öğe, öğe 500–599 ve tekrarsız; bütün ihlaller invalid_value'dur. Boş liste hiçbir 5xx'i hata
    // saymazdı ve devreyi sessizce kapatırdı. Liste hatası öğeleri gizler.
    private static void ValidateFailureStatuses(IReadOnlyList<int> statuses, string listPath, List<ConfigError> errors)
    {
        if (statuses.Count is 0 or > MaxFailureStatusCount)
        {
            Add(errors, listPath, ConfigErrorCodes.InvalidValue, "Failure statuses must have 1 to 20 entries.");
            return;
        }

        Span<bool> seen = stackalloc bool[MaxErrorStatus - MinServerErrorStatus + 1];
        for (var k = 0; k < statuses.Count; k++)
        {
            var status = statuses[k];
            if (status is < MinServerErrorStatus or > MaxErrorStatus)
            {
                Add(errors, Item(listPath, k), ConfigErrorCodes.InvalidValue,
                    "Failure status must be between 500 and 599.");
            }
            else if (seen[status - MinServerErrorStatus])
            {
                Add(errors, Item(listPath, k), ConfigErrorCodes.InvalidValue, "Status must not repeat.");
            }
            else
            {
                seen[status - MinServerErrorStatus] = true;
            }
        }
    }

    // Uri şemayı küçük harfe çevirir; yalnız geçerli (http ya da https) URL'lerle çağrılır.
    private static bool IsHttps(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri)
        && string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.Ordinal);

    private static void RejectIfSet(int? value, string path, string message, List<ConfigError> errors)
    {
        if (value is not null)
        {
            Add(errors, path, ConfigErrorCodes.InvalidValue, message);
        }
    }

    // Farklı hedef anahtarı sondaki '/' karakterleri kırpılmış URL'dir (ordinal); hedef durumu Gateway'de bu anahtarla
    // paylaşılır (T-M3-04). canary ve mirror sayılmaz; primaryOnly iken failover_only da sayılmaz.
    private static int CountDistinctTargets(IReadOnlyList<Target> targets, bool primaryOnly = false)
    {
        var keys = new HashSet<string>(StringComparer.Ordinal);
        foreach (var target in targets)
        {
            if (target.Type == TargetType.Primary || (!primaryOnly && target.Type == TargetType.FailoverOnly))
            {
                keys.Add(target.Url.TrimEnd('/'));
            }
        }

        return keys.Count;
    }

    // Değer yoksa ya da aralıktaysa true döner; aralık dışı değer out_of_range üretir.
    private static bool ValidateRange(
        int? value, int min, int max, string path, string message, List<ConfigError> errors)
    {
        if (value is not { } actual || (actual >= min && actual <= max))
        {
            return true;
        }

        Add(errors, path, ConfigErrorCodes.OutOfRange, message);
        return false;
    }
}
