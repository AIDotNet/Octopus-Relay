using System.Runtime.InteropServices;

namespace Octopus.Relay.Api;

/// <summary>Per-IP, per-endpoint-group 1-minute request rate limiter.</summary>
internal sealed class RateLimiter(TimeProvider time)
{
    private readonly Lock _gate = new();
    private readonly Dictionary<(string Group, string Address), int> _windows = [];
    private long _sweptMinute = long.MinValue;

    public bool Allow(string group, string address, int limit, out int retryAfter)
    {
        var unixSeconds = time.GetUtcNow().ToUnixTimeSeconds();
        var minute = unixSeconds / 60;
        retryAfter = (int)(60 - (unixSeconds % 60));
        lock (_gate)
        {
            if (minute != _sweptMinute)
            {
                _sweptMinute = minute;
                _windows.Clear();
            }

            ref var count = ref CollectionsMarshal.GetValueRefOrAddDefault(_windows, (group, address), out _);
            if (count >= limit)
            {
                return false;
            }

            count++;
            return true;
        }
    }
}
