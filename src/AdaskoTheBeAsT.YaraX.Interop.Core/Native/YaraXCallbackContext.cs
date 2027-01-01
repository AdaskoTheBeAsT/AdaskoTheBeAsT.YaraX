using System.Runtime.CompilerServices;
using AdaskoTheBeAsT.Interop.Unmanaged;

namespace AdaskoTheBeAsT.YaraX.Interop.Native;

internal sealed class YaraXCallbackContext<TTarget>
    where TTarget : class
{
    private YaraXNativeApi? _api;
    private TTarget? _target;

    public YaraXNativeApi Api => _api!;

    public TTarget Target => _target!;

    public NativeCallbackExceptionBoundary Boundary { get; } = new();

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static YaraXCallbackContext<TTarget> Rent(
        YaraXNativeApi api,
        TTarget target)
    {
        var context = NativeCallbackStatePool<YaraXCallbackContext<TTarget>>.Rent();
        context._api = api;
        context._target = target;
        return context;
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void Return(YaraXCallbackContext<TTarget> context)
    {
        context.Boundary.Reset();
        context._api = null;
        context._target = null;
        NativeCallbackStatePool<YaraXCallbackContext<TTarget>>.Return(context);
    }
}
