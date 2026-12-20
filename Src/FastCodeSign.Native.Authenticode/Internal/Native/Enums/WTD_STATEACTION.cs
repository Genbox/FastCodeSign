namespace Genbox.FastCodeSign.Native.Authenticode.Internal.Native.Enums;

//https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_data
internal enum WTD_STATEACTION : uint
{
    /// <summary>Ignore the hWVTStateData member.</summary>
    WTD_STATEACTION_IGNORE = 0,

    /// <summary>
    /// Verify the trust of the object (typically a file) that is specified by the dwUnionChoice member. The hWVTStateData member will receive a handle to the state data. This handle must be freed by specifying the WTD_STATEACTION_CLOSE action in a subsequent call.
    /// </summary>
    WTD_STATEACTION_VERIFY = 1,

    /// <summary>
    /// Free the hWVTStateData member previously allocated with the WTD_STATEACTION_VERIFY action. This action must be specified for every use of the WTD_STATEACTION_VERIFY action.
    /// </summary>
    WTD_STATEACTION_CLOSE = 2,

    /// <summary>
    /// Write the catalog data to a WINTRUST_DATA structure and then cache that structure. This action only applies when the dwUnionChoice member contains WTD_CHOICE_CATALOG.
    /// </summary>
    WTD_STATEACTION_AUTO_CACHE = 3,

    /// <summary>
    /// Flush any cached catalog data. This action only applies when the dwUnionChoice member contains WTD_CHOICE_CATALOG.
    /// </summary>
    WTD_STATEACTION_AUTO_CACHE_FLUSH = 4
}