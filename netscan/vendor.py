"""vendor.py - turn a MAC address into a manufacturer name using its OUI prefix."""

try:
    from mac_vendor_lookup import MacLookup
except ImportError:
    MacLookup = None

_lookup = None  # created the first time we need it


def lookup_vendor(mac):
    """Return the vendor for a MAC like 'aa:bb:cc:dd:ee:ff', or a placeholder."""
    global _lookup

    if not mac or mac == "-":
        return "-"
    if MacLookup is None:
        return "Unknown (mac-vendor-lookup not installed)"

    try:
        if _lookup is None:
            _lookup = MacLookup()
        return _lookup.lookup(mac)
    except Exception:
        pass  # not in the database - check for a randomised MAC below

    # Phones often use random "private" MACs. They're flagged by one bit in the
    # first byte, and by design they have no vendor.
    try:
        if int(mac.split(":")[0], 16) & 0b10:
            return "Unknown (private/random MAC)"
    except ValueError:
        pass
    return "Unknown"
