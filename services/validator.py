import ipaddress
import re

# Simple, strict regex for valid domain names (e.g., example.com, sub.domain.co.in)
DOMAIN_REGEX = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$"
)

def validate_ioc(raw_input: str) -> dict:
    """
    User input ko clean aur validate karta hai.
    Returns:
      {"valid": True, "ioc": "...", "ioc_type": "ip" | "domain"}
      ya {"valid": False, "error": "Reason..."}
    """
    if not raw_input or not isinstance(raw_input, str):
        return {"valid": False, "error": "IOC input cannot be empty."}

    # Extra spaces hatao aur lowercase karo (defanged brackets [.] bhi clean karo)
    cleaned = raw_input.strip().lower().replace("[.]", ".")

    # 1. Check karo kya ye IP address hai
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        # Private, loopback, ya reserved IPs ko block karo (RFC 1918 protection)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved or ip_obj.is_multicast:
            return {
                "valid": False,
                "error": f"'{cleaned}' is a private/internal IP. Only public IPs can be checked on external CTI feeds."
            }
        return {"valid": True, "ioc": cleaned, "ioc_type": "ip"}
    except ValueError:
        pass  # IP nahi hai, ab domain check karenge

    # 2. Check karo kya ye valid Domain hai
    if DOMAIN_REGEX.match(cleaned):
        return {"valid": True, "ioc": cleaned, "ioc_type": "domain"}

    return {
        "valid": False,
        "error": f"'{cleaned}' is neither a valid public IP address nor a valid domain."
    }