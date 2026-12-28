"""Request metadata extraction utilities (IP, User-Agent, device summary)."""

from fastapi import Request


def get_client_ip(request: Request) -> str | None:
    """Extract client IP respecting reverse-proxy X-Forwarded-For if present."""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        first_ip = forwarded.split(",")[0].strip()
        if first_ip:
            return first_ip[:64]
    real_ip = request.headers.get("x-real-ip")
    if real_ip:
        return real_ip.strip()[:64]
    if request.client and request.client.host:
        return request.client.host[:64]
    return None


def get_user_agent(request: Request) -> str | None:
    """Extract truncated User-Agent header."""
    ua = request.headers.get("user-agent")
    return ua[:512] if ua else None


def parse_device_name(user_agent: str | None) -> str:
    """Derive a concise, human-readable device/client summary from User-Agent."""
    if not user_agent:
        return "Unknown Device"

    ua = user_agent.lower()
    if "postman" in ua:
        browser = "Postman"
    elif "curl" in ua:
        browser = "cURL"
    elif "edg/" in ua or "edge/" in ua:
        browser = "Edge"
    elif "chrome/" in ua and "chromium" not in ua:
        browser = "Chrome"
    elif "firefox/" in ua:
        browser = "Firefox"
    elif "safari/" in ua and "chrome/" not in ua:
        browser = "Safari"
    elif "httpx" in ua or "python" in ua:
        browser = "Python Client"
    else:
        browser = "Browser"

    if "iphone" in ua:
        os_name = "iPhone"
    elif "ipad" in ua:
        os_name = "iPad"
    elif "android" in ua:
        os_name = "Android"
    elif "windows" in ua:
        os_name = "Windows"
    elif "mac os x" in ua or "macintosh" in ua:
        os_name = "macOS"
    elif "linux" in ua:
        os_name = "Linux"
    else:
        os_name = "Unknown OS"

    return f"{browser} on {os_name}"
