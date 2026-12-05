"""Resource limits for untrusted image corpus records."""

MAX_IMAGE_PIXELS = 16_000_000


def safe_image_dimensions(width: object, height: object) -> bool:
    """Accept only plausible images within the bounded decode budget."""
    try:
        w, h = int(width), int(height)
    except (TypeError, ValueError, OverflowError):
        return False
    return w >= 32 and h >= 32 and w * h <= MAX_IMAGE_PIXELS
