"""The shield app icon, drawn with Pillow (no downloaded images).

`homesoc icon` writes assets/homesoc.ico (16 to 256 px) and assets/homesoc.png.
The tray icon reuses the same shield in the status color.
"""

from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw

from homesoc import paths

ICO_SIZES = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
BRAND = ((47, 129, 247), (13, 65, 157))  # top and bottom of the shield gradient
STATUS_COLORS = {
    "clear": ((46, 160, 67), (26, 98, 41)),
    "review": ((210, 153, 34), (154, 103, 0)),
    "action": ((248, 81, 73), (176, 34, 46)),
    "none": ((110, 118, 129), (72, 79, 88)),
}


def _bezier(p0, p1, p2, steps=24):
    points = []
    for i in range(steps + 1):
        t = i / steps
        x = (1 - t) ** 2 * p0[0] + 2 * (1 - t) * t * p1[0] + t ** 2 * p2[0]
        y = (1 - t) ** 2 * p0[1] + 2 * (1 - t) * t * p1[1] + t ** 2 * p2[1]
        points.append((x, y))
    return points


def _shield_outline(scale: float) -> list[tuple[float, float]]:
    s = scale
    top = [(128 * s, 14 * s), (226 * s, 50 * s), (226 * s, 118 * s)]
    right = _bezier((226 * s, 118 * s), (220 * s, 200 * s), (128 * s, 244 * s))
    left = _bezier((128 * s, 244 * s), (36 * s, 200 * s), (30 * s, 118 * s))
    return top + right[1:] + left[1:] + [(30 * s, 50 * s)]


def draw_shield(size: int = 256, colors: tuple = BRAND, check: bool = True) -> Image.Image:
    """A shield with a vertical gradient, a light rim and a check mark."""
    big = size * 4
    scale = big / 256
    mask = Image.new("L", (big, big), 0)
    ImageDraw.Draw(mask).polygon(_shield_outline(scale), fill=255)

    top, bottom = colors
    gradient = Image.new("RGBA", (big, big))
    gdraw = ImageDraw.Draw(gradient)
    for y in range(big):
        t = y / (big - 1)
        color = tuple(int(top[i] + (bottom[i] - top[i]) * t) for i in range(3)) + (255,)
        gdraw.line([(0, y), (big, y)], fill=color)

    image = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    image.paste(gradient, (0, 0), mask)
    draw = ImageDraw.Draw(image)
    draw.line(_shield_outline(scale) + [_shield_outline(scale)[0]], fill=(255, 255, 255, 90), width=int(8 * scale), joint="curve")
    if check:
        points = [(84 * scale, 132 * scale), (116 * scale, 164 * scale), (174 * scale, 98 * scale)]
        width = int(24 * scale)
        draw.line(points, fill=(255, 255, 255, 255), width=width, joint="curve")
        r = width / 2
        for x, y in (points[0], points[-1]):
            draw.ellipse((x - r, y - r, x + r, y + r), fill=(255, 255, 255, 255))
    return image.resize((size, size), Image.Resampling.LANCZOS)


def status_icon(level: str, size: int = 64) -> Image.Image:
    return draw_shield(size, STATUS_COLORS.get(level, STATUS_COLORS["none"]))


def write_icon(out: Path | None = None) -> Path:
    out = out or paths.icon_path()
    out.parent.mkdir(parents=True, exist_ok=True)
    image = draw_shield(256)
    image.save(out, format="ICO", sizes=ICO_SIZES)
    image.save(out.with_suffix(".png"), format="PNG")
    return out


def ensure_icon() -> Path | None:
    """Return the .ico path, generating it if missing. None if it can't be written."""
    path = paths.icon_path()
    if path.exists():
        return path
    try:
        return write_icon(path)
    except OSError:
        return None
