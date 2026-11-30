from pathlib import Path
from PIL import Image, ImageDraw

OUTPUT_DIR = Path(__file__).resolve().parent / "public" / "pwa-icons"
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

BACKGROUND = "#07111F"
CYAN = "#38BDF8"
LIGHT_CYAN = "#67E8F9"
DARK_BLUE = "#102A43"


def create_icon(size, filename, maskable=False):
    canvas = 1024

    image = Image.new(
        "RGB",
        (canvas, canvas),
        BACKGROUND
    )

    draw = ImageDraw.Draw(image)

    center = canvas // 2
    scale = 0.75 if maskable else 1.0

    def point(x, y):
        return (
            int(center + (x - center) * scale),
            int(center + (y - center) * scale)
        )

    # Background radar rings
    for radius in (180, 260, 340, 420):
        r = int(radius * scale)

        draw.ellipse(
            (
                center - r,
                center - r,
                center + r,
                center + r
            ),
            outline="#142D42",
            width=3
        )

    # Cybersecurity shield
    shield = [
        point(512, 185),
        point(765, 295),
        point(740, 560),
        point(690, 665),
        point(610, 750),
        point(512, 825),
        point(414, 750),
        point(334, 665),
        point(284, 560),
        point(259, 295)
    ]

    draw.polygon(shield, fill=DARK_BLUE)

    draw.line(
        shield + [shield[0]],
        fill=CYAN,
        width=int(22 * scale),
        joint="curve"
    )

    # Inner security checkmark
    checkmark = [
        point(365, 510),
        point(470, 615),
        point(660, 410)
    ]

    draw.line(
        checkmark,
        fill=LIGHT_CYAN,
        width=int(48 * scale),
        joint="curve"
    )

    # Rounded checkmark endpoints
    radius = int(24 * scale)

    for x, y in checkmark:
        draw.ellipse(
            (
                x - radius,
                y - radius,
                x + radius,
                y + radius
            ),
            fill=LIGHT_CYAN
        )

    image = image.resize(
        (size, size),
        Image.Resampling.LANCZOS
    )

    output_path = OUTPUT_DIR / filename

    if output_path.exists():
        print(f"Skipped existing file: {filename}")
        return

    image.save(output_path, format="PNG")

    print(f"Created: {filename} ({size}x{size})")


create_icon(192, "icon-192.png")
create_icon(512, "icon-512.png")
create_icon(512, "maskable-512.png", maskable=True)
create_icon(180, "apple-touch-icon.png")

print("\nCyberTrace PWA icon generation completed.")