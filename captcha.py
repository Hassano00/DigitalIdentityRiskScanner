"""Small self-hosted image CAPTCHA (no third-party service)."""
import io
import secrets

from PIL import Image, ImageDraw, ImageFont


def new_answer():
    return "".join(secrets.choice("23456789") for _ in range(5))


def render(answer):
    rand = secrets.SystemRandom()
    image = Image.new("RGB", (190, 64), "white")
    font = ImageFont.load_default(size=38)
    for i, char in enumerate(answer):
        tile = Image.new("RGBA", (44, 56), (0, 0, 0, 0))
        ImageDraw.Draw(tile).text((8, 6), char, font=font, fill=(20, 30, 70, 255))
        tile = tile.rotate(rand.uniform(-25, 25), expand=False)
        image.paste(tile, (8 + i * 34, rand.randint(0, 8)), tile)
    draw = ImageDraw.Draw(image)
    for _ in range(6):
        draw.line([(rand.randint(0, 190), rand.randint(0, 64)) for _ in range(2)],
                  fill=(120, 130, 160), width=1)
    buf = io.BytesIO()
    image.save(buf, "PNG")
    return buf.getvalue()
