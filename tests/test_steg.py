import struct
import tempfile
from pathlib import Path
import pytest
from PIL import Image
from core.steganography import MAGIC, HEADER_SIZE, decode, encode

@pytest.fixture
def source_image(tmp_path):
    image_path = tmp_path / "source.png"
    Image.new("RGB", (128, 128), color=(120, 80, 40)).save(image_path)
    return image_path


def test_encode_decode_round_trip(source_image, tmp_path):
    output_image = tmp_path / "encoded.png"
    payload = "Hello world!"

    encode(str(source_image), str(output_image), payload)

    assert decode(str(output_image)) == payload

@pytest.mark.parametrize("payload", ["", "Python", "Türkçe — こんにちは"])
def test_encode_decode_multiple_payloads(source_image, tmp_path, payload):
    output_image = tmp_path / "encoded.png"

    encode(str(source_image), str(output_image), payload)

    assert decode(str(output_image)) == payload

def test_encode_rejects_oversized_payload(source_image, tmp_path):
    output_image = tmp_path / "encoded.png"

    with pytest.raises(ValueError, match="too large"):
        encode(str(source_image), str(output_image), "x" * 100_000)

def test_decode_rejects_image_without_payload(tmp_path):
    image_path = tmp_path / "plain.png"
    Image.new("RGB", (128, 128), color=(255, 255, 255)).save(image_path)

    with pytest.raises(ValueError, match="No STEG1 payload found"):
        decode(str(image_path))

def test_decode_rejects_payload_with_invalid_utf8(source_image, tmp_path):
    output_image = tmp_path / "encoded.png"

    with Image.open(source_image) as image:
        encoded = Image.new("RGB", image.size)
        pixels = encoded.load()

        for y in range(image.height):
            for x in range(image.width):
                r, g, b = image.getpixel((x, y))
                pixels[x, y] = (r, g, b)

    payload = MAGIC + struct.pack(">I", 1) + b"\xff"
    flat = [
        channel
        for pixel in encoded.getdata()
        for channel in pixel
    ]

    for index, byte in enumerate(payload):
        for bit in range(8):
            position = index * 8 + bit
            flat[position] = (flat[position] & 0xfe) | (
                (byte >> (7 - bit)) & 1
            )

    encoded.putdata([
        tuple(flat[index:index + 3])
        for index in range(0, len(flat), 3)
    ])
    encoded.save(output_image)

    with pytest.raises(UnicodeDecodeError):
        decode(str(output_image))
