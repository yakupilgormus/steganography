import struct
from PIL import Image

MAGIC = b"STEG1"
HEADER_SIZE = len(MAGIC) + 4

def encode(input_image: str, output_image: str, payload: str) -> None:
    payload_bytes = payload.encode("utf-8")
    encoded_data = MAGIC + struct.pack(">I", len(payload_bytes)) + payload_bytes

    with Image.open(input_image) as source:
        image = source.convert("RGB")
        width, height = image.size

        if len(encoded_data) * 8 > width * height * 3:
            raise ValueError("Message is too large for this image")

        flat = bytearray(
            channel
            for pixel in image.getdata()
            for channel in pixel
        )

        for index, byte in enumerate(encoded_data):
            for bit in range(8):
                position = index * 8 + bit
                flat[position] = (
                    flat[position] & 0b11111110
                ) | ((byte >> (7 - bit)) & 1)

        pixels = [
            tuple(flat[index:index + 3])
            for index in range(0, len(flat), 3)
        ]

        image.putdata(pixels)
        image.save(output_image)

def decode(input_image: str) -> str:
    with Image.open(input_image) as image:
        flat = [
            channel
            for pixel in image.convert("RGB").getdata()
            for channel in pixel
        ]

    data = bytearray()

    for index in range(0, len(flat), 8):
        byte = 0

        for bit in range(8):
            position = index + bit
            if position >= len(flat):
                raise ValueError("Invalid or damaged steganography image")

            byte = (byte << 1) | (flat[position] & 1)

        data.append(byte)

    if data[:len(MAGIC)] != MAGIC:
        raise ValueError("No STEG1 payload found")

    payload_length = struct.unpack(
        ">I",
        data[len(MAGIC):HEADER_SIZE],
    )[0]

    start = HEADER_SIZE
    end = start + payload_length

    if end > len(data):
        raise ValueError("Payload length exceeds image contents")

    return data[start:end].decode("utf-8")
