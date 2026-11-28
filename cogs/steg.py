import argparse
import sys

from core.steganography import decode, encode

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Hide and extract UTF-8 text in RGB images."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    encode_parser = subparsers.add_parser("encode")
    encode_parser.add_argument("input_image")
    encode_parser.add_argument("output_image")
    encode_parser.add_argument("message")

    decode_parser = subparsers.add_parser("decode")
    decode_parser.add_argument("input_image")

    return parser


def main() -> int:
    args = build_parser().parse_args()

    try:
        if args.command == "encode":
            encode(args.input_image, args.output_image, args.message)
            print(f"Saved encoded image to {args.output_image}")
        else:
            print(decode(args.input_image))
    except (OSError, ValueError, UnicodeDecodeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1

    return 0
