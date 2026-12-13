"""Render instruction tokens from an image.

    python -m maml.v1_token IMAGE RVA [--count N] [--capture NAME]
                            [--generalize] [--any-imm] [--any-disp] [--flat]

IMAGE is a PE file, mapped so RVA indexes it, or with --flat a file whose
offset 0 is RVA 0. Prints one pattern line: COUNT consecutive tokens starting
at RVA, with --capture applied to the first one.
"""
import argparse
import sys

from maml import v1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("image")
    parser.add_argument("rva", type=lambda text: int(text, 0))
    parser.add_argument("--count", type=int, default=1)
    parser.add_argument("--capture")
    parser.add_argument("--generalize", action="store_true",
                        help="register classes; nonstack for a 64-bit memory base")
    parser.add_argument("--any-imm", action="store_true", help="imm instead of literals")
    parser.add_argument("--any-disp", action="store_true",
                        help="other displacements as width-pinned disp8/disp32")
    parser.add_argument("--flat", action="store_true", help="IMAGE is already RVA-indexed")
    args = parser.parse_args(argv)
    if args.count < 1:
        parser.error("--count must be at least 1")
    image = v1.Image.from_file(args.image) if args.flat else v1.Image.from_pe(args.image)
    tokens, at = [], args.rva
    try:
        for index in range(args.count):
            token = v1.instruction_token(
                image, at, capture=args.capture if index == 0 else None,
                generalize_registers=args.generalize, any_immediate=args.any_imm,
                any_displacement=args.any_disp)
            tokens.append(token.text)
            at += token.length
    except (v1.CompileError, v1.ExecutionError) as error:
        print(f"mamltoken: {error.code}: {error}", file=sys.stderr)
        return 1
    print(" ".join(tokens))
    return 0


if __name__ == "__main__":
    sys.exit(main())
