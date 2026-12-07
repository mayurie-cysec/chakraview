"""QR code generation for two-factor enrolment. Standard library only.

A TOTP secret is 32 base32 characters. Typing that into a phone is where
enrolment goes wrong, so the login page and the account commands show the
otpauth:// URI as a QR code to scan instead.

This is written here rather than pulled in as a dependency for two reasons.
The web server is standard library only, and the thing being encoded is a
login secret: it should not pass through a third-party package, and it must
never be sent to an online QR service.

Scope is deliberately narrow — byte mode, error-correction level M, versions
1 to 10 (up to 213 bytes). An otpauth URI for the longest permitted username
fits with room to spare. Anything longer raises ValueError and the caller
falls back to showing the key as text.
"""

from __future__ import annotations

import base64

MAX_VERSION = 10

# Level M block layout per version:
#   (ec codewords per block, blocks in group 1, data codewords in each,
#    blocks in group 2, data codewords in each)
_BLOCKS_M: dict[int, tuple[int, int, int, int, int]] = {
    1: (10, 1, 16, 0, 0),
    2: (16, 1, 28, 0, 0),
    3: (26, 1, 44, 0, 0),
    4: (18, 2, 32, 0, 0),
    5: (24, 2, 43, 0, 0),
    6: (16, 4, 27, 0, 0),
    7: (18, 4, 31, 0, 0),
    8: (22, 2, 38, 2, 39),
    9: (22, 3, 36, 2, 37),
    10: (26, 4, 43, 1, 44),
}

_ALIGNMENT: dict[int, list[int]] = {
    1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34],
    7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50],
}

_MASKS = (
    lambda x, y: (x + y) % 2 == 0,
    lambda x, y: y % 2 == 0,
    lambda x, y: x % 3 == 0,
    lambda x, y: (x + y) % 3 == 0,
    lambda x, y: (x // 3 + y // 2) % 2 == 0,
    lambda x, y: x * y % 2 + x * y % 3 == 0,
    lambda x, y: (x * y % 2 + x * y % 3) % 2 == 0,
    lambda x, y: ((x + y) % 2 + x * y % 3) % 2 == 0,
)


# ── Reed–Solomon over GF(256), primitive polynomial 0x11D ─────────────────

def _gf_mul(a: int, b: int) -> int:
    out = 0
    for i in range(7, -1, -1):
        out = (out << 1) ^ ((out >> 7) * 0x11D)
        out ^= ((b >> i) & 1) * a
    return out


def _rs_divisor(degree: int) -> list[int]:
    result = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            result[j] = _gf_mul(result[j], root)
            if j + 1 < degree:
                result[j] ^= result[j + 1]
        root = _gf_mul(root, 2)
    return result


def _rs_remainder(data: list[int], divisor: list[int]) -> list[int]:
    result = [0] * len(divisor)
    for byte in data:
        factor = byte ^ result.pop(0)
        result.append(0)
        for i, coefficient in enumerate(divisor):
            result[i] ^= _gf_mul(coefficient, factor)
    return result


# ── Codewords ─────────────────────────────────────────────────────────────

def _data_codewords(version: int) -> int:
    _, n1, d1, n2, d2 = _BLOCKS_M[version]
    return n1 * d1 + n2 * d2


def _pick_version(length: int) -> int:
    for version in range(1, MAX_VERSION + 1):
        count_bits = 8 if version <= 9 else 16
        if 4 + count_bits + 8 * length <= _data_codewords(version) * 8:
            return version
    raise ValueError(f"{length} bytes is too long for a version-{MAX_VERSION} QR code")


def _codewords(payload: bytes, version: int) -> list[int]:
    """Data codewords with padding, split into blocks, EC added, interleaved."""
    capacity = _data_codewords(version) * 8
    bits: list[int] = []

    def put(value: int, width: int) -> None:
        bits.extend((value >> i) & 1 for i in range(width - 1, -1, -1))

    put(0b0100, 4)                                  # byte mode
    put(len(payload), 8 if version <= 9 else 16)
    for byte in payload:
        put(byte, 8)
    put(0, min(4, capacity - len(bits)))            # terminator
    put(0, -len(bits) % 8)                          # to a byte boundary
    data = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    for pad in range(capacity // 8 - len(data)):
        data.append(0xEC if pad % 2 == 0 else 0x11)

    ec_len, n1, d1, n2, d2 = _BLOCKS_M[version]
    divisor = _rs_divisor(ec_len)
    blocks: list[list[int]] = []
    ec_blocks: list[list[int]] = []
    offset = 0
    for size in [d1] * n1 + [d2] * n2:
        block = data[offset:offset + size]
        offset += size
        blocks.append(block)
        ec_blocks.append(_rs_remainder(block, divisor))

    out: list[int] = []
    for i in range(max(d1, d2)):
        out.extend(block[i] for block in blocks if i < len(block))
    for i in range(ec_len):
        out.extend(block[i] for block in ec_blocks)
    return out


# ── Matrix ────────────────────────────────────────────────────────────────

class _Grid:
    def __init__(self, version: int) -> None:
        self.version = version
        self.size = version * 4 + 17
        self.dark = [[False] * self.size for _ in range(self.size)]
        self.function = [[False] * self.size for _ in range(self.size)]

    def set_function(self, x: int, y: int, dark: bool) -> None:
        self.dark[y][x] = dark
        self.function[y][x] = True

    def draw_function_patterns(self) -> None:
        size = self.size
        for i in range(size):                       # timing
            self.set_function(6, i, i % 2 == 0)
            self.set_function(i, 6, i % 2 == 0)

        for cx, cy in ((3, 3), (size - 4, 3), (3, size - 4)):   # finders
            for dy in range(-4, 5):
                for dx in range(-4, 5):
                    x, y = cx + dx, cy + dy
                    if 0 <= x < size and 0 <= y < size:
                        self.set_function(x, y, max(abs(dx), abs(dy)) not in (2, 4))

        centres = _ALIGNMENT[self.version]          # alignment
        last = len(centres) - 1
        for i, cx in enumerate(centres):
            for j, cy in enumerate(centres):
                if (i, j) in ((0, 0), (0, last), (last, 0)):
                    continue                        # a finder is already there
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        self.set_function(cx + dx, cy + dy, max(abs(dx), abs(dy)) != 1)

        self.draw_format(0)                         # reserves the area
        self.draw_version()

    def draw_format(self, mask: int) -> None:
        size = self.size
        data = (0b00 << 3) | mask                   # 00 = level M
        rem = data
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        bits = ((data << 10) | rem) ^ 0x5412

        def bit(i: int) -> bool:
            return (bits >> i) & 1 == 1

        for i in range(6):
            self.set_function(8, i, bit(i))
        self.set_function(8, 7, bit(6))
        self.set_function(8, 8, bit(7))
        self.set_function(7, 8, bit(8))
        for i in range(9, 15):
            self.set_function(14 - i, 8, bit(i))

        for i in range(8):
            self.set_function(size - 1 - i, 8, bit(i))
        for i in range(8, 15):
            self.set_function(8, size - 15 + i, bit(i))
        self.set_function(8, size - 8, True)        # always dark

    def draw_version(self) -> None:
        if self.version < 7:
            return
        rem = self.version
        for _ in range(12):
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
        bits = (self.version << 12) | rem
        for i in range(18):
            dark = (bits >> i) & 1 == 1
            a, b = self.size - 11 + i % 3, i // 3
            self.set_function(a, b, dark)
            self.set_function(b, a, dark)

    def draw_codewords(self, codewords: list[int]) -> None:
        size = self.size
        total = len(codewords) * 8
        i = 0
        right = size - 1
        while right >= 1:
            if right == 6:                          # skip the timing column
                right = 5
            upward = ((right + 1) & 2) == 0
            for vert in range(size):
                y = size - 1 - vert if upward else vert
                for x in (right, right - 1):
                    if not self.function[y][x] and i < total:
                        self.dark[y][x] = (codewords[i >> 3] >> (7 - (i & 7))) & 1 == 1
                        i += 1
            right -= 2

    def apply_mask(self, mask: int) -> None:
        """XOR the mask onto the data modules. Applying it twice undoes it."""
        test = _MASKS[mask]
        for y in range(self.size):
            for x in range(self.size):
                if not self.function[y][x] and test(x, y):
                    self.dark[y][x] = not self.dark[y][x]

    def penalty(self) -> int:
        size = self.size
        rows = self.dark
        cols = [[rows[y][x] for y in range(size)] for x in range(size)]
        score = 0

        for line in rows + cols:
            run = 1
            for i in range(1, size):
                if line[i] == line[i - 1]:
                    run += 1
                    if run == 5:
                        score += 3
                    elif run > 5:
                        score += 1
                else:
                    run = 1
            text = "".join("1" if cell else "0" for cell in line)
            for pattern in ("10111010000", "00001011101"):
                start = text.find(pattern)
                while start != -1:
                    score += 40
                    start = text.find(pattern, start + 1)

        for y in range(size - 1):
            for x in range(size - 1):
                if rows[y][x] == rows[y][x + 1] == rows[y + 1][x] == rows[y + 1][x + 1]:
                    score += 3

        dark = sum(sum(row) for row in rows)
        total = size * size
        score += ((abs(dark * 20 - total * 10) + total - 1) // total - 1) * 10
        return score


def matrix(data: str | bytes, mask: int | None = None) -> list[list[bool]]:
    """Encode data as a QR code. Returns rows of booleans, True for a dark module.

    The quiet zone is not included; the renderers below add it.
    """
    payload = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    version = _pick_version(len(payload))
    grid = _Grid(version)
    grid.draw_function_patterns()
    grid.draw_codewords(_codewords(payload, version))

    if mask is None:
        best = (None, 0)
        for candidate in range(8):
            grid.apply_mask(candidate)
            grid.draw_format(candidate)
            score = grid.penalty()
            if best[0] is None or score < best[1]:
                best = (candidate, score)
            grid.apply_mask(candidate)
        mask = best[0]
    grid.apply_mask(mask)
    grid.draw_format(mask)
    return grid.dark


# ── Renderers ─────────────────────────────────────────────────────────────

QUIET = 4  # modules of light border the specification requires


def svg(data: str | bytes) -> str:
    """A self-contained SVG, black on white so it scans on a dark page."""
    rows = matrix(data)
    side = len(rows) + 2 * QUIET
    path: list[str] = []
    for y, row in enumerate(rows):
        x = 0
        while x < len(row):
            if row[x]:
                start = x
                while x < len(row) and row[x]:
                    x += 1
                path.append(f"M{start + QUIET} {y + QUIET}h{x - start}v1h-{x - start}z")
            else:
                x += 1
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {side} {side}" '
        f'shape-rendering="crispEdges">'
        f'<rect width="{side}" height="{side}" fill="#fff"/>'
        f'<path fill="#000" d="{"".join(path)}"/></svg>'
    )


def svg_data_uri(data: str | bytes) -> str:
    """The SVG as a data: URI, for an <img src> under an img-src data: policy."""
    encoded = base64.b64encode(svg(data).encode("ascii")).decode("ascii")
    return "data:image/svg+xml;base64," + encoded


def terminal(data: str | bytes, indent: str = "  ", ansi: bool = True) -> str:
    """Half-block rendering, two modules per character row.

    With ansi the colours are set explicitly — black on white — so the code
    scans whatever the terminal theme is. Without it, light modules are drawn
    as blocks, which reads correctly on a dark background.
    """
    rows = matrix(data)
    side = len(rows) + 2 * QUIET
    padded = [[False] * side for _ in range(QUIET)]
    padded += [[False] * QUIET + row + [False] * QUIET for row in rows]
    padded += [[False] * side for _ in range(QUIET)]
    if len(padded) % 2:
        padded.append([False] * side)

    glyphs = ({(True, True): "█", (True, False): "▀", (False, True): "▄", (False, False): " "}
              if ansi else
              {(True, True): " ", (True, False): "▄", (False, True): "▀", (False, False): "█"})
    lines = []
    for y in range(0, len(padded), 2):
        body = "".join(glyphs[(top, bottom)]
                       for top, bottom in zip(padded[y], padded[y + 1]))
        lines.append(f"{indent}\x1b[30;107m{body}\x1b[0m" if ansi else indent + body)
    return "\n".join(lines)
