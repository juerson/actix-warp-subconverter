"""
Cloudflare WARP/One 订阅转换示意图
依赖：pip install Pillow
运行：py test/draw_diagram.py

改内容  -> 只动 ROWS
改样式  -> 只动 Theme
改排布  -> 只动 build_layout
要更清晰 -> 调 SUPERSAMPLE
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

FONT_REG = "C:/Windows/Fonts/msyh.ttc"
FONT_BOLD = "C:/Windows/Fonts/msyhbd.ttc"
OUT = Path("images/转换示意图.png")

SUPERSAMPLE = 3  # 逻辑坐标不变，内部 2x 绘制后缩回

RED = (178, 34, 34)
BLUE = (0, 90, 190)
BROWN = (190, 125, 75)
BLACK = (30, 30, 30)
GRAY = (90, 90, 90)
CYAN = (40, 130, 200)
WHITE = (255, 255, 255)

# =============================== 1. 内容 ===============================
# 只描述“有什么”，不描述“画哪”。


@dataclass(frozen=True)
class Row:
    target: str
    color: tuple[int, int, int]
    outputs: tuple[str, ...]
    clients: tuple[str, ...]


ROWS: list[Row] = [
    Row(
        "target=mihomo/clash",
        BLUE,
        ("YAML 完整配置", "wg + masque"),
        (
            "clash-verge-rev、FlClash、clash-nyanpasu、clash-party",
            "ClashMetaForAndroid、Pandora-Box、quick-clash、Diodos",
            "Satelite-Portable（AWG 自动退化为 wg）、GUI.for.Clash",
        ),
    ),
    Row(
        "target=meowrs/meow-rs",
        BLUE,
        ("YAML 完整配置", "wg + masque"),
        ("meow-rs 裸核跑", "clash-mygo 客户端(仅支持wg)"),
    ),
    Row(
        "target=clashrs/clash-rs",
        RED,
        ("YAML 完整配置", "不支持 awg 和 masque"),
        (
            "clash-rs 裸核跑",
            "clash-nyanpasu（切换 clash-rs 内核）",
            "Diodos（切换 clash rust 内核）",
        ),
    ),
    Row(
        "target=singbox/sing-box/sing-box-lx",
        BLUE,
        ("JSON 完整配置(sing-box(-lx))", "endpoints wireguard + masque-client"),
        (
            "sing-box SFA / SFW (@SagerNet/sing-box)",
            "sing-box-lx SFA / SFW (@megapro17/sing-box-lx-clients)",
        ),
    ),
    Row(
        "target=nextbox/outbounds",
        BLUE,
        ("sing-box JSON", "outbounds wg + masque"),
        ("@Efah-Dev/NextBox", "@Efah-Dev/NextBox-Android", "@KaringX/karing"),
    ),
    Row(
        "target=hiddify",
        BLUE,
        ("wg://  awg://", "masque://"),
        ("hiddify-app（PC / Android）",),
    ),
    Row(
        "target=throne",
        BLUE,
        ("wg:// (可选 awg 混淆)", "masque://"),
        ("@throneproj/Throne", "@throneproj/ThroneForAndroid"),
    ),
    Row(
        "target=v2rayn/v2ray/wireguard",
        BLUE,
        ("wireguard://", "v2rayn://masque/"),
        ("v2rayN（MASQUE 需 v8.0.0+）",),
    ),
    Row(
        "target=v2rayng",
        BLUE,
        ("wireguard://", "masque://"),
        ("v2rayNG（MASQUE 需 v2.4.0+）",),
    ),
    Row(
        "target=shadowrocket/shadowrocket_ipa",
        BLUE,
        ("wg://", "masque://"),
        ("iOS 小火箭（整份订阅 Base64，未测试）",),
    ),
    Row(
        "target=shadowrocket_apk/shadowrocket_pc",
        RED,
        ("wireguard://", "不支持 awg 和 masque"),
        ("Pawdroid 安卓 / 桌面小火箭（masque 不支持）",),
    ),
    Row(
        "target=sn",
        BLUE,
        ("sn://wg?", "sn://masque?"),
        (
            "@MatsuriDayo/NekoBoxForAndroid v1.4.2（停止维护）",
            "@qingwan123/NekoBoxForAndroid（仅wg）",
            "@Siu-Leung/NekoPro",
        ),
    ),
    Row(
        "target=nekoray/nekobox",
        RED,
        ("nekoray://custom", "不支持 awg 和 masque"),
        (
            "@MatsuriDayo/nekoray v4.0.1（停止维护）",
            "@throneproj/Throne（历史版本低于 v4.2.7，2024年）",
        ),
    ),
    Row(
        "target=nyamebox",
        RED,
        ("nekoray://wireguard", "AWG 时为 wg://"),
        ("NyameBox / nekobox v5.11.28.3",),
    ),
    Row(
        "target=rover/rover-desktop",
        RED,
        ("outbounds wg", "不支持 awg 和 masque"),
        ("@roverlab/rover (需环境变量参数去启动图形界面客户端)",),
    ),
    Row(
        "target=veloce/veloce-desktop",
        RED,
        ("endpoints wg", "endpoints awg 混淆"),
        ("@frank-vpl/Veloce-Desktop",),
    ),
]

NOTES = (
    (
        "chain=on 链式输出：仅 mihomo(YAML) / singbox(JSON) —— "
        "内层 WARP + 外层 WARP/OpenVPN 组合，详见 src/chain/README.md"
    ),
    (
        "AmneziaWG 仅部分目标支持：mihomo（视客户端内核）/ singbox（仅 sing-box-lx）/ "
        "hiddify / throne / nyamebox；其余目标输出普通 wg"
    ),
)


# =============================== 2. 主题 ===============================


@dataclass(frozen=True)
class Theme:
    # 画布与边距
    margin_x: int = 50
    margin_top: int = 110  # 左框顶
    margin_bottom: int = 60
    frame_head: int = 60  # 框顶到第一行
    frame_pad_bottom: int = 42
    note_gap: int = 70
    note_h: int = 40
    # 分栏
    left_w: int = 550
    col_w: int = 2490
    col_gap: int = 120
    columns: int = 1  # 0 = 按 max_height 自动
    max_height: int = 2600
    # 行
    row_gap: int = 0
    row_min_h: int = 120
    row_pad_y: int = 24
    line_gap: int = 38
    # 行内元素
    box_w: int = 630
    box_h: int = 96
    arrow_w: int = 800
    arrow_h: int = 68
    # 字号
    fs_title: int = 52
    fs_legend: int = 28
    fs_frame: int = 40
    fs_label: int = 32
    fs_box: int = 30
    fs_cli: int = 28
    fs_circle: int = 46
    fs_sub: int = 26
    fs_note: int = 30


TH = Theme()


# =============================== 3. 布局 ===============================


@dataclass
class RowSlot:
    row: Row
    x0: int
    y: int
    h: int


@dataclass
class Layout:
    width: int
    height: int
    slots: list[RowSlot]
    frame: tuple[int, int, int, int]
    note_y: int
    columns: int


def row_height(row: Row, th: Theme) -> int:
    n = max(len(row.outputs), len(row.clients), 1)
    return max(th.row_min_h, (n - 1) * th.line_gap + th.row_pad_y * 2 + th.fs_cli)


def _chunks(rows: list[Row], columns: int) -> list[list[Row]]:
    per = math.ceil(len(rows) / columns)
    return [rows[i : i + per] for i in range(0, len(rows), per)]


def _column_heights(rows: list[Row], th: Theme, columns: int) -> list[int]:
    return [
        sum(row_height(r, th) for r in ch) + th.row_gap * (len(ch) - 1)
        for ch in _chunks(rows, columns)
    ]


def estimate_height(rows: list[Row], th: Theme, columns: int) -> int:
    content_h = max(_column_heights(rows, th, columns))
    return (
        th.margin_top
        + th.frame_head
        + content_h
        + th.frame_pad_bottom
        + th.note_gap
        + th.note_h * len(NOTES)
        + th.margin_bottom
    )


def auto_columns(rows: list[Row], th: Theme) -> int:
    for c in range(1, len(rows) + 1):
        if estimate_height(rows, th, c) <= th.max_height:
            return c
    return len(rows)


def build_layout(rows: list[Row], th: Theme) -> Layout:
    columns = th.columns or auto_columns(rows, th)
    chunks = _chunks(rows, columns)
    columns = len(chunks)

    content_top = th.margin_top + th.frame_head
    content_h = max(_column_heights(rows, th, columns))
    content_bottom = content_top + content_h

    frame = (
        th.margin_x,
        th.margin_top,
        th.margin_x + th.left_w,
        content_bottom + th.frame_pad_bottom,
    )
    note_y = frame[3] + th.note_gap

    width = th.margin_x + th.left_w + columns * th.col_w + (columns - 1) * th.col_gap
    height = note_y + th.note_h * len(NOTES) + th.margin_bottom

    slots: list[RowSlot] = []
    for c, chunk in enumerate(chunks):
        x0 = th.margin_x + th.left_w + c * (th.col_w + th.col_gap)
        y = content_top
        for row in chunk:
            h = row_height(row, th)
            slots.append(RowSlot(row, x0, y, h))
            y += h + th.row_gap

    return Layout(width, height, slots, frame, note_y, columns)


# =============================== 4. 绘制 ===============================


class Painter:
    """逻辑坐标绘制，内部按 ss 倍像素输出，最后缩回。"""

    def __init__(self, w: int, h: int, ss: int = 1, bg=WHITE):
        self.ss = ss
        self.img = Image.new("RGB", (w * ss, h * ss), bg)
        self.d = ImageDraw.Draw(self.img)
        self._fonts: dict[tuple[int, bool], ImageFont.FreeTypeFont] = {}

    def _pt(self, xy):
        return (xy[0] * self.ss, xy[1] * self.ss)

    def _w(self, width):
        return max(1, round(width * self.ss))

    def font(self, size: int, bold: bool = False):
        key = (size, bold)
        if key not in self._fonts:
            self._fonts[key] = ImageFont.truetype(
                FONT_BOLD if bold else FONT_REG, size * self.ss
            )
        return self._fonts[key]

    def text(self, xy, s, size, fill, bold=False, anchor="la"):
        self.d.text(
            self._pt(xy), s, font=self.font(size, bold), fill=fill, anchor=anchor
        )

    def line(self, p1, p2, fill, width):
        self.d.line([self._pt(p1), self._pt(p2)], fill=fill, width=self._w(width))

    def rect(self, box, outline, width):
        x0, y0, x1, y1 = box
        self.d.rectangle(
            [self._pt((x0, y0)), self._pt((x1, y1))],
            outline=outline,
            width=self._w(width),
        )

    def ellipse(self, box, outline, width):
        x0, y0, x1, y1 = box
        self.d.ellipse(
            [self._pt((x0, y0)), self._pt((x1, y1))],
            outline=outline,
            width=self._w(width),
        )

    def arc(self, box, a0, a1, fill, width):
        x0, y0, x1, y1 = box
        self.d.arc(
            [self._pt((x0, y0)), self._pt((x1, y1))],
            a0,
            a1,
            fill=fill,
            width=self._w(width),
        )

    def poly(self, pts, outline, width):
        self.d.polygon(
            [self._pt(p) for p in pts], outline=outline, width=self._w(width)
        )

    def dashed_circle(self, cx, cy, r, fill, width, step=24, dash=13):
        for a in range(0, 360, step):
            self.arc((cx - r, cy - r, cx + r, cy + r), a, a + dash, fill, width)

    def dashed_line(self, p1, p2, fill, width, dash=12, gap=10):
        x1, y1 = p1
        x2, y2 = p2
        length = math.hypot(x2 - x1, y2 - y1)
        if length == 0:
            return
        for i in range(int(length // (dash + gap)) + 1):
            s = i * (dash + gap) / length
            if s >= 1:
                break
            e = min(s + dash / length, 1.0)
            self.line(
                (x1 + (x2 - x1) * s, y1 + (y2 - y1) * s),
                (x1 + (x2 - x1) * e, y1 + (y2 - y1) * e),
                fill,
                width,
            )

    def finish(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        out = self.img.resize(
            (self.img.width // self.ss, self.img.height // self.ss), Image.LANCZOS
        )
        out.save(path)
        return out.size


def draw_lines(p: Painter, x, cy, lines, size, fills, th: Theme, anchor="lm"):
    if not lines:
        return
    y0 = cy - (len(lines) - 1) * th.line_gap / 2
    for i, s in enumerate(lines):
        p.text((x, y0 + i * th.line_gap), s, size, fills[i], anchor=anchor)


def draw_legend(p: Painter, th: Theme, x=1350):
    y = th.margin_top - 55
    shape = lambda x0: [
        (x0, y - 25),
        (x0 + 90, y - 25),
        (x0 + 140, y),
        (x0 + 90, y + 25),
        (x0, y + 25),
    ]
    p.poly(shape(x), RED, 5)
    p.text((x + 160, y), "仅 WireGuard", th.fs_legend, BLACK, anchor="lm")
    x += 470
    p.poly(shape(x), BLUE, 5)
    p.text((x + 160, y), "WireGuard + MASQUE", th.fs_legend, BLACK, anchor="lm")
    x += 560
    p.dashed_circle(x + 35, y + 5, 35, GRAY, 3)
    p.text(
        (x + 90, y),
        "AmneziaWG（wg 混淆，仅部分目标支持）",
        th.fs_legend,
        BLACK,
        anchor="lm",
    )


def draw_left(p: Painter, layout: Layout, th: Theme):
    x0, y0, x1, y1 = layout.frame
    p.rect((x0, y0, x1, y1), BLACK, 6)
    cx = (x0 + x1) // 2
    p.text((cx, y0 + 45), "Cloudflare One", th.fs_frame, CYAN, bold=True, anchor="mm")

    top = y0 + th.frame_head
    cell = ((y1 - top) - 30) / 3
    r = min(175, int(cell * 0.40))
    c0, c1, c2 = (top + cell * (i + 0.5) for i in range(3))

    p.ellipse((cx - r, c0 - r, cx + r, c0 + r), RED, 6)
    p.text((cx, c0), "WireGuard", th.fs_circle, RED, bold=True, anchor="mm")
    p.ellipse((cx - r, c1 - r, cx + r, c1 + r), RED, 6)
    p.text((cx, c1), "MASQUE", th.fs_circle, RED, bold=True, anchor="mm")

    r2 = int(r * 0.58)
    p.dashed_circle(cx, c2, r2, GRAY, 4)
    p.text((cx, c2 - 30), "AmneziaWG", 34, GRAY, bold=True, anchor="mm")
    p.text((cx, c2 + 25), "wg 混淆", th.fs_sub, GRAY, anchor="mm")

    # WireGuard -> AmneziaWG 关联虚线：绕开 MASQUE 圆，沿框内右侧下行
    vx = x1 - 52
    start = (cx + r * 0.71, c0 + r * 0.71)
    p.dashed_line(start, (vx, start[1] + 30), GRAY, 3)
    p.dashed_line((vx, start[1] + 30), (vx, c2 - 35), GRAY, 3)
    p.dashed_line((vx, c2 - 35), (cx + r2 + 7, c2 - 2), GRAY, 3)


def draw_row(p: Painter, slot: RowSlot, th: Theme):
    row = slot.row
    x0 = slot.x0
    cy = slot.y + slot.h // 2

    p.line((x0, cy), (x0 + 100, cy), BLACK, 4)

    ax0, ax1 = x0 + 100, x0 + 100 + th.arrow_w
    ay0, ay1 = cy - th.arrow_h // 2, cy + th.arrow_h // 2
    tip = ax1 - 80
    p.poly([(ax0, ay0), (tip, ay0), (ax1, cy), (tip, ay1), (ax0, ay1)], row.color, 5)
    p.text((ax0 + 22, cy), row.target, th.fs_label, BLACK, anchor="lm")

    bx0 = x0 + 980
    bx1 = bx0 + th.box_w
    p.rect((bx0, cy - th.box_h // 2, bx1, cy + th.box_h // 2), BROWN, 4)
    fills = [BLACK if i == 0 else GRAY for i in range(len(row.outputs))]
    draw_lines(p, (bx0 + bx1) // 2, cy, row.outputs, th.fs_box, fills, th, anchor="mm")

    draw_lines(p, x0 + 1660, cy, row.clients, th.fs_cli, [BLACK] * len(row.clients), th)


def render(layout: Layout, th: Theme, out: Path, ss: int = 1):
    p = Painter(layout.width, layout.height, ss)
    p.text(
        (60, th.margin_top - 55),
        "Cloudflare WARP/One 订阅转换示意图",
        th.fs_title,
        BLACK,
        bold=True,
        anchor="lm",
    )
    draw_legend(p, th)
    draw_left(p, layout, th)
    for slot in layout.slots:
        draw_row(p, slot, th)
    for i, s in enumerate(NOTES):
        p.text((60, layout.note_y + i * th.note_h), s, th.fs_note, GRAY, anchor="lm")
    return p.finish(out)


if __name__ == "__main__":
    layout = build_layout(ROWS, TH)
    size = render(layout, TH, OUT, ss=SUPERSAMPLE)
    print(f"saved {OUT} {size} (columns={layout.columns})")
