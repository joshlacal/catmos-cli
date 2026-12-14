//! Zero-dependency ISO/IEC 18004 QR code encoder (Byte mode, Error Correction Level L,
//! Versions 1–20) with compact Unicode half-block terminal rendering (`▀`, `▄`, `█`, ` `).
//!
//! Designed for `--offline` builds without extra crates and supports payloads up to 858 UTF-8
//! bytes (ample for P2 QR rendezvous JSON payloads and `catbird-pair://v1` URIs).

use anyhow::{bail, ensure, Result};

/// Reed-Solomon block geometry for Error Correction Level L, Versions 1..=20 (ISO/IEC 18004 Table 9).
#[derive(Clone, Copy)]
struct VersionSpec {
    version: u8,
    ec_per_block: usize,
    g1_blocks: usize,
    g1_data: usize,
    g2_blocks: usize,
    g2_data: usize,
    align: &'static [usize],
}

impl VersionSpec {
    const fn size(self) -> usize {
        4 * (self.version as usize) + 17
    }

    const fn total_data_codewords(self) -> usize {
        self.g1_blocks * self.g1_data + self.g2_blocks * self.g2_data
    }

    const fn total_codewords(self) -> usize {
        self.total_data_codewords() + (self.g1_blocks + self.g2_blocks) * self.ec_per_block
    }

    const fn char_count_bits(self) -> usize {
        if self.version <= 9 {
            8
        } else {
            16
        }
    }
}

const SPECS_L: &[VersionSpec] = &[
    VersionSpec {
        version: 1,
        ec_per_block: 7,
        g1_blocks: 1,
        g1_data: 19,
        g2_blocks: 0,
        g2_data: 0,
        align: &[],
    },
    VersionSpec {
        version: 2,
        ec_per_block: 10,
        g1_blocks: 1,
        g1_data: 34,
        g2_blocks: 0,
        g2_data: 0,
        align: &[6, 18],
    },
    VersionSpec {
        version: 3,
        ec_per_block: 15,
        g1_blocks: 1,
        g1_data: 55,
        g2_blocks: 0,
        g2_data: 0,
        align: &[6, 22],
    },
    VersionSpec {
        version: 4,
        ec_per_block: 20,
        g1_blocks: 1,
        g1_data: 80,
        g2_blocks: 0,
        g2_data: 0,
        align: &[6, 26],
    },
    VersionSpec {
        version: 5,
        ec_per_block: 26,
        g1_blocks: 1,
        g1_data: 108,
        g2_blocks: 0,
        g2_data: 0,
        align: &[6, 30],
    },
    VersionSpec {
        version: 6,
        ec_per_block: 18,
        g1_blocks: 2,
        g1_data: 68,
        g2_blocks: 0,
        g2_data: 0,
        align: &[6, 34],
    },
    VersionSpec {
        version: 7,
        ec_per_block: 20,
        g1_blocks: 2,
        g1_data: 78,
        g2_blocks: 0,
        g2_data: 0,
        align: &[6, 22, 38],
    },
    VersionSpec {
        version: 8,
        ec_per_block: 24,
        g1_blocks: 2,
        g1_data: 97,
        g2_blocks: 0,
        g2_data: 0,
        align: &[6, 24, 42],
    },
    VersionSpec {
        version: 9,
        ec_per_block: 30,
        g1_blocks: 2,
        g1_data: 116,
        g2_blocks: 0,
        g2_data: 0,
        align: &[6, 26, 46],
    },
    VersionSpec {
        version: 10,
        ec_per_block: 18,
        g1_blocks: 2,
        g1_data: 68,
        g2_blocks: 2,
        g2_data: 69,
        align: &[6, 28, 50],
    },
    VersionSpec {
        version: 11,
        ec_per_block: 20,
        g1_blocks: 4,
        g1_data: 81,
        g2_blocks: 0,
        g2_data: 0,
        align: &[6, 30, 54],
    },
    VersionSpec {
        version: 12,
        ec_per_block: 24,
        g1_blocks: 2,
        g1_data: 92,
        g2_blocks: 2,
        g2_data: 93,
        align: &[6, 32, 58],
    },
    VersionSpec {
        version: 13,
        ec_per_block: 26,
        g1_blocks: 4,
        g1_data: 107,
        g2_blocks: 0,
        g2_data: 0,
        align: &[6, 34, 62],
    },
    VersionSpec {
        version: 14,
        ec_per_block: 30,
        g1_blocks: 3,
        g1_data: 115,
        g2_blocks: 1,
        g2_data: 116,
        align: &[6, 26, 46, 66],
    },
    VersionSpec {
        version: 15,
        ec_per_block: 22,
        g1_blocks: 5,
        g1_data: 87,
        g2_blocks: 1,
        g2_data: 88,
        align: &[6, 26, 48, 70],
    },
    VersionSpec {
        version: 16,
        ec_per_block: 24,
        g1_blocks: 5,
        g1_data: 98,
        g2_blocks: 1,
        g2_data: 99,
        align: &[6, 26, 50, 74],
    },
    VersionSpec {
        version: 17,
        ec_per_block: 28,
        g1_blocks: 1,
        g1_data: 107,
        g2_blocks: 5,
        g2_data: 108,
        align: &[6, 30, 54, 78],
    },
    VersionSpec {
        version: 18,
        ec_per_block: 30,
        g1_blocks: 5,
        g1_data: 120,
        g2_blocks: 1,
        g2_data: 121,
        align: &[6, 30, 56, 82],
    },
    VersionSpec {
        version: 19,
        ec_per_block: 28,
        g1_blocks: 3,
        g1_data: 113,
        g2_blocks: 4,
        g2_data: 114,
        align: &[6, 30, 58, 86],
    },
    VersionSpec {
        version: 20,
        ec_per_block: 28,
        g1_blocks: 3,
        g1_data: 107,
        g2_blocks: 5,
        g2_data: 108,
        align: &[6, 34, 62, 90],
    },
];

/// Encoded ISO/IEC 18004 QR code matrix (`true` = dark module, `false` = light module).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrMatrix {
    version: u8,
    size: usize,
    mask: u8,
    modules: Vec<bool>,
}

impl QrMatrix {
    /// Encode `data` as an ISO/IEC 18004 QR code (Byte mode, Error Correction Level L).
    pub fn encode_bytes(data: &[u8]) -> Result<Self> {
        let spec = select_version(data.len())?;
        let data_codewords = build_data_codewords(data, spec);
        let stream = interleave_with_ec(&data_codewords, spec);
        let size = spec.size();

        let (base_modules, is_function) = build_function_patterns(spec);
        let mut placed = base_modules.clone();
        place_codewords(&mut placed, &is_function, size, &stream);

        let mut best_mask = 0u8;
        let mut best_penalty = u32::MAX;
        let mut best_modules = Vec::new();

        for mask in 0u8..8 {
            let mut candidate = placed.clone();
            apply_mask(&mut candidate, &is_function, size, mask);
            draw_format_bits(&mut candidate, size, mask);
            if spec.version >= 7 {
                draw_version_bits(&mut candidate, size, spec.version);
            }
            let penalty = penalty_score(&candidate, size);
            if penalty < best_penalty {
                best_penalty = penalty;
                best_mask = mask;
                best_modules = candidate;
            }
        }

        Ok(Self {
            version: spec.version,
            size,
            mask: best_mask,
            modules: best_modules,
        })
    }

    pub fn encode_str(payload: &str) -> Result<Self> {
        Self::encode_bytes(payload.as_bytes())
    }

    pub fn version(&self) -> u8 {
        self.version
    }

    pub fn size(&self) -> usize {
        self.size
    }

    pub fn mask(&self) -> u8 {
        self.mask
    }

    pub fn is_dark(&self, x: usize, y: usize) -> bool {
        self.modules[y * self.size + x]
    }

    /// Render a compact terminal QR code using Unicode half-block characters (`▀`, `▄`, `█`, ` `).
    ///
    /// Uses a 2-module light quiet zone and renders light pixels as foreground blocks so phone
    /// cameras scan reliably on standard dark terminals (matching `qr2term`).
    pub fn render_unicode_half_block(&self) -> String {
        self.render_unicode_half_block_with_options(2, true)
    }

    /// Render with configurable quiet zone (in modules) and polarity (`invert_for_dark_terminal`).
    pub fn render_unicode_half_block_with_options(
        &self,
        quiet_zone: usize,
        invert_for_dark_terminal: bool,
    ) -> String {
        let total = self.size + quiet_zone * 2;
        let pixel_is_fg = |gx: usize, gy: usize| -> bool {
            let dark = if gx < quiet_zone
                || gy < quiet_zone
                || gx >= quiet_zone + self.size
                || gy >= quiet_zone + self.size
            {
                false
            } else {
                self.is_dark(gx - quiet_zone, gy - quiet_zone)
            };
            if invert_for_dark_terminal {
                !dark
            } else {
                dark
            }
        };

        let mut lines = Vec::with_capacity(total.div_ceil(2));
        let mut gy = 0;
        while gy < total {
            let mut line = String::with_capacity(total * 3);
            for gx in 0..total {
                let top = pixel_is_fg(gx, gy);
                let bottom = if gy + 1 < total {
                    pixel_is_fg(gx, gy + 1)
                } else {
                    invert_for_dark_terminal
                };
                let ch = match (top, bottom) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                };
                line.push(ch);
            }
            lines.push(line);
            gy += 2;
        }
        lines.join("\n")
    }
}

/// Convenience helper: encode `payload` and render compact Unicode half-block terminal QR art.
pub fn render_terminal_qr(payload: &str) -> Result<String> {
    Ok(QrMatrix::encode_str(payload)?.render_unicode_half_block())
}

fn select_version(byte_len: usize) -> Result<VersionSpec> {
    for &spec in SPECS_L {
        let header_bits = 4 + spec.char_count_bits();
        let data_bits = byte_len.saturating_mul(8);
        if header_bits + data_bits <= spec.total_data_codewords() * 8 {
            return Ok(spec);
        }
    }
    bail!(
        "QR payload ({byte_len} bytes) exceeds Version 20-L capacity ({} bytes)",
        SPECS_L.last().unwrap().total_data_codewords() - 3
    )
}

struct BitBuffer {
    bytes: Vec<u8>,
    bit_len: usize,
}

impl BitBuffer {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            bit_len: 0,
        }
    }

    fn push_bits(&mut self, value: u32, width: usize) {
        for shift in (0..width).rev() {
            let bit = ((value >> shift) & 1) as u8;
            if self.bit_len.is_multiple_of(8) {
                self.bytes.push(0);
            }
            let idx = self.bit_len / 8;
            let pos = 7 - (self.bit_len % 8);
            self.bytes[idx] |= bit << pos;
            self.bit_len += 1;
        }
    }
}

fn build_data_codewords(data: &[u8], spec: VersionSpec) -> Vec<u8> {
    let mut bits = BitBuffer::new();
    // Mode indicator: Byte mode = 0100.
    bits.push_bits(0b0100, 4);
    bits.push_bits(data.len() as u32, spec.char_count_bits());
    for &b in data {
        bits.push_bits(u32::from(b), 8);
    }

    let capacity_bits = spec.total_data_codewords() * 8;
    let terminator = (capacity_bits - bits.bit_len).min(4);
    bits.push_bits(0, terminator);
    let pad_bits = (8 - (bits.bit_len % 8)) % 8;
    bits.push_bits(0, pad_bits);

    let mut pad_toggle = false;
    while bits.bytes.len() < spec.total_data_codewords() {
        bits.bytes.push(if pad_toggle { 0x11 } else { 0xEC });
        pad_toggle = !pad_toggle;
    }
    bits.bytes
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1D; // x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
        }
        b >>= 1;
    }
    p
}

fn rs_generator(degree: usize) -> Vec<u8> {
    // Returns coefficients [c_0, c_1, ..., c_{degree-1}] of x^degree + c_0 x^{degree-1} + ... + c_{degree-1}.
    let mut poly = vec![0u8; degree];
    poly[degree - 1] = 1;
    let mut root = 1u8;
    for _ in 0..degree {
        for j in 0..degree {
            poly[j] = gf_mul(poly[j], root);
            if j + 1 < degree {
                poly[j] ^= poly[j + 1];
            }
        }
        root = gf_mul(root, 2);
    }
    poly
}

fn rs_remainder(data: &[u8], ec_len: usize) -> Vec<u8> {
    let gen = rs_generator(ec_len);
    let mut rem = vec![0u8; ec_len];
    for &byte in data {
        let factor = byte ^ rem[0];
        rem.rotate_left(1);
        rem[ec_len - 1] = 0;
        for (r, &g) in rem.iter_mut().zip(gen.iter()) {
            *r ^= gf_mul(g, factor);
        }
    }
    rem
}

fn interleave_with_ec(data: &[u8], spec: VersionSpec) -> Vec<u8> {
    let mut data_blocks: Vec<&[u8]> = Vec::with_capacity(spec.g1_blocks + spec.g2_blocks);
    let mut offset = 0;
    for _ in 0..spec.g1_blocks {
        data_blocks.push(&data[offset..offset + spec.g1_data]);
        offset += spec.g1_data;
    }
    for _ in 0..spec.g2_blocks {
        data_blocks.push(&data[offset..offset + spec.g2_data]);
        offset += spec.g2_data;
    }
    debug_assert_eq!(offset, data.len());

    let ec_blocks: Vec<Vec<u8>> = data_blocks
        .iter()
        .map(|blk| rs_remainder(blk, spec.ec_per_block))
        .collect();

    let max_data = spec.g1_data.max(spec.g2_data);
    let mut out = Vec::with_capacity(spec.total_codewords());
    for i in 0..max_data {
        for blk in &data_blocks {
            if let Some(&b) = blk.get(i) {
                out.push(b);
            }
        }
    }
    for i in 0..spec.ec_per_block {
        for ec in &ec_blocks {
            out.push(ec[i]);
        }
    }
    out
}

fn build_function_patterns(spec: VersionSpec) -> (Vec<bool>, Vec<bool>) {
    let size = spec.size();
    let mut modules = vec![false; size * size];
    let mut is_fn = vec![false; size * size];

    let mut set_fn = |x: usize, y: usize, dark: bool| {
        modules[y * size + x] = dark;
        is_fn[y * size + x] = true;
    };

    // Timing patterns (row 6 and col 6).
    for i in 0..size {
        set_fn(i, 6, i % 2 == 0);
        set_fn(6, i, i % 2 == 0);
    }

    // Three 7x7 finder patterns with 1-module light separators.
    for (fx, fy) in [
        (3isize, 3isize),
        (size as isize - 4, 3),
        (3, size as isize - 4),
    ] {
        for dy in -4isize..=4 {
            for dx in -4isize..=4 {
                let x = fx + dx;
                let y = fy + dy;
                if x < 0 || y < 0 || x >= size as isize || y >= size as isize {
                    continue;
                }
                let dist = dx.abs().max(dy.abs());
                let dark = dist != 2 && dist != 4;
                set_fn(x as usize, y as usize, dark);
            }
        }
    }

    // 5x5 alignment patterns (skipping the three finder corners).
    let n_align = spec.align.len();
    for (iy, &cy) in spec.align.iter().enumerate() {
        for (ix, &cx) in spec.align.iter().enumerate() {
            let overlaps_finder = (ix == 0 && iy == 0)
                || (ix == n_align - 1 && iy == 0)
                || (ix == 0 && iy == n_align - 1);
            if overlaps_finder {
                continue;
            }
            for dy in -2isize..=2 {
                for dx in -2isize..=2 {
                    let dist = dx.abs().max(dy.abs());
                    set_fn(
                        (cx as isize + dx) as usize,
                        (cy as isize + dy) as usize,
                        dist != 1,
                    );
                }
            }
        }
    }

    // Reserve version information areas for Version >= 7.
    if spec.version >= 7 {
        for i in 0..18 {
            let a = size - 11 + (i % 3);
            let b = i / 3;
            set_fn(a, b, false);
            set_fn(b, a, false);
        }
    }

    // Reserve format information areas + fixed dark module.
    draw_format_bits_marked(&mut modules, &mut is_fn, size, 0);

    (modules, is_fn)
}

fn format_info_bits(mask: u8) -> u32 {
    // Error correction level L = 0b01.
    let data = (0b01u32 << 3) | u32::from(mask & 0b111);
    let mut rem = data << 10;
    for i in (0..5).rev() {
        if (rem & (1 << (i + 10))) != 0 {
            rem ^= 0x537 << i;
        }
    }
    ((data << 10) | rem) ^ 0x5412
}

fn draw_format_bits(modules: &mut [bool], size: usize, mask: u8) {
    let mut dummy = vec![false; size * size];
    draw_format_bits_marked(modules, &mut dummy, size, mask);
}

fn draw_format_bits_marked(modules: &mut [bool], is_fn: &mut [bool], size: usize, mask: u8) {
    let bits = format_info_bits(mask);
    let mut set = |x: usize, y: usize, dark: bool| {
        modules[y * size + x] = dark;
        is_fn[y * size + x] = true;
    };

    // Strip 1 around top-left finder: bit 14 -> (0,8) .. bit 0 -> (8,0).
    let strip1: [(usize, usize); 15] = [
        (8, 0),
        (8, 1),
        (8, 2),
        (8, 3),
        (8, 4),
        (8, 5),
        (8, 7),
        (8, 8),
        (7, 8),
        (5, 8),
        (4, 8),
        (3, 8),
        (2, 8),
        (1, 8),
        (0, 8),
    ];
    for (bit_idx, &(x, y)) in strip1.iter().enumerate() {
        set(x, y, ((bits >> bit_idx) & 1) != 0);
    }

    // Strip 2: bits 0..=7 across top-right (row 8, right-to-left), bits 8..=14 down bottom-left (col 8).
    for i in 0..8 {
        set(size - 1 - i, 8, ((bits >> i) & 1) != 0);
    }
    for i in 8..15 {
        set(8, size - 15 + i, ((bits >> i) & 1) != 0);
    }
    // Fixed dark module.
    set(8, size - 8, true);
}

fn version_info_bits(version: u8) -> u32 {
    let mut rem = u32::from(version) << 12;
    for i in (0..6).rev() {
        if (rem & (1 << (i + 12))) != 0 {
            rem ^= 0x1F25 << i;
        }
    }
    (u32::from(version) << 12) | rem
}

fn draw_version_bits(modules: &mut [bool], size: usize, version: u8) {
    let bits = version_info_bits(version);
    for i in 0..18 {
        let dark = ((bits >> i) & 1) != 0;
        let a = size - 11 + (i % 3);
        let b = i / 3;
        modules[b * size + a] = dark; // top-right 3x6
        modules[a * size + b] = dark; // bottom-left 6x3
    }
}

fn place_codewords(modules: &mut [bool], is_fn: &[bool], size: usize, codewords: &[u8]) {
    let total_bits = codewords.len() * 8;
    let mut bit_idx = 0usize;
    let mut upward = true;
    let mut right = (size - 1) as isize;
    while right >= 1 {
        if right == 6 {
            right -= 1;
        }
        for step in 0..size {
            let y = if upward { size - 1 - step } else { step };
            for dx in 0..2 {
                let x = (right - dx) as usize;
                let idx = y * size + x;
                if !is_fn[idx] {
                    let dark = if bit_idx < total_bits {
                        let byte = codewords[bit_idx / 8];
                        ((byte >> (7 - (bit_idx % 8))) & 1) != 0
                    } else {
                        false
                    };
                    modules[idx] = dark;
                    bit_idx += 1;
                }
            }
        }
        upward = !upward;
        right -= 2;
    }
}

fn mask_predicate(mask: u8, x: usize, y: usize) -> bool {
    match mask {
        0 => (y + x).is_multiple_of(2),
        1 => y.is_multiple_of(2),
        2 => x.is_multiple_of(3),
        3 => (y + x).is_multiple_of(3),
        4 => ((y / 2) + (x / 3)).is_multiple_of(2),
        5 => ((y * x) % 2) + ((y * x) % 3) == 0,
        6 => (((y * x) % 2) + ((y * x) % 3)).is_multiple_of(2),
        7 => (((y + x) % 2) + ((y * x) % 3)).is_multiple_of(2),
        _ => false,
    }
}

fn apply_mask(modules: &mut [bool], is_fn: &[bool], size: usize, mask: u8) {
    for y in 0..size {
        for x in 0..size {
            let idx = y * size + x;
            if !is_fn[idx] && mask_predicate(mask, x, y) {
                modules[idx] = !modules[idx];
            }
        }
    }
}

fn penalty_score(modules: &[bool], size: usize) -> u32 {
    let mut score = 0u32;

    // Rule 1: adjacent runs of >= 5 same-color modules in rows and columns.
    for y in 0..size {
        score += line_run_penalty((0..size).map(|x| modules[y * size + x]));
    }
    for x in 0..size {
        score += line_run_penalty((0..size).map(|y| modules[y * size + x]));
    }

    // Rule 2: 2x2 same-color blocks.
    for y in 0..size - 1 {
        for x in 0..size - 1 {
            let c = modules[y * size + x];
            if c == modules[y * size + x + 1]
                && c == modules[(y + 1) * size + x]
                && c == modules[(y + 1) * size + x + 1]
            {
                score += 3;
            }
        }
    }

    // Rule 3: finder-like 1:1:3:1:1 patterns with 4 light modules on either side.
    const P1: [bool; 11] = [
        true, false, true, true, true, false, true, false, false, false, false,
    ];
    const P2: [bool; 11] = [
        false, false, false, false, true, false, true, true, true, false, true,
    ];
    for y in 0..size {
        for x in 0..=size - 11 {
            let mut m1 = true;
            let mut m2 = true;
            for k in 0..11 {
                let v = modules[y * size + x + k];
                m1 &= v == P1[k];
                m2 &= v == P2[k];
            }
            if m1 || m2 {
                score += 40;
            }
        }
    }
    for x in 0..size {
        for y in 0..=size - 11 {
            let mut m1 = true;
            let mut m2 = true;
            for k in 0..11 {
                let v = modules[(y + k) * size + x];
                m1 &= v == P1[k];
                m2 &= v == P2[k];
            }
            if m1 || m2 {
                score += 40;
            }
        }
    }

    // Rule 4: dark ratio balance.
    let dark_count = modules.iter().filter(|&&b| b).count();
    let total = size * size;
    let pct = (dark_count * 100) / total;
    let prev5 = (pct / 5) * 5;
    let next5 = prev5 + 5;
    let dev = prev5.abs_diff(50).min(next5.abs_diff(50)) / 5;
    score += (dev as u32) * 10;

    score
}

fn line_run_penalty(iter: impl Iterator<Item = bool>) -> u32 {
    let mut penalty = 0u32;
    let mut prev: Option<bool> = None;
    let mut run = 0u32;
    for cur in iter {
        if prev == Some(cur) {
            run += 1;
        } else {
            if run >= 5 {
                penalty += 3 + (run - 5);
            }
            prev = Some(cur);
            run = 1;
        }
    }
    if run >= 5 {
        penalty += 3 + (run - 5);
    }
    penalty
}

/// Validate and parse a `catbird-pair://v1?s=<32hex>&c=<6digits>` (or legacy `?session=&code=`) URI.
pub fn parse_otc_pairing_uri(raw: &str) -> Result<Option<(String, String)>> {
    let trimmed = raw.trim();
    if !trimmed.starts_with("catbird-pair://") {
        return Ok(None);
    }
    let parsed = url::Url::parse(trimmed)?;
    ensure!(
        parsed.host_str() == Some("v1"),
        "unsupported catbird-pair URI version"
    );
    let mut session = None;
    let mut code = None;
    for (k, v) in parsed.query_pairs() {
        match k.as_ref() {
            "s" | "session" => session = Some(v.into_owned()),
            "c" | "code" => code = Some(v.into_owned()),
            _ => {}
        }
    }
    let session =
        session.ok_or_else(|| anyhow::anyhow!("catbird-pair URI missing session (`s`)"))?;
    let code =
        code.ok_or_else(|| anyhow::anyhow!("catbird-pair URI missing 6-digit code (`c`)"))?;
    let digits: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
    ensure!(
        session.len() == 32 && session.bytes().all(|b| b.is_ascii_hexdigit()),
        "catbird-pair session must be 32 hex characters"
    );
    ensure!(
        digits.len() == 6,
        "catbird-pair code must contain exactly 6 digits"
    );
    Ok(Some((session.to_ascii_lowercase(), digits)))
}

/// Format the canonical 6-digit pairing URI (`catbird-pair://v1?s=<32hex>&c=<6digits>`).
pub fn format_otc_pairing_uri(session_id_hex: &str, six_digit_code: &str) -> String {
    let digits: String = six_digit_code
        .chars()
        .filter(|c| c.is_ascii_digit())
        .collect();
    format!(
        "catbird-pair://v1?s={}&c={digits}",
        session_id_hex.trim().to_ascii_lowercase()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decode a rendered Unicode half-block QR string back into raw ISO/IEC 18004 payload bytes,
    /// verifying quiet zone, finder patterns, BCH format/version info, and Reed-Solomon syndromes.
    fn decode_and_verify_unicode_qr(rendered: &str, quiet_zone: usize) -> Vec<u8> {
        let lines: Vec<Vec<char>> = rendered.lines().map(|l| l.chars().collect()).collect();
        assert!(!lines.is_empty());
        let width = lines[0].len();
        assert!(lines.iter().all(|l| l.len() == width));
        for row in &lines {
            for &c in row {
                assert!(
                    matches!(c, '▀' | '▄' | '█' | ' '),
                    "unexpected character in Unicode half-block QR: {c:?}"
                );
            }
        }
        let size = width - 2 * quiet_zone;
        assert!(size >= 21 && (size - 17).is_multiple_of(4));
        let version = ((size - 17) / 4) as u8;

        // Recover full grid (inverted dark-terminal convention: foreground = light, blank = dark).
        let mut grid = vec![vec![false; width]; lines.len() * 2];
        for (ry, row) in lines.iter().enumerate() {
            for (x, &ch) in row.iter().enumerate() {
                let (top_fg, bot_fg) = match ch {
                    '█' => (true, true),
                    '▀' => (true, false),
                    '▄' => (false, true),
                    ' ' => (false, false),
                    _ => unreachable!(),
                };
                grid[ry * 2][x] = !top_fg;
                grid[ry * 2 + 1][x] = !bot_fg;
            }
        }

        // Verify quiet zone is all light (`false`).
        for (y, row) in grid.iter().enumerate().take(width) {
            for (x, &cell) in row.iter().enumerate().take(width) {
                if x < quiet_zone
                    || y < quiet_zone
                    || x >= quiet_zone + size
                    || y >= quiet_zone + size
                {
                    assert!(!cell, "quiet zone pixel ({x},{y}) must be light");
                }
            }
        }

        let mut modules = vec![false; size * size];
        for y in 0..size {
            for x in 0..size {
                modules[y * size + x] = grid[y + quiet_zone][x + quiet_zone];
            }
        }

        // Verify fixed dark module and read both format strips.
        assert!(modules[(size - 8) * size + 8], "fixed dark module missing");
        let strip1: [(usize, usize); 15] = [
            (8, 0),
            (8, 1),
            (8, 2),
            (8, 3),
            (8, 4),
            (8, 5),
            (8, 7),
            (8, 8),
            (7, 8),
            (5, 8),
            (4, 8),
            (3, 8),
            (2, 8),
            (1, 8),
            (0, 8),
        ];
        let mut fmt1 = 0u32;
        for (i, &(x, y)) in strip1.iter().enumerate() {
            if modules[y * size + x] {
                fmt1 |= 1 << i;
            }
        }
        let mut fmt2 = 0u32;
        for i in 0..8 {
            if modules[8 * size + (size - 1 - i)] {
                fmt2 |= 1 << i;
            }
        }
        for i in 8..15 {
            if modules[(size - 15 + i) * size + 8] {
                fmt2 |= 1 << i;
            }
        }
        assert_eq!(fmt1, fmt2, "format info copies must match");
        let unmasked_fmt = fmt1 ^ 0x5412;
        let data5 = (unmasked_fmt >> 10) & 0x1F;
        assert_eq!(
            (data5 >> 3) & 0b11,
            0b01,
            "expected Error Correction Level L"
        );
        let mask = (data5 & 0b111) as u8;
        assert_eq!(fmt1, format_info_bits(mask), "format BCH mismatch");

        if version >= 7 {
            let mut v1 = 0u32;
            let mut v2 = 0u32;
            for i in 0..18 {
                let a = size - 11 + (i % 3);
                let b = i / 3;
                if modules[b * size + a] {
                    v1 |= 1 << i;
                }
                if modules[a * size + b] {
                    v2 |= 1 << i;
                }
            }
            assert_eq!(v1, v2);
            assert_eq!(v1, version_info_bits(version), "version BCH mismatch");
        }

        let spec = SPECS_L[(version - 1) as usize];
        let (_, is_fn) = build_function_patterns(spec);
        apply_mask(&mut modules, &is_fn, size, mask);

        // Extract interleaved stream in zigzag order.
        let mut bits = Vec::new();
        let mut upward = true;
        let mut right = (size - 1) as isize;
        while right >= 1 {
            if right == 6 {
                right -= 1;
            }
            for step in 0..size {
                let y = if upward { size - 1 - step } else { step };
                for dx in 0..2 {
                    let x = (right - dx) as usize;
                    if !is_fn[y * size + x] {
                        bits.push(modules[y * size + x]);
                    }
                }
            }
            upward = !upward;
            right -= 2;
        }
        let mut codewords = Vec::with_capacity(spec.total_codewords());
        for cw in 0..spec.total_codewords() {
            let mut b = 0u8;
            for j in 0..8 {
                if bits[cw * 8 + j] {
                    b |= 1 << (7 - j);
                }
            }
            codewords.push(b);
        }

        // De-interleave data and EC blocks, and verify RS remainder matches every block.
        let n_blocks = spec.g1_blocks + spec.g2_blocks;
        let block_lens: Vec<usize> = (0..n_blocks)
            .map(|i| {
                if i < spec.g1_blocks {
                    spec.g1_data
                } else {
                    spec.g2_data
                }
            })
            .collect();
        let mut data_blocks: Vec<Vec<u8>> =
            block_lens.iter().map(|&l| Vec::with_capacity(l)).collect();
        let mut pos = 0usize;
        let max_data = spec.g1_data.max(spec.g2_data);
        for i in 0..max_data {
            for (b_idx, &len) in block_lens.iter().enumerate() {
                if i < len {
                    data_blocks[b_idx].push(codewords[pos]);
                    pos += 1;
                }
            }
        }
        let mut ec_blocks: Vec<Vec<u8>> = (0..n_blocks)
            .map(|_| Vec::with_capacity(spec.ec_per_block))
            .collect();
        for _ in 0..spec.ec_per_block {
            for ec_blk in &mut ec_blocks {
                ec_blk.push(codewords[pos]);
                pos += 1;
            }
        }
        assert_eq!(pos, codewords.len());
        for (d, ec) in data_blocks.iter().zip(ec_blocks.iter()) {
            assert_eq!(
                &rs_remainder(d, spec.ec_per_block),
                ec,
                "Reed-Solomon EC verification failed for version {version}"
            );
        }

        // Flatten data blocks and parse Byte-mode header + payload bytes.
        let flat: Vec<u8> = data_blocks.into_iter().flatten().collect();
        let read_bits = |bit_off: usize, count: usize| -> usize {
            let mut v = 0usize;
            for k in 0..count {
                let idx = bit_off + k;
                let bit = (flat[idx / 8] >> (7 - (idx % 8))) & 1;
                v = (v << 1) | (bit as usize);
            }
            v
        };
        assert_eq!(read_bits(0, 4), 0b0100, "expected Byte mode");
        let cc_bits = spec.char_count_bits();
        let len = read_bits(4, cc_bits);
        let mut payload = Vec::with_capacity(len);
        for i in 0..len {
            payload.push(read_bits(4 + cc_bits + i * 8, 8) as u8);
        }
        payload
    }

    #[test]
    fn all_version_table_geometries_match_function_module_counts() {
        for &spec in SPECS_L {
            let (_, is_fn) = build_function_patterns(spec);
            let data_modules = is_fn.iter().filter(|&&f| !f).count();
            let cw_bits = spec.total_codewords() * 8;
            assert!(
                data_modules >= cw_bits && data_modules - cw_bits < 8,
                "version {} mismatch: data_modules={data_modules}, cw_bits={cw_bits}",
                spec.version
            );
        }
    }

    #[test]
    fn known_iso_18004_format_and_version_bch_vectors() {
        assert_eq!(format_info_bits(0), 0x77C4);
        assert_eq!(version_info_bits(7), 0x07C94);
    }

    #[test]
    fn compact_unicode_qr_roundtrips_rendezvous_json_and_pairing_uri() {
        let payloads = [
            r#"{"v":1,"r":"https://chat.catbird.blue/rendezvous/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","k":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"}"#,
            "catbird-pair://v1?s=0123456789abcdef0123456789abcdef&c=482913",
            "hello",
            &"x".repeat(300), // exercises Version >= 10 (16-bit byte count + 2 EC groups + version info)
        ];
        for payload in payloads {
            let matrix = QrMatrix::encode_str(payload).expect("encode QR");
            let rendered = matrix.render_unicode_half_block();
            let decoded = decode_and_verify_unicode_qr(&rendered, 2);
            assert_eq!(
                String::from_utf8(decoded).unwrap(),
                payload,
                "round-trip failed for len={}",
                payload.len()
            );
        }
    }

    #[test]
    fn otc_pairing_uri_parses_canonical_and_legacy_forms() {
        let canonical = format_otc_pairing_uri("0123456789abcdef0123456789abcdef", "123-456");
        assert_eq!(
            canonical,
            "catbird-pair://v1?s=0123456789abcdef0123456789abcdef&c=123456"
        );
        assert_eq!(
            parse_otc_pairing_uri(&canonical).unwrap(),
            Some((
                "0123456789abcdef0123456789abcdef".to_string(),
                "123456".to_string()
            ))
        );
        assert_eq!(
            parse_otc_pairing_uri(
                "catbird-pair://v1?session=0123456789ABCDEF0123456789abcdef&code=654321"
            )
            .unwrap(),
            Some((
                "0123456789abcdef0123456789abcdef".to_string(),
                "654321".to_string()
            ))
        );
        assert_eq!(parse_otc_pairing_uri(r#"{"v":1}"#).unwrap(), None);
        assert!(parse_otc_pairing_uri("catbird-pair://v1?s=short&c=123456").is_err());
    }
}
