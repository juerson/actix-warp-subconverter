//! 注册用密钥生成（不引入额外密码学依赖）。
//!
//! - WireGuard：X25519（RFC 7748）标量乘法，生成 32 字节私钥与公钥；
//! - MASQUE：NIST P-256（secp256r1）密钥对，输出与 Python `cryptography` 一致的
//!   SEC1/传统 EC 私钥 DER（base64 后写入 private_key）与 SubjectPublicKeyInfo
//!   DER（base64 后写入 public_key）。
//!
//! 这里只做“生成密钥对”这一件事，不涉及签名/验签；模运算使用 4×64 位大整数
//! 的通用实现，一次性注册场景下性能足够。

use rand::RngExt;

// ================= 通用 256 位大整数 =================

/// 小端 4×64 位无符号整数。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct U256([u64; 4]);

impl U256 {
    const ZERO: Self = Self([0; 4]);

    const fn from_u64(v: u64) -> Self {
        Self([v, 0, 0, 0])
    }

    fn from_be_bytes(bytes: &[u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let start = 24 - i * 8;
            *limb = u64::from_be_bytes(bytes[start..start + 8].try_into().unwrap());
        }
        Self(limbs)
    }

    fn to_be_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            let start = 24 - i * 8;
            out[start..start + 8].copy_from_slice(&self.0[i].to_be_bytes());
        }
        out
    }

    fn from_le_bytes(bytes: &[u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for (i, limb) in limbs.iter_mut().enumerate() {
            *limb = u64::from_le_bytes(bytes[i * 8..i * 8 + 8].try_into().unwrap());
        }
        Self(limbs)
    }

    fn to_le_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..i * 8 + 8].copy_from_slice(&self.0[i].to_le_bytes());
        }
        out
    }

    fn is_zero(self) -> bool {
        self.0 == [0; 4]
    }

    fn bit(self, index: usize) -> bool {
        (self.0[index / 64] >> (index % 64)) & 1 == 1
    }

    fn add(self, other: Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut carry = 0u128;
        for i in 0..4 {
            let sum = self.0[i] as u128 + other.0[i] as u128 + carry;
            out[i] = sum as u64;
            carry = sum >> 64;
        }
        (Self(out), carry != 0)
    }

    fn sub(self, other: Self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut borrow = 0i128;
        for i in 0..4 {
            let diff = self.0[i] as i128 - other.0[i] as i128 - borrow;
            if diff < 0 {
                out[i] = (diff + (1i128 << 64)) as u64;
                borrow = 1;
            } else {
                out[i] = diff as u64;
                borrow = 0;
            }
        }
        (Self(out), borrow != 0)
    }

    fn shl1(self) -> (Self, bool) {
        let mut out = [0u64; 4];
        let mut carry = 0u64;
        for i in 0..4 {
            out[i] = (self.0[i] << 1) | carry;
            carry = self.0[i] >> 63;
        }
        (Self(out), carry != 0)
    }

    fn mul_wide(self, other: Self) -> [u64; 8] {
        let mut out = [0u64; 8];
        for i in 0..4 {
            let mut carry = 0u128;
            for j in 0..4 {
                let sum = out[i + j] as u128 + (self.0[i] as u128) * (other.0[j] as u128) + carry;
                out[i + j] = sum as u64;
                carry = sum >> 64;
            }
            let mut k = i + 4;
            while carry != 0 {
                let sum = out[k] as u128 + carry;
                out[k] = sum as u64;
                carry = sum >> 64;
                k += 1;
            }
        }
        out
    }
}

impl PartialOrd for U256 {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for U256 {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        for i in (0..4).rev() {
            match self.0[i].cmp(&other.0[i]) {
                std::cmp::Ordering::Equal => continue,
                order => return order,
            }
        }
        std::cmp::Ordering::Equal
    }
}

/// 512 位被除数对 256 位模数的按位长除法（一次性注册场景足够快）。
fn mod_reduce(wide: &[u64; 8], modulus: &U256) -> U256 {
    let mut rem = U256::ZERO;
    for i in (0..512).rev() {
        let bit = (wide[i / 64] >> (i % 64)) & 1;
        let (shifted, carry) = rem.shl1();
        rem = shifted;
        rem.0[0] |= bit;
        if carry || rem >= *modulus {
            rem = rem.sub(*modulus).0;
        }
    }
    rem
}

fn mod_add(a: U256, b: U256, m: &U256) -> U256 {
    let (sum, carry) = a.add(b);
    if carry || sum >= *m {
        sum.sub(*m).0
    } else {
        sum
    }
}

fn mod_sub(a: U256, b: U256, m: &U256) -> U256 {
    if a >= b {
        a.sub(b).0
    } else {
        m.sub(b.sub(a).0).0
    }
}

fn mod_mul(a: U256, b: U256, m: &U256) -> U256 {
    mod_reduce(&a.mul_wide(b), m)
}

fn mod_pow(base: U256, exp: U256, m: &U256) -> U256 {
    let mut result = U256::from_u64(1);
    let mut factor = base;
    for i in 0..256 {
        if exp.bit(i) {
            result = mod_mul(result, factor, m);
        }
        factor = mod_mul(factor, factor, m);
    }
    result
}

fn mod_inv(a: U256, m: &U256) -> U256 {
    let (exp, _) = m.sub(U256::from_u64(2));
    mod_pow(a, exp, m)
}

// ================= X25519 =================

const X25519_P: U256 = U256([
    0xFFFF_FFFF_FFFF_FFED,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_FFFF_FFFF,
    0x7FFF_FFFF_FFFF_FFFF,
]);

fn x25519(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    // RFC 7748 decodeScalar25519
    let mut k = *scalar;
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;

    // RFC 7748 decodeUCoordinate：忽略最高位
    let mut u_bytes = *u;
    u_bytes[31] &= 127;
    let x1 = U256::from_le_bytes(&u_bytes);

    let mut x2 = U256::from_u64(1);
    let mut z2 = U256::ZERO;
    let mut x3 = x1;
    let mut z3 = U256::from_u64(1);
    let mut swap = 0u8;

    for t in (0..255).rev() {
        let kt = (k[t / 8] >> (t % 8)) & 1;
        swap ^= kt;
        if swap == 1 {
            std::mem::swap(&mut x2, &mut x3);
            std::mem::swap(&mut z2, &mut z3);
        }
        swap = kt;

        let a = mod_add(x2, z2, &X25519_P);
        let aa = mod_mul(a, a, &X25519_P);
        let b = mod_sub(x2, z2, &X25519_P);
        let bb = mod_mul(b, b, &X25519_P);
        let e = mod_sub(aa, bb, &X25519_P);
        let c = mod_add(x3, z3, &X25519_P);
        let d = mod_sub(x3, z3, &X25519_P);
        let da = mod_mul(d, a, &X25519_P);
        let cb = mod_mul(c, b, &X25519_P);
        let da_plus_cb = mod_add(da, cb, &X25519_P);
        let da_minus_cb = mod_sub(da, cb, &X25519_P);
        x3 = mod_mul(da_plus_cb, da_plus_cb, &X25519_P);
        z3 = mod_mul(x1, mod_mul(da_minus_cb, da_minus_cb, &X25519_P), &X25519_P);
        x2 = mod_mul(aa, bb, &X25519_P);
        let e121665 = mod_mul(e, U256::from_u64(121665), &X25519_P);
        z2 = mod_mul(e, mod_add(aa, e121665, &X25519_P), &X25519_P);
    }

    if swap == 1 {
        std::mem::swap(&mut x2, &mut x3);
        std::mem::swap(&mut z2, &mut z3);
    }

    let zinv = mod_inv(z2, &X25519_P);
    mod_mul(x2, zinv, &X25519_P).to_le_bytes()
}

/// 生成 WireGuard 密钥对：返回（私钥原始 32 字节，公钥原始 32 字节）。
pub fn generate_x25519() -> ([u8; 32], [u8; 32]) {
    let mut rng = rand::rng();
    let mut private_key: [u8; 32] = rng.random();
    private_key[0] &= 248;
    private_key[31] &= 127;
    private_key[31] |= 64;

    let mut basepoint = [0u8; 32];
    basepoint[0] = 9;
    let public_key = x25519(&private_key, &basepoint);
    (private_key, public_key)
}

// ================= P-256 =================

const P256_P: U256 = U256([
    0xFFFF_FFFF_FFFF_FFFF,
    0x0000_0000_FFFF_FFFF,
    0x0000_0000_0000_0000,
    0xFFFF_FFFF_0000_0001,
]);

const P256_N: U256 = U256([
    0xF3B9_CAC2_FC63_2551,
    0xBCE6_FAAD_A717_9E84,
    0xFFFF_FFFF_FFFF_FFFF,
    0xFFFF_FFFF_0000_0000,
]);

const P256_GX: U256 = U256([
    0xF4A1_3945_D898_C296,
    0x7703_7D81_2DEB_33A0,
    0xF8BC_E6E5_63A4_40F2,
    0x6B17_D1F2_E12C_4247,
]);

const P256_GY: U256 = U256([
    0xCBB6_4068_37BF_51F5,
    0x2BCE_3357_6B31_5ECE,
    0x8EE7_EB4A_7C0F_9E16,
    0x4FE3_42E2_FE1A_7F9B,
]);

const P256_B: U256 = U256([
    0x3BCE_3C3E_27D2_604B,
    0x651D_06B0_CC53_B0F6,
    0xB3EB_BD55_7698_86BC,
    0x5AC6_35D8_AA3A_93E7,
]);

const P256_G: Point = Point {
    x: P256_GX,
    y: P256_GY,
    z: U256::from_u64(1),
};

#[derive(Clone, Copy)]
struct Point {
    x: U256,
    y: U256,
    z: U256,
}

const INFINITY: Point = Point {
    x: U256::ZERO,
    y: U256::from_u64(1),
    z: U256::ZERO,
};

fn p256_double(p: &Point) -> Point {
    if p.z.is_zero() || p.y.is_zero() {
        return INFINITY;
    }

    let delta = mod_mul(p.z, p.z, &P256_P);
    let gamma = mod_mul(p.y, p.y, &P256_P);
    let beta = mod_mul(p.x, gamma, &P256_P);
    let x_minus_delta = mod_sub(p.x, delta, &P256_P);
    let x_plus_delta = mod_add(p.x, delta, &P256_P);
    let alpha = mod_mul(
        U256::from_u64(3),
        mod_mul(x_minus_delta, x_plus_delta, &P256_P),
        &P256_P,
    );

    let x3 = mod_sub(
        mod_mul(alpha, alpha, &P256_P),
        mod_mul(U256::from_u64(8), beta, &P256_P),
        &P256_P,
    );
    let y_plus_z = mod_add(p.y, p.z, &P256_P);
    let z3 = mod_sub(
        mod_sub(mod_mul(y_plus_z, y_plus_z, &P256_P), gamma, &P256_P),
        delta,
        &P256_P,
    );
    let four_beta = mod_mul(U256::from_u64(4), beta, &P256_P);
    let y3 = mod_sub(
        mod_mul(alpha, mod_sub(four_beta, x3, &P256_P), &P256_P),
        mod_mul(U256::from_u64(8), mod_mul(gamma, gamma, &P256_P), &P256_P),
        &P256_P,
    );

    Point {
        x: x3,
        y: y3,
        z: z3,
    }
}

fn p256_add(p1: &Point, p2: &Point) -> Point {
    if p1.z.is_zero() {
        return *p2;
    }
    if p2.z.is_zero() {
        return *p1;
    }

    let z1z1 = mod_mul(p1.z, p1.z, &P256_P);
    let z2z2 = mod_mul(p2.z, p2.z, &P256_P);
    let u1 = mod_mul(p1.x, z2z2, &P256_P);
    let u2 = mod_mul(p2.x, z1z1, &P256_P);
    let s1 = mod_mul(p1.y, mod_mul(p2.z, z2z2, &P256_P), &P256_P);
    let s2 = mod_mul(p2.y, mod_mul(p1.z, z1z1, &P256_P), &P256_P);
    let h = mod_sub(u2, u1, &P256_P);

    if h.is_zero() {
        if s1 == s2 {
            return p256_double(p1);
        }
        return INFINITY;
    }

    let two_h = mod_add(h, h, &P256_P);
    let i = mod_mul(two_h, two_h, &P256_P);
    let j = mod_mul(h, i, &P256_P);
    let two_s_diff = mod_add(mod_sub(s2, s1, &P256_P), mod_sub(s2, s1, &P256_P), &P256_P);
    let v = mod_mul(u1, i, &P256_P);
    let x3 = mod_sub(
        mod_sub(mod_mul(two_s_diff, two_s_diff, &P256_P), j, &P256_P),
        mod_add(v, v, &P256_P),
        &P256_P,
    );
    let y3 = mod_sub(
        mod_mul(two_s_diff, mod_sub(v, x3, &P256_P), &P256_P),
        mod_mul(U256::from_u64(2), mod_mul(s1, j, &P256_P), &P256_P),
        &P256_P,
    );
    let z_sum = mod_add(p1.z, p2.z, &P256_P);
    let z3 = mod_mul(
        mod_sub(
            mod_sub(mod_mul(z_sum, z_sum, &P256_P), z1z1, &P256_P),
            z2z2,
            &P256_P,
        ),
        h,
        &P256_P,
    );

    Point {
        x: x3,
        y: y3,
        z: z3,
    }
}

fn p256_mul_g(scalar: &U256) -> Point {
    let mut result = INFINITY;
    for i in (0..256).rev() {
        result = p256_double(&result);
        if scalar.bit(i) {
            result = p256_add(&result, &P256_G);
        }
    }
    result
}

fn p256_to_affine(p: &Point) -> Option<(U256, U256)> {
    if p.z.is_zero() {
        return None;
    }
    let zinv = mod_inv(p.z, &P256_P);
    let zinv2 = mod_mul(zinv, zinv, &P256_P);
    let x = mod_mul(p.x, zinv2, &P256_P);
    let y = mod_mul(p.y, mod_mul(zinv2, zinv, &P256_P), &P256_P);
    Some((x, y))
}

fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.push(0x81);
        out.push(len as u8);
    } else if len < 0x10000 {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
}

/// SEC1/传统 EC 私钥 DER（Python `PrivateFormat.TraditionalOpenSSL`）。
fn sec1_der(scalar_be: &[u8; 32], public_uncompressed: &[u8; 65]) -> Vec<u8> {
    let mut body = Vec::with_capacity(128);
    body.extend_from_slice(&[0x02, 0x01, 0x01]); // version = 1
    body.extend_from_slice(&[0x04, 0x20]); // privateKey OCTET STRING (32)
    body.extend_from_slice(scalar_be);
    // [0] parameters: prime256v1
    body.extend_from_slice(&[
        0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    ]);
    // [1] publicKey BIT STRING
    body.extend_from_slice(&[0xa1, 0x44, 0x03, 0x42, 0x00]);
    body.extend_from_slice(public_uncompressed);

    let mut out = vec![0x30];
    der_len(body.len(), &mut out);
    out.extend_from_slice(&body);
    out
}

/// SubjectPublicKeyInfo DER（与 Python `PublicFormat.SubjectPublicKeyInfo` 一致）。
fn spki_der(public_uncompressed: &[u8; 65]) -> Vec<u8> {
    let mut body = Vec::with_capacity(96);
    // AlgorithmIdentifier: id-ecPublicKey + prime256v1
    body.extend_from_slice(&[
        0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    ]);
    body.extend_from_slice(&[0x03, 0x42, 0x00]);
    body.extend_from_slice(public_uncompressed);

    let mut out = vec![0x30];
    der_len(body.len(), &mut out);
    out.extend_from_slice(&body);
    out
}

/// 生成 MASQUE 用的 P-256 密钥对：返回（SEC1 私钥 DER，SPKI 公钥 DER）。
pub fn generate_p256() -> (Vec<u8>, Vec<u8>) {
    let mut rng = rand::rng();
    loop {
        let scalar_be: [u8; 32] = rng.random();
        let scalar = U256::from_be_bytes(&scalar_be);
        if scalar.is_zero() || scalar >= P256_N {
            continue;
        }

        let Some((x, y)) = p256_to_affine(&p256_mul_g(&scalar)) else {
            continue;
        };

        // 冗余校验：确保生成的点确实在曲线上（y² = x³ - 3x + b）。
        let left = mod_mul(y, y, &P256_P);
        let x3 = mod_mul(mod_mul(x, x, &P256_P), x, &P256_P);
        let three_x = mod_mul(U256::from_u64(3), x, &P256_P);
        let right = mod_add(mod_sub(x3, three_x, &P256_P), P256_B, &P256_P);
        if left != right {
            continue;
        }

        let mut public_uncompressed = [0u8; 65];
        public_uncompressed[0] = 0x04;
        public_uncompressed[1..33].copy_from_slice(&x.to_be_bytes());
        public_uncompressed[33..].copy_from_slice(&y.to_be_bytes());

        return (
            sec1_der(&scalar_be, &public_uncompressed),
            spki_der(&public_uncompressed),
        );
    }
}

// ================= 随机辅助 =================

/// 生成 RFC 4122 v4 UUID 字符串（无需 uuid crate）。
pub fn random_uuid() -> String {
    let mut rng = rand::rng();
    let mut bytes: [u8; 16] = rng.random();
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

/// 等价 Python `secrets.token_hex(n)`。
pub fn random_hex(bytes: usize) -> String {
    let mut rng = rand::rng();
    let data: Vec<u8> = (0..bytes).map(|_| rng.random()).collect();
    data.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_bytes<const N: usize>(hex: &str) -> [u8; N] {
        let mut out = [0u8; N];
        for i in 0..N {
            out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    fn bytes_to_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn x25519_rfc7748_vector() {
        let scalar: [u8; 32] =
            hex_to_bytes("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
        let u: [u8; 32] =
            hex_to_bytes("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
        let out = x25519(&scalar, &u);
        assert_eq!(
            bytes_to_hex(&out),
            "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        );
    }

    #[test]
    fn x25519_basepoint_vector() {
        let scalar: [u8; 32] =
            hex_to_bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let mut base = [0u8; 32];
        base[0] = 9;
        let out = x25519(&scalar, &base);
        assert_eq!(
            bytes_to_hex(&out),
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        );
    }

    #[test]
    fn p256_known_points() {
        let cases = [
            (
                1u64,
                "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
                "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
            ),
            (
                2,
                "7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978",
                "07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1",
            ),
            (
                0x123456789abcdef,
                "3988322ab9f52c7f11d5d1aa92a2ac0b00275bcad8e934682257323fda672482",
                "855b7389f116c19c0014311c3d57dc02001e3a0ec8bd90c797732034aacd9918",
            ),
        ];

        for (scalar, expected_x, expected_y) in cases {
            let point = p256_mul_g(&U256::from_u64(scalar));
            let (x, y) = p256_to_affine(&point).unwrap();
            assert_eq!(bytes_to_hex(&x.to_be_bytes()), expected_x);
            assert_eq!(bytes_to_hex(&y.to_be_bytes()), expected_y);
        }
    }

    #[test]
    fn generated_keys_have_expected_lengths() {
        let (priv_raw, pub_raw) = generate_x25519();
        assert_eq!(priv_raw.len(), 32);
        assert_eq!(pub_raw.len(), 32);
        assert_ne!(priv_raw, [0u8; 32]);

        let (priv_der, pub_der) = generate_p256();
        assert_eq!(priv_der.len(), 121);
        assert_eq!(pub_der.len(), 91);
        assert_eq!(priv_der[0], 0x30);
        assert_eq!(pub_der[0], 0x30);
    }
}
