//! `vaeseq_u8`, `vaesdq_u8`, `vaesmcq_u8` and `vaesimcq_u8` for Miri, which
//! cannot execute them: line by line transcriptions of the Execute sections
//! of AESE, AESD, AESMC and AESIMC and of the shared functions they call
//! (`shared/functions/crypto`), from Arm's machine-readable A64 ISA
//! (`ISA_A64_xml_A_profile-2026-09`). `V{}(d)` is the intrinsic's first
//! operand, `V{}(n)` its second. Compiled only under Miri, never into a
//! binary.

#![allow(
    non_snake_case,
    non_upper_case_globals,
    reason = "the pseudocode's names"
)]

use crate::platform::asl::{bits, cat, field, set_field, table_byte};
use crate::platform::neon::{load_u8, store_u8};
use core::arch::aarch64::uint8x16_t;

#[target_feature(enable = "neon")]
fn from_v(v: uint8x16_t) -> u128 {
    u128::from_le_bytes(store_u8(v))
}

#[target_feature(enable = "neon")]
fn to_v(x: u128) -> uint8x16_t {
    load_u8(&x.to_le_bytes())
}

#[target_feature(enable = "neon")]
pub(super) fn vaeseq_u8(data: uint8x16_t, key: uint8x16_t) -> uint8x16_t {
    let operand1 = from_v(data);
    let operand2 = from_v(key);
    let mut result = operand1 ^ operand2;
    result = AESShiftRows(result);
    to_v(AESSubBytes(result))
}

#[target_feature(enable = "neon")]
pub(super) fn vaesdq_u8(data: uint8x16_t, key: uint8x16_t) -> uint8x16_t {
    let operand1 = from_v(data);
    let operand2 = from_v(key);
    let mut result = operand1 ^ operand2;
    result = AESInvShiftRows(result);
    to_v(AESInvSubBytes(result))
}

#[target_feature(enable = "neon")]
pub(super) fn vaesmcq_u8(data: uint8x16_t) -> uint8x16_t {
    let operand = from_v(data);
    to_v(AESMixColumns(operand))
}

#[target_feature(enable = "neon")]
pub(super) fn vaesimcq_u8(data: uint8x16_t) -> uint8x16_t {
    let operand = from_v(data);
    to_v(AESInvMixColumns(operand))
}

fn AESShiftRows(op: u128) -> u128 {
    cat(&[
        bits(op, 95, 88),
        bits(op, 55, 48),
        bits(op, 15, 8),
        bits(op, 103, 96),
        bits(op, 63, 56),
        bits(op, 23, 16),
        bits(op, 111, 104),
        bits(op, 71, 64),
        bits(op, 31, 24),
        bits(op, 119, 112),
        bits(op, 79, 72),
        bits(op, 39, 32),
        bits(op, 127, 120),
        bits(op, 87, 80),
        bits(op, 47, 40),
        bits(op, 7, 0),
    ])
}

fn AESInvShiftRows(op: u128) -> u128 {
    cat(&[
        bits(op, 31, 24),
        bits(op, 55, 48),
        bits(op, 79, 72),
        bits(op, 103, 96),
        bits(op, 127, 120),
        bits(op, 23, 16),
        bits(op, 47, 40),
        bits(op, 71, 64),
        bits(op, 95, 88),
        bits(op, 119, 112),
        bits(op, 15, 8),
        bits(op, 39, 32),
        bits(op, 63, 56),
        bits(op, 87, 80),
        bits(op, 111, 104),
        bits(op, 7, 0),
    ])
}

fn AESSubBytes(op: u128) -> u128 {
    // S-box values
    const GF2: [u128; 16] = [
        /*F*/ 0x16bb54b00f2d99416842e6bf0d89a18c,
        /*E*/ 0xdf2855cee9871e9b948ed9691198f8e1,
        /*D*/ 0x9e1dc186b95735610ef6034866b53e70,
        /*C*/ 0x8a8bbd4b1f74dde8c6b4a61c2e2578ba,
        /*B*/ 0x08ae7a65eaf4566ca94ed58d6d37c8e7,
        /*A*/ 0x79e4959162acd3c25c2406490a3a32e0,
        /*9*/ 0xdb0b5ede14b8ee4688902a22dc4f8160,
        /*8*/ 0x73195d643d7ea7c41744975fec130ccd,
        /*7*/ 0xd2f3ff1021dab6bcf5389d928f40a351,
        /*6*/ 0xa89f3c507f02f94585334d43fbaaefd0,
        /*5*/ 0xcf584c4a39becb6a5bb1fc20ed00d153,
        /*4*/ 0x842fe329b3d63b52a05a6e1b1a2c8309,
        /*3*/ 0x75b227ebe28012079a059618c323c704,
        /*2*/ 0x1531d871f1e5a534ccf73f362693fdb7,
        /*1*/ 0xc072a49cafa2d4adf04759fa7dc982ca,
        /*0*/ 0x76abd7fe2b670130c56f6bf27b777c63,
    ];
    let mut out = 0;
    for i in 0..=15 {
        out = set_field(out, i * 8, 8, sub(&GF2, field(op, i * 8, 8)));
    }
    out
}

fn AESInvSubBytes(op: u128) -> u128 {
    // Inverse S-box values
    const GF2_inv: [u128; 16] = [
        /*F*/ 0x7d0c2155631469e126d677ba7e042b17,
        /*E*/ 0x619953833cbbebc8b0f52aae4d3be0a0,
        /*D*/ 0xef9cc9939f7ae52d0d4ab519a97f5160,
        /*C*/ 0x5fec8027591012b131c7078833a8dd1f,
        /*B*/ 0xf45acd78fec0db9a2079d2c64b3e56fc,
        /*A*/ 0x1bbe18aa0e62b76f89c5291d711af147,
        /*9*/ 0x6edf751ce837f9e28535ade72274ac96,
        /*8*/ 0x73e6b4f0cecff297eadc674f4111913a,
        /*7*/ 0x6b8a130103bdafc1020f3fca8f1e2cd0,
        /*6*/ 0x0645b3b80558e4f70ad3bc8c00abd890,
        /*5*/ 0x849d8da75746155edab9edfd5048706c,
        /*4*/ 0x92b6655dcc5ca4d41698688664f6f872,
        /*3*/ 0x25d18b6d49a25b76b224d92866a12e08,
        /*2*/ 0x4ec3fa420b954cee3d23c2a632947b54,
        /*1*/ 0xcbe9dec444438e3487ff2f9b8239e37c,
        /*0*/ 0xfbd7f3819ea340bf38a53630d56a0952,
    ];
    let mut out = 0;
    for i in 0..=15 {
        out = set_field(out, i * 8, 8, sub(&GF2_inv, field(op, i * 8, 8)));
    }
    out
}

/// `table[UInt(byte)*8+:8]`.
fn sub(table: &[u128; 16], byte: u128) -> u128 {
    u128::from(table_byte(table, u8::try_from(byte).unwrap()))
}

fn AESMixColumns(op: u128) -> u128 {
    let in0 = cat(&[
        bits(op, 103, 96),
        bits(op, 71, 64),
        bits(op, 39, 32),
        bits(op, 7, 0),
    ]);
    let in1 = cat(&[
        bits(op, 111, 104),
        bits(op, 79, 72),
        bits(op, 47, 40),
        bits(op, 15, 8),
    ]);
    let in2 = cat(&[
        bits(op, 119, 112),
        bits(op, 87, 80),
        bits(op, 55, 48),
        bits(op, 23, 16),
    ]);
    let in3 = cat(&[
        bits(op, 127, 120),
        bits(op, 95, 88),
        bits(op, 63, 56),
        bits(op, 31, 24),
    ]);

    let mut out0 = 0;
    let mut out1 = 0;
    let mut out2 = 0;
    let mut out3 = 0;

    for c in 0..=3 {
        let b = |x: u128| field(x, c * 8, 8);
        out0 = set_field(
            out0,
            c * 8,
            8,
            FFmul02(b(in0)) ^ FFmul03(b(in1)) ^ b(in2) ^ b(in3),
        );
        out1 = set_field(
            out1,
            c * 8,
            8,
            FFmul02(b(in1)) ^ FFmul03(b(in2)) ^ b(in3) ^ b(in0),
        );
        out2 = set_field(
            out2,
            c * 8,
            8,
            FFmul02(b(in2)) ^ FFmul03(b(in3)) ^ b(in0) ^ b(in1),
        );
        out3 = set_field(
            out3,
            c * 8,
            8,
            FFmul02(b(in3)) ^ FFmul03(b(in0)) ^ b(in1) ^ b(in2),
        );
    }

    columns(out0, out1, out2, out3)
}

fn AESInvMixColumns(op: u128) -> u128 {
    let in0 = cat(&[
        bits(op, 103, 96),
        bits(op, 71, 64),
        bits(op, 39, 32),
        bits(op, 7, 0),
    ]);
    let in1 = cat(&[
        bits(op, 111, 104),
        bits(op, 79, 72),
        bits(op, 47, 40),
        bits(op, 15, 8),
    ]);
    let in2 = cat(&[
        bits(op, 119, 112),
        bits(op, 87, 80),
        bits(op, 55, 48),
        bits(op, 23, 16),
    ]);
    let in3 = cat(&[
        bits(op, 127, 120),
        bits(op, 95, 88),
        bits(op, 63, 56),
        bits(op, 31, 24),
    ]);

    let mut out0 = 0;
    let mut out1 = 0;
    let mut out2 = 0;
    let mut out3 = 0;

    for c in 0..=3 {
        let b = |x: u128| field(x, c * 8, 8);
        out0 = set_field(
            out0,
            c * 8,
            8,
            FFmul0E(b(in0)) ^ FFmul0B(b(in1)) ^ FFmul0D(b(in2)) ^ FFmul09(b(in3)),
        );
        out1 = set_field(
            out1,
            c * 8,
            8,
            FFmul09(b(in0)) ^ FFmul0E(b(in1)) ^ FFmul0B(b(in2)) ^ FFmul0D(b(in3)),
        );
        out2 = set_field(
            out2,
            c * 8,
            8,
            FFmul0D(b(in0)) ^ FFmul09(b(in1)) ^ FFmul0E(b(in2)) ^ FFmul0B(b(in3)),
        );
        out3 = set_field(
            out3,
            c * 8,
            8,
            FFmul0B(b(in0)) ^ FFmul0D(b(in1)) ^ FFmul09(b(in2)) ^ FFmul0E(b(in3)),
        );
    }

    columns(out0, out1, out2, out3)
}

/// The shared return of both MixColumns:
/// `out3[3*8+:8] :: out2[3*8+:8] :: ... :: out0[0*8+:8]`.
fn columns(out0: u128, out1: u128, out2: u128, out3: u128) -> u128 {
    let b = |x: u128, c: u32| (field(x, c * 8, 8), 8);
    cat(&[
        b(out3, 3),
        b(out2, 3),
        b(out1, 3),
        b(out0, 3),
        b(out3, 2),
        b(out2, 2),
        b(out1, 2),
        b(out0, 2),
        b(out3, 1),
        b(out2, 1),
        b(out1, 1),
        b(out0, 1),
        b(out3, 0),
        b(out2, 0),
        b(out1, 0),
        b(out0, 0),
    ])
}

fn FFmul02(b: u128) -> u128 {
    const FFmul_02: [u128; 16] = [
        /*F*/ 0xE5E7E1E3EDEFE9EBF5F7F1F3FDFFF9FB,
        /*E*/ 0xC5C7C1C3CDCFC9CBD5D7D1D3DDDFD9DB,
        /*D*/ 0xA5A7A1A3ADAFA9ABB5B7B1B3BDBFB9BB,
        /*C*/ 0x858781838D8F898B959791939D9F999B,
        /*B*/ 0x656761636D6F696B757771737D7F797B,
        /*A*/ 0x454741434D4F494B555751535D5F595B,
        /*9*/ 0x252721232D2F292B353731333D3F393B,
        /*8*/ 0x050701030D0F090B151711131D1F191B,
        /*7*/ 0xFEFCFAF8F6F4F2F0EEECEAE8E6E4E2E0,
        /*6*/ 0xDEDCDAD8D6D4D2D0CECCCAC8C6C4C2C0,
        /*5*/ 0xBEBCBAB8B6B4B2B0AEACAAA8A6A4A2A0,
        /*4*/ 0x9E9C9A98969492908E8C8A8886848280,
        /*3*/ 0x7E7C7A78767472706E6C6A6866646260,
        /*2*/ 0x5E5C5A58565452504E4C4A4846444240,
        /*1*/ 0x3E3C3A38363432302E2C2A2826242220,
        /*0*/ 0x1E1C1A18161412100E0C0A0806040200,
    ];
    sub(&FFmul_02, b)
}

fn FFmul03(b: u128) -> u128 {
    const FFmul_03: [u128; 16] = [
        /*F*/ 0x1A191C1F16151013020104070E0D080B,
        /*E*/ 0x2A292C2F26252023323134373E3D383B,
        /*D*/ 0x7A797C7F76757073626164676E6D686B,
        /*C*/ 0x4A494C4F46454043525154575E5D585B,
        /*B*/ 0xDAD9DCDFD6D5D0D3C2C1C4C7CECDC8CB,
        /*A*/ 0xEAE9ECEFE6E5E0E3F2F1F4F7FEFDF8FB,
        /*9*/ 0xBAB9BCBFB6B5B0B3A2A1A4A7AEADA8AB,
        /*8*/ 0x8A898C8F86858083929194979E9D989B,
        /*7*/ 0x818287848D8E8B88999A9F9C95969390,
        /*6*/ 0xB1B2B7B4BDBEBBB8A9AAAFACA5A6A3A0,
        /*5*/ 0xE1E2E7E4EDEEEBE8F9FAFFFCF5F6F3F0,
        /*4*/ 0xD1D2D7D4DDDEDBD8C9CACFCCC5C6C3C0,
        /*3*/ 0x414247444D4E4B48595A5F5C55565350,
        /*2*/ 0x717277747D7E7B78696A6F6C65666360,
        /*1*/ 0x212227242D2E2B28393A3F3C35363330,
        /*0*/ 0x111217141D1E1B18090A0F0C05060300,
    ];
    sub(&FFmul_03, b)
}

fn FFmul09(b: u128) -> u128 {
    const FFmul_09: [u128; 16] = [
        /*F*/ 0x464F545D626B70790E071C152A233831,
        /*E*/ 0xD6DFC4CDF2FBE0E99E978C85BAB3A8A1,
        /*D*/ 0x7D746F6659504B42353C272E1118030A,
        /*C*/ 0xEDE4FFF6C9C0DBD2A5ACB7BE8188939A,
        /*B*/ 0x3039222B141D060F78716A635C554E47,
        /*A*/ 0xA0A9B2BB848D969FE8E1FAF3CCC5DED7,
        /*9*/ 0x0B0219102F263D34434A5158676E757C,
        /*8*/ 0x9B928980BFB6ADA4D3DAC1C8F7FEE5EC,
        /*7*/ 0xAAA3B8B18E879C95E2EBF0F9C6CFD4DD,
        /*6*/ 0x3A3328211E170C05727B6069565F444D,
        /*5*/ 0x9198838AB5BCA7AED9D0CBC2FDF4EFE6,
        /*4*/ 0x0108131A252C373E49405B526D647F76,
        /*3*/ 0xDCD5CEC7F8F1EAE3949D868FB0B9A2AB,
        /*2*/ 0x4C455E5768617A73040D161F2029323B,
        /*1*/ 0xE7EEF5FCC3CAD1D8AFA6BDB48B829990,
        /*0*/ 0x777E656C535A41483F362D241B120900,
    ];
    sub(&FFmul_09, b)
}

fn FFmul0B(b: u128) -> u128 {
    const FFmul_0B: [u128; 16] = [
        /*F*/ 0xA3A8B5BE8F849992FBF0EDE6D7DCC1CA,
        /*E*/ 0x1318050E3F3429224B405D56676C717A,
        /*D*/ 0xD8D3CEC5F4FFE2E9808B969DACA7BAB1,
        /*C*/ 0x68637E75444F5259303B262D1C170A01,
        /*B*/ 0x555E434879726F640D061B10212A373C,
        /*A*/ 0xE5EEF3F8C9C2DFD4BDB6ABA0919A878C,
        /*9*/ 0x2E2538330209141F767D606B5A514C47,
        /*8*/ 0x9E958883B2B9A4AFC6CDD0DBEAE1FCF7,
        /*7*/ 0x545F424978736E650C071A11202B363D,
        /*6*/ 0xE4EFF2F9C8C3DED5BCB7AAA1909B868D,
        /*5*/ 0x2F2439320308151E777C616A5B504D46,
        /*4*/ 0x9F948982B3B8A5AEC7CCD1DAEBE0FDF6,
        /*3*/ 0xA2A9B4BF8E859893FAF1ECE7D6DDC0CB,
        /*2*/ 0x1219040F3E3528234A415C57666D707B,
        /*1*/ 0xD9D2CFC4F5FEE3E8818A979CADA6BBB0,
        /*0*/ 0x69627F74454E5358313A272C1D160B00,
    ];
    sub(&FFmul_0B, b)
}

fn FFmul0D(b: u128) -> u128 {
    const FFmul_0D: [u128; 16] = [
        /*F*/ 0x979A8D80A3AEB9B4FFF2E5E8CBC6D1DC,
        /*E*/ 0x474A5D50737E69642F2235381B16010C,
        /*D*/ 0x2C21363B1815020F44495E53707D6A67,
        /*C*/ 0xFCF1E6EBC8C5D2DF94998E83A0ADBAB7,
        /*B*/ 0xFAF7E0EDCEC3D4D9929F8885A6ABBCB1,
        /*A*/ 0x2A27303D1E130409424F5855767B6C61,
        /*9*/ 0x414C5B5675786F622924333E1D10070A,
        /*8*/ 0x919C8B86A5A8BFB2F9F4E3EECDC0D7DA,
        /*7*/ 0x4D40575A7974636E25283F32111C0B06,
        /*6*/ 0x9D90878AA9A4B3BEF5F8EFE2C1CCDBD6,
        /*5*/ 0xF6FBECE1C2CFD8D59E938489AAA7B0BD,
        /*4*/ 0x262B3C31121F08054E4354597A77606D,
        /*3*/ 0x202D3A3714190E034845525F7C71666B,
        /*2*/ 0xF0FDEAE7C4C9DED39895828FACA1B6BB,
        /*1*/ 0x9B96818CAFA2B5B8F3FEE9E4C7CADDD0,
        /*0*/ 0x4B46515C7F726568232E3934171A0D00,
    ];
    sub(&FFmul_0D, b)
}

fn FFmul0E(b: u128) -> u128 {
    const FFmul_0E: [u128; 16] = [
        /*F*/ 0x8D83919FB5BBA9A7FDF3E1EFC5CBD9D7,
        /*E*/ 0x6D63717F555B49471D13010F252B3937,
        /*D*/ 0x56584A446E60727C26283A341E10020C,
        /*C*/ 0xB6B8AAA48E80929CC6C8DAD4FEF0E2EC,
        /*B*/ 0x202E3C321816040A505E4C426866747A,
        /*A*/ 0xC0CEDCD2F8F6E4EAB0BEACA28886949A,
        /*9*/ 0xFBF5E7E9C3CDDFD18B859799B3BDAFA1,
        /*8*/ 0x1B150709232D3F316B657779535D4F41,
        /*7*/ 0xCCC2D0DEF4FAE8E6BCB2A0AE848A9896,
        /*6*/ 0x2C22303E141A08065C52404E646A7876,
        /*5*/ 0x17190B052F21333D67697B755F51434D,
        /*4*/ 0xF7F9EBE5CFC1D3DD87899B95BFB1A3AD,
        /*3*/ 0x616F7D735957454B111F0D032927353B,
        /*2*/ 0x818F9D93B9B7A5ABF1FFEDE3C9C7D5DB,
        /*1*/ 0xBAB4A6A8828C9E90CAC4D6D8F2FCEEE0,
        /*0*/ 0x5A544648626C7E702A243638121C0E00,
    ];
    sub(&FFmul_0E, b)
}
