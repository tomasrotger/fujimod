use crate::{
    image::{self, File, Packaging, Plan, Result, require},
    xp4,
};
use serde::{Deserialize, Serialize};
pub(super) mod sd_loader;
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exr {
    pub open: u32,
    pub read: u32,
    pub filesystem: u32,
    /// The ROM's FAT walk: cluster number in, the next cluster of its chain out (below 2 on failure).
    pub next_cluster: u32,
    /// The SD host controller the ROM's file routines drive.
    pub sd_host: u32,
    /// The ROM's SD card state; bit 0 of `+0xc` marks a block-addressed card.
    pub card_state: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firmware_transport: Option<crate::exr_firmware::Transport>,
}
/// The green lamp the stage reports through: its GPIO data register, pin and lit level.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Lamp {
    pub gpio: u32,
    pub pin: u32,
    pub lit_level: u32,
}
/// The stock NAND loader's GPIO setup: per port, 64 bytes apart from 0xfff89000, it writes the six
/// words of a 24-byte table row to +0x18, +0x0c, +0x10, +0x08, +0x00 and +0x04, for 17 ports.
const STOCK_PINS: [u32; 31] = [
    0xe52db004, 0xe28db000, 0xe59f206c, 0xe3093018, 0xe34f3ff8, 0xe309c458, 0xe34fcff8, 0xe5920000,
    0xe1a01003, 0xe401000c, 0xe5920004, 0xe5810000, 0xe2431008, 0xe5920008, 0xe5810000, 0xe2431010,
    0xe592000c, 0xe5810000, 0xe2431018, 0xe5920014, 0xe5810000, 0xe2431014, 0xe5920010, 0xe5810000,
    0xe2822018, 0xe2833040, 0xe153000c, 0x1affffea, 0xe28bd000, 0xe8bd0800, 0xe12fff1e,
];
pub const PIN_PORTS: usize = 17;
/// The stock GPIO table at `table` in a RAM image whose offsets are addresses, as it stands in
/// `ram` (with any loader default already changed there), when a stock setup routine of this
/// shape reads it; a loader with another setup routine has none.
pub fn stock_pins(ram: &[u8], table: usize) -> Result<Option<Vec<u32>>> {
    let routine = (0..=ram.len().saturating_sub(0x80)).step_by(4).any(|at| {
        STOCK_PINS
            .iter()
            .enumerate()
            .all(|(i, w)| image::word(ram, at + i * 4).is_ok_and(|v| v == *w))
            && image::word(ram, at + 0x7c).is_ok_and(|v| v as usize == table)
    });
    if !routine {
        return Ok(None);
    }
    (0..PIN_PORTS * 6)
        .map(|i| image::word(ram, table + i * 4))
        .collect::<Result<_>>()
        .map(Some)
}
/// The stage loader. With a lamp it toggles it every MiB of `ffuser.bin`, flashes a failure code
/// and lights it before the handoff. With `pins` (the stock GPIO table) it applies them first.
/// With `rom_host` (the RAM address of the card reader's record of the ROM's SD host setup) it fills that record
/// from `api.sd_host` just before the handoff.
pub fn stage(
    api: &Exr,
    ram: &[u8],
    lamp: Option<Lamp>,
    pins: Option<&[u32]>,
    rom_host: Option<u32>,
) -> Result<Vec<u8>> {
    require(
        !ram.is_empty() && ram.len() < 0x40000000,
        "Invalid EXR RAM extent",
    )?;
    require(
        api.open & 3 == 0
            && api.read & 3 == 0
            && (0x80000000..0x80002000).contains(&api.open)
            && (0x80000000..0x80002000).contains(&api.read)
            && api.next_cluster & 3 == 0
            && (0x80000000..0x80002000).contains(&api.next_cluster)
            && api.sd_host & 0xff == 0
            && api.sd_host >= 0xfff00000
            && api.card_state & 3 == 0
            && (0xfff00000..0xfff01000).contains(&api.card_state)
            && api.filesystem == 0xfff00000,
        "EXR filesystem ABI differs",
    )?;
    require(
        lamp.is_none_or(|lamp| {
            (0xfff89000..0xfff89400).contains(&lamp.gpio)
                && lamp.gpio & 63 == 0
                && lamp.pin < 16
                && lamp.lit_level <= 1
        }),
        "EXR stage lamp differs",
    )?;
    require(
        pins.is_none_or(|pins| pins.len() == PIN_PORTS * 6),
        "EXR stage GPIO table differs",
    )?;
    let loader = &sd_loader::LAYOUT.stage;
    let mut bytes = loader.bytes().to_vec();
    for (i, value) in [
        api.open,
        api.read,
        api.filesystem,
        ram.len() as u32,
        xp4::crc32(ram),
        lamp.map_or(0, |lamp| lamp.gpio),
        lamp.map_or(0, |lamp| lamp.pin | lamp.lit_level << 8),
        pins.map_or(0, |_| PIN_PORTS as u32),
    ]
    .into_iter()
    .chain(pins.unwrap_or(&[0; PIN_PORTS * 6]).iter().copied())
    .chain([api.sd_host, rom_host.unwrap_or(0)])
    .enumerate()
    {
        image::put(&mut bytes, loader.config + i * 4, value)?;
    }
    require(
        bytes.len() < 0x10000,
        "EXR first read truncates sizes above 65535",
    )?;
    Ok(bytes)
}
pub fn package(
    api: &Exr,
    header: &Packaging,
    inverted: &[u8],
    plan: &Plan,
    mut ram: Vec<u8>,
    lamp: Option<Lamp>,
    pins: Option<&[u32]>,
) -> Result<Vec<File>> {
    require(
        plan.entry == 0 && header.entry == 0 && header.load_address == 0,
        "EXR handoff differs",
    )?;
    let system = header.header(inverted)?;
    require(system.len() == 512, "EXR requires a 512-byte FFSYS header")?;
    require(
        header.header_filename == "ffsys.bin" && header.image_filename == "ffboot.bin",
        "EXR ROM filenames differ",
    )?;
    let storage = api
        .firmware_transport
        .as_ref()
        .map(|transport| transport.install(api, inverted, plan, &mut ram))
        .transpose()?;
    let reader = &sd_loader::LAYOUT.firmware;
    let rom_host = storage
        .as_ref()
        .map(|_| (reader.address + reader.symbols["exr_rom_host"]) as u32);
    if let Some(storage) = storage {
        ram.resize((ram.len() + 3) & !3, 0);
        ram.extend_from_slice(&storage);
    }
    let files = vec![
        File::new("ffsys.bin", system)?,
        File::new("ffboot.bin", stage(api, &ram, lamp, pins, rom_host)?)?,
        File::new("ffuser.bin", ram)?,
    ];
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stage_configuration_uses_full_payload_size_and_crc_and_u16_boot_extent() {
        let api = Exr {
            open: 0x80001a74,
            read: 0x80001b38,
            filesystem: 0xfff00000,
            next_cluster: 0x8000134c,
            sd_host: 0xfff44000,
            card_state: 0xfff00234,
            firmware_transport: None,
        };
        let payload = vec![0x35; 70001];
        let bytes = stage(&api, &payload, None, None, None).unwrap();
        assert!(bytes.len() < 0x10000);
        let config = sd_loader::LAYOUT.stage.config;
        assert_eq!(image::word(&bytes, config + 12).unwrap(), 70001);
        assert_eq!(
            image::word(&bytes, config + 16).unwrap(),
            xp4::crc32(&payload)
        );
        assert!(stage(&api, &[], None, None, None).is_err());
        assert!(
            stage(
                &Exr {
                    read: 0,
                    ..api.clone()
                },
                &payload,
                None,
                None,
                None
            )
            .is_err()
        );
        assert!(
            stage(
                &Exr {
                    next_cluster: 2,
                    ..api.clone()
                },
                &payload,
                None,
                None,
                None
            )
            .is_err()
        );
        assert!(
            stage(
                &Exr {
                    sd_host: 0x40000000,
                    ..api.clone()
                },
                &payload,
                None,
                None,
                None
            )
            .is_err()
        );
        assert!(
            stage(
                &Exr {
                    card_state: 0x80000000,
                    ..api
                },
                &payload,
                None,
                None,
                None
            )
            .is_err()
        );
    }

    #[test]
    fn stage_carries_the_stock_gpio_table_a_setup_routine_reads() {
        let mut ram = vec![0u8; 0x1000];
        for (i, w) in STOCK_PINS.iter().enumerate() {
            image::put(&mut ram, 0x400 + i * 4, *w).unwrap();
        }
        image::put(&mut ram, 0x47c, 0x800).unwrap();
        for i in 0..PIN_PORTS * 6 {
            image::put(&mut ram, 0x800 + i * 4, 0xffff0000 | i as u32).unwrap();
        }
        let pins = stock_pins(&ram, 0x800).unwrap().unwrap();
        assert_eq!(pins.len(), PIN_PORTS * 6);
        assert_eq!(pins[7], 0xffff0007);
        let api = Exr {
            open: 0x80001a74,
            read: 0x80001b38,
            filesystem: 0xfff00000,
            next_cluster: 0x8000134c,
            sd_host: 0xfff44000,
            card_state: 0xfff00234,
            firmware_transport: None,
        };
        let bytes = stage(&api, &ram, None, Some(&pins), None).unwrap();
        let config = sd_loader::LAYOUT.stage.config;
        assert_eq!(image::word(&bytes, config + 28).unwrap(), PIN_PORTS as u32);
        assert_eq!(
            image::word(&bytes, config + 32 + 7 * 4).unwrap(),
            0xffff0007
        );
        assert!(stage(&api, &ram, None, Some(&pins[1..]), None).is_err());
        assert!(stock_pins(&ram, 0x900).unwrap().is_none());
        assert!(stock_pins(&ram[..0x400], 0x800).unwrap().is_none());
    }
}
