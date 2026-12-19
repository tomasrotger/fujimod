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
/// The card reader's records the stage fills at the handoff: the ROM's SD host setup and the store dump target.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ReaderRecords {
    pub rom_host: u32,
    pub dump: u32,
    /// Where the stage leaves `ffuser.bin`'s location, for the reader's own PIO reads.
    pub image: u32,
}
/// The stage loader. With a lamp it toggles it every 32 KiB of `ffuser.bin`, flashes a failure code
/// and lights it before the handoff. With `reader` it fills the card reader's records just before
/// the handoff, while the ROM's file routines still work.
pub fn stage(
    api: &Exr,
    ram: &[u8],
    lamp: Option<Lamp>,
    reader: Option<ReaderRecords>,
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
        api.sd_host,
        reader.map_or(0, |reader| reader.rom_host),
        reader.map_or(0, |reader| reader.dump),
        api.next_cluster,
        reader.map_or(0, |reader| reader.image),
    ]
    .into_iter()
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
    let symbols = &sd_loader::LAYOUT.firmware;
    let reader = storage.as_ref().map(|_| ReaderRecords {
        rom_host: (symbols.address + symbols.symbols["exr_rom_host"]) as u32,
        dump: (symbols.address + symbols.symbols["exr_dump_target"]) as u32,
        image: (symbols.address + symbols.symbols["exr_image_target"]) as u32,
    });
    if let Some(storage) = storage {
        ram.resize((ram.len() + 3) & !3, 0);
        ram.extend_from_slice(&storage);
    }
    let files = vec![
        File::new("ffsys.bin", system)?,
        File::new("ffboot.bin", stage(api, &ram, lamp, reader)?)?,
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
        let bytes = stage(&api, &payload, None, None).unwrap();
        assert!(bytes.len() < 0x10000);
        let config = sd_loader::LAYOUT.stage.config;
        assert_eq!(image::word(&bytes, config + 12).unwrap(), 70001);
        assert_eq!(
            image::word(&bytes, config + 16).unwrap(),
            xp4::crc32(&payload)
        );
        assert!(stage(&api, &[], None, None).is_err());
        assert!(
            stage(
                &Exr {
                    read: 0,
                    ..api.clone()
                },
                &payload,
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
                None
            )
            .is_err()
        );
    }

    #[test]
    fn stage_carries_the_sd_host_and_reader_records() {
        let api = Exr {
            open: 0x80001a74,
            read: 0x80001b38,
            filesystem: 0xfff00000,
            next_cluster: 0x8000134c,
            sd_host: 0xfff44000,
            card_state: 0xfff00234,
            firmware_transport: None,
        };
        let records = ReaderRecords {
            rom_host: 0x9b80,
            dump: 0x9b90,
            image: 0x9ba0,
        };
        let bytes = stage(&api, &[1; 64], None, Some(records)).unwrap();
        let config = sd_loader::LAYOUT.stage.config;
        let word = |index: usize| image::word(&bytes, config + index * 4).unwrap();
        assert_eq!(
            [word(7), word(8), word(9), word(10), word(11)],
            [0xfff44000, 0x9b80, 0x9b90, 0x8000134c, 0x9ba0]
        );
        let bytes = stage(&api, &[1; 64], None, None).unwrap();
        assert_eq!(image::word(&bytes, config + 36).unwrap(), 0);
    }
}
