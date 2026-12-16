//! Checked installation of the ROM-file-backed 16 KiB firmware namespace.
use super::exr::sd_loader;
use crate::{
    Proof,
    image::{self, Plan, Result, extent, hash, put, require},
};
use serde::{Deserialize, Serialize};
const BASE: usize = 0x9000;
/// Loader text that both cores' reset code runs from.
const LOADER_TEXT: usize = 0x40000;

/// The byte ranges each core's reset code zero-fills before the loader's C code runs.
///
/// The fill is `ldr r0, [pc, #n]; mov r1, #bytes; lsr r1, r1, #2` followed by a store loop, with the base in the
/// literal pool. The reader must survive these fills, which run again when the card hands off to RAM 0.
fn reset_fills(ram: &[u8]) -> Vec<(usize, usize)> {
    let end = ram.len().min(LOADER_TEXT) & !3;
    let word = |at: usize| image::word(ram, at).ok();
    (0..end.saturating_sub(8))
        .step_by(4)
        .filter_map(|at| {
            let load = word(at)?;
            let count = word(at + 4)?;
            if load & 0xffff_f000 != 0xe59f_0000
                || count & 0xffff_f000 != 0xe3a0_1000
                || word(at + 8)? != 0xe1a0_1121
            {
                return None;
            }
            let base = word(at + 8 + (load & 0xfff) as usize)? as usize;
            let bytes = (count & 0xff).rotate_right(2 * ((count >> 8) & 0xf)) as usize;
            Some((base, base.checked_add(bytes)?))
        })
        .collect()
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transport {
    pub loader_reservation: Proof,
    pub indexed_reader: Proof,
    pub indexed_arguments: usize,
    pub dat_offset: usize,
    pub suppressed_loader_calls: Vec<usize>,
}
impl Transport {
    pub(super) fn install(
        &self,
        api: &super::exr::Exr,
        inverted: &[u8],
        plan: &Plan,
        ram: &mut [u8],
    ) -> Result<Vec<u8>> {
        let slot = &self.loader_reservation;
        let loader = &sd_loader::LAYOUT.firmware;
        require(
            slot.address == BASE
                && loader.address == BASE
                && slot.size == 0x1000
                && loader.bytes().len() <= slot.size,
            "EXR firmware reader reservation differs",
        )?;
        hash(extent(ram, slot.address, slot.size)?, &slot.sha256)?;
        require(
            extent(ram, slot.address, slot.size)?
                .iter()
                .all(|byte| *byte == 255),
            "EXR loader reservation is not padding",
        )?;
        hash(
            extent(ram, self.indexed_reader.address, self.indexed_reader.size)?,
            &self.indexed_reader.sha256,
        )?;
        require(
            self.indexed_reader.size >= 4 && self.indexed_reader.address & 3 == 0,
            "Invalid EXR indexed reader proof",
        )?;
        require(
            !self.suppressed_loader_calls.is_empty()
                && self
                    .suppressed_loader_calls
                    .iter()
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    == self.suppressed_loader_calls.len()
                && plan
                    .edits
                    .iter()
                    .filter(|edit| edit.new == 0xe3a00000 && edit.old >> 24 == 0xeb)
                    .all(|edit| self.suppressed_loader_calls.contains(&edit.address))
                && self.suppressed_loader_calls.iter().all(|at| {
                    plan.edits.iter().any(|edit| {
                        edit.address == *at
                            && edit.new == 0xe3a00000
                            && edit.old >> 24 == 0xeb
                            && *at < 0x40000
                            && image::word(ram, *at).ok() == Some(0xe3a00000)
                    })
                }),
            "EXR checked loader suppressions differ",
        )?;
        require(
            plan.regions.iter().any(|region| {
                region.address == 0 && region.source.decoded_size >= BASE + slot.size
            }) && plan.bss.iter().all(|region| {
                region.address + region.size <= BASE || region.address >= BASE + slot.size
            }),
            "EXR firmware reader overlaps loader BSS or escapes loaded text",
        )?;
        let fills = reset_fills(ram);
        require(
            !fills.is_empty()
                && fills
                    .iter()
                    .all(|(start, end)| *end <= BASE || *start >= BASE + slot.size),
            "EXR firmware reader overlaps a loader reset stack fill",
        )?;
        let source = inverted
            .get(self.dat_offset..)
            .ok_or_else(|| image::Error::Invalid("EXR firmware DAT bias escapes source".into()))?;
        require(
            !source.is_empty() && source.len() <= 0x4000000,
            "EXR firmware namespace exceeds its 16 KiB index",
        )?;
        let capacity = (source.len() + 0x3fff) & !0x3fff;
        let offset = (ram.len() + 3) & !3;
        let file_size = offset
            .checked_add(source.len())
            .ok_or_else(|| image::Error::Invalid("EXR OS image size overflows".into()))?;
        let mut program = loader.bytes().to_vec();
        for (index, value) in [
            api.open as usize,
            api.read as usize,
            api.filesystem as usize,
            source.len(),
            capacity,
            offset,
            file_size,
            api.next_cluster as usize,
            api.sd_host as usize,
        ]
        .into_iter()
        .enumerate()
        {
            put(
                &mut program,
                loader.symbols["exr_firmware_config"] + index * 4,
                u32::try_from(value).map_err(|_| {
                    image::Error::Invalid("EXR firmware config exceeds ARM32".into())
                })?,
            )?;
        }
        let symbol = match self.indexed_arguments {
            3 => "exr_firmware_indexed3",
            4 => "exr_firmware_indexed4",
            5 => "exr_firmware_indexed",
            _ => {
                return Err(image::Error::Invalid(
                    "EXR indexed reader ABI differs".into(),
                ));
            }
        };
        let target = loader.address + loader.symbols[symbol];
        let delta = target as i64 - self.indexed_reader.address as i64 - 8;
        require(
            delta % 4 == 0 && (-0x2000000..0x2000000).contains(&delta),
            "EXR indexed hook exceeds ARM branch range",
        )?;
        ram[BASE..BASE + program.len()].copy_from_slice(&program);
        put(
            ram,
            self.indexed_reader.address,
            0xea000000 | ((delta >> 2) as u32 & 0xffffff),
        )?;
        Ok(source.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fill_at(ram: &mut [u8], at: usize, literal: usize, base: u32) {
        let load = 0xe59f_0000 | (literal - at - 8) as u32;
        for (index, value) in [load, 0xe3a0_1b0a, 0xe1a0_1121].into_iter().enumerate() {
            ram[at + 4 * index..at + 4 * index + 4].copy_from_slice(&value.to_le_bytes());
        }
        ram[literal..literal + 4].copy_from_slice(&base.to_le_bytes());
    }

    #[test]
    fn reset_fills_decode_base_and_size_and_stay_clear_of_the_reader() {
        let mut ram = vec![0xff; LOADER_TEXT];
        fill_at(&mut ram, 0x200c4, 0x20304, 0x1800);
        fill_at(&mut ram, 0x300c4, 0x30304, 0x11800);
        let fills = reset_fills(&ram);
        assert_eq!(fills, [(0x1800, 0x4000), (0x11800, 0x14000)]);
        assert!(fills.iter().all(|(start, end)| *end <= BASE || *start >= BASE + 0x1000));
    }

    #[test]
    fn reset_fills_ignore_other_text() {
        assert!(reset_fills(&vec![0xff; LOADER_TEXT]).is_empty());
        assert!(reset_fills(&[0; 8]).is_empty());
    }
}
