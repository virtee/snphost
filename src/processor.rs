// SPDX-License-Identifier: Apache-2.0

use anyhow::{anyhow, Result};
use std::arch::x86_64;

// Get the family, model, stepping and PkgType (socket) of the processor currently
// running on the machine.
// To do this, we execute a CPUID (label 0x80000001) and read the EAX
// register as an array of bytes (each byte representing 8 bits of a 32-bit
// value, thus the array is 4 bytes long). The formatting for these values is
// as follows:
//
//  Stepping:           bits 0:3
//  Base model:         bits 4:7
//  Base family:        bits 8:11
//  Extended model:     bits 16:19
//  Extended family:    bits 20:27
//
// Extract the bit values from the array, and use them to calculate the MODEL
// and FAMILY of the processor.
//
// The family calculation is as follows:
//
//      FAMILY = Base family + Extended family
//
// The model calculation is a follows:
//
//      MODEL = Base model | (Extended model << 4)
//
// Bits 31:28 of EBX (PkgType) are used to differentiate between Bergamo and Siena,
// and between Turin and Sorano.
fn get_cpu_details() -> (u16, u8, u8, u8) {
    let cpuid = unsafe { x86_64::__cpuid(0x8000_0001) };

    let pkg_type = ((cpuid.ebx & 0xF0000000u32) >> 0x1C) as u8;

    let bytes: Vec<u8> = cpuid.eax.to_le_bytes().to_vec();

    let stepping = bytes[0] & 0x0F;
    let base_model = (bytes[0] & 0xF0) >> 4;
    let base_family = bytes[1] & 0x0F;

    let ext_model = bytes[2] & 0x0F;

    let ext_family = {
        let low = (bytes[2] & 0xF0) >> 4;
        let high = (bytes[3] & 0x0F) << 4;

        low | high
    };

    let model = (ext_model << 4) | base_model;
    let family = u16::from(base_family) + u16::from(ext_family);

    (family, model, stepping, pkg_type)
}

pub enum ProcessorGeneration {
    Milan,
    Genoa,
    Bergamo,
    Siena,
    Turin,
    Sorano,
    Venice,
}

impl ProcessorGeneration {
    // Get the SEV generation of the processor currently running on the machine.
    pub(crate) fn current() -> Result<Self> {
        let (family, model, _, pkg_type) = get_cpu_details();

        Self::from_cpuid(family, model, pkg_type)
    }

    // Compare the family, model and PkgType (socket) with those of known processor
    // generations to determine which generation a processor is a part of.
    fn from_cpuid(family: u16, model: u8, pkg_type: u8) -> Result<Self> {
        match family {
            0x19 => match model {
                0x0..=0xF => Ok(Self::Milan),
                0x10..=0x1F => Ok(Self::Genoa),
                0xA0..=0xAF => match pkg_type {
                    0x4 => Ok(Self::Bergamo),
                    0x8 => Ok(Self::Siena),
                    _ => Err(anyhow!("processor is not of a known SEV-SNP generation")),
                },
                _ => Err(anyhow!("processor is not of a known SEV-SNP model")),
            },
            0x1A => match model {
                0x0..=0x1F => match (model, pkg_type) {
                    (0x0..=0x0F, 0x7) => Ok(Self::Sorano),
                    (_, 0x4) => Ok(Self::Turin),
                    _ => Err(anyhow!("processor is not of a known SEV-SNP generation")),
                },
                0x50..=0x5F | 0xC0..=0xCF => Ok(Self::Venice),
                _ => Err(anyhow!("processor is not of a known SEV-SNP model")),
            },
            _ => Err(anyhow!("processor is not of a known SEV-SNP family")),
        }
    }

    pub(crate) fn to_kds_url(&self) -> String {
        match self {
            Self::Genoa | Self::Bergamo | Self::Siena => &Self::Genoa,
            Self::Sorano => &Self::Turin,
            _ => self,
        }
        .to_string()
    }
}

impl std::fmt::Display for ProcessorGeneration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            match self {
                Self::Milan => "Milan",
                Self::Genoa => "Genoa",
                Self::Bergamo => "Bergamo",
                Self::Siena => "Siena",
                Self::Turin => "Turin",
                Self::Sorano => "Sorano",
                Self::Venice => "Venice",
            }
        )
    }
}

/// Everything that identifies the processor currently running on the machine.
pub(crate) struct ProcessorId {
    /// The processor brand string, for example "AMD EPYC 9005 64-Core Processor".
    pub brand: String,
    /// The detected generation, or why the processor was not recognized.
    pub generation: Result<ProcessorGeneration>,
    pub family: u16,
    pub model: u8,
    pub stepping: u8,
    /// PkgType (socket), CPUID 0x8000_0001 EBX bits 31:28.
    pub pkg_type: u8,
}

impl ProcessorId {
    // Gather the details of the processor currently running on the machine.
    // The brand string is read from CPUID labels 0x80000002 through 0x80000004.
    pub(crate) fn identify() -> Self {
        let (family, model, stepping, pkg_type) = get_cpu_details();

        let brand_bytes: Vec<u8> = (0x8000_0002_u32..=0x8000_0004_u32)
            .flat_map(|leaf| {
                let res = unsafe { x86_64::__cpuid(leaf) };
                [res.eax, res.ebx, res.ecx, res.edx]
                    .into_iter()
                    .flat_map(u32::to_le_bytes)
            })
            .collect();
        let brand = String::from_utf8_lossy(&brand_bytes)
            .trim_matches(|c: char| c == '\0' || c.is_whitespace())
            .to_string();

        Self {
            brand,
            generation: ProcessorGeneration::from_cpuid(family, model, pkg_type),
            family,
            model,
            stepping,
            pkg_type,
        }
    }
}

impl std::fmt::Display for ProcessorId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "Processor:  {}", self.brand)?;
        match &self.generation {
            Ok(generation) => writeln!(f, "Generation: {generation}")?,
            Err(e) => writeln!(f, "Generation: unknown ({e})")?,
        }
        writeln!(f, "Family:     {:#04X}", self.family)?;
        writeln!(f, "Model:      {:#04X}", self.model)?;
        writeln!(f, "Stepping:   {:#X}", self.stepping)?;
        write!(f, "PkgType:    {:#X}", self.pkg_type)
    }
}
