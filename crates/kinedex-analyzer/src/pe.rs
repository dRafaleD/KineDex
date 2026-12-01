#![forbid(unsafe_code)]

use kinedex_protocol::encode_hex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeSectionInfo {
    pub name: String,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub entropy: f64,
    pub executable: bool,
    pub writable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeImportDll {
    pub dll: String,
    pub functions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeRichEntry {
    pub prod_id: u16,
    pub build_id: u16,
    pub count: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeVersionInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub company_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub original_filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_version: Option<String>,
}

impl PeVersionInfo {
    pub fn is_empty(&self) -> bool {
        self.company_name.is_none()
            && self.file_description.is_none()
            && self.original_filename.is_none()
            && self.product_name.is_none()
            && self.file_version.is_none()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeSecurityMitigations {
    pub aslr: bool,
    pub high_entropy_va: bool,
    pub dep_nx: bool,
    pub cfg: bool,
    pub no_seh: bool,
    pub raw_dll_characteristics: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NonPeBinaryMetadata {
    pub format: String,
    pub arch: String,
    pub bits: u8,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_point: Option<String>,
    pub section_count: usize,
    #[serde(default)]
    pub notes: Vec<String>,
}

fn read_u16_endian(bytes: &[u8], offset: usize, le: bool) -> Option<u16> {
    let slice: [u8; 2] = bytes.get(offset..offset + 2)?.try_into().ok()?;
    Some(if le {
        u16::from_le_bytes(slice)
    } else {
        u16::from_be_bytes(slice)
    })
}

fn read_u32_endian(bytes: &[u8], offset: usize, le: bool) -> Option<u32> {
    let slice: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
    Some(if le {
        u32::from_le_bytes(slice)
    } else {
        u32::from_be_bytes(slice)
    })
}

fn read_u64_endian(bytes: &[u8], offset: usize, le: bool) -> Option<u64> {
    let slice: [u8; 8] = bytes.get(offset..offset + 8)?.try_into().ok()?;
    Some(if le {
        u64::from_le_bytes(slice)
    } else {
        u64::from_be_bytes(slice)
    })
}

fn collect_elf_notes(bytes: &[u8], bits: u8, le: bool, shnum: usize) -> Vec<String> {
    let mut notes = Vec::new();
    if shnum == 0 {
        notes.push("No section headers (stripped/packed hint)".to_string());
    }
    let upx_window = &bytes[..bytes.len().min(8192)];
    if upx_window.windows(4).any(|w| w == b"UPX!") {
        notes.push("UPX packed marker".to_string());
    }

    let (phoff, phentsize, phnum) = if bits == 64 {
        (
            read_u64_endian(bytes, 32, le).unwrap_or(0) as usize,
            usize::from(read_u16_endian(bytes, 54, le).unwrap_or(0)),
            usize::from(read_u16_endian(bytes, 56, le).unwrap_or(0)),
        )
    } else {
        (
            read_u32_endian(bytes, 28, le).unwrap_or(0) as usize,
            usize::from(read_u16_endian(bytes, 42, le).unwrap_or(0)),
            usize::from(read_u16_endian(bytes, 44, le).unwrap_or(0)),
        )
    };
    let min_phent = if bits == 64 { 56 } else { 32 };
    if phoff > 0 && phentsize >= min_phent && phnum > 0 {
        let mut saw_relro = false;
        let mut saw_interp = false;
        let mut saw_rwx = false;
        for idx in 0..phnum.min(64) {
            let Some(off) = phoff.checked_add(idx * phentsize) else {
                break;
            };
            if off + phentsize > bytes.len() {
                break;
            }
            let Some(p_type) = read_u32_endian(bytes, off, le) else {
                break;
            };
            if p_type == 1 {
                // PT_LOAD
                let flags_off = if bits == 64 { off + 4 } else { off + 24 };
                if let Some(p_flags) = read_u32_endian(bytes, flags_off, le)
                    && (p_flags & 6) == 6
                {
                    saw_rwx = true;
                }
            } else if p_type == 3 {
                // PT_INTERP
                saw_interp = true;
                let (p_offset, p_filesz) = if bits == 64 {
                    (
                        read_u64_endian(bytes, off + 8, le).unwrap_or(0) as usize,
                        read_u64_endian(bytes, off + 32, le).unwrap_or(0) as usize,
                    )
                } else {
                    (
                        read_u32_endian(bytes, off + 4, le).unwrap_or(0) as usize,
                        read_u32_endian(bytes, off + 16, le).unwrap_or(0) as usize,
                    )
                };
                if p_filesz > 1 && p_offset < bytes.len() {
                    let end = (p_offset.saturating_add(p_filesz.min(256))).min(bytes.len());
                    let raw = &bytes[p_offset..end];
                    let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                    if let Ok(interp) = std::str::from_utf8(&raw[..nul]) {
                        let trimmed = interp.trim();
                        if !trimmed.is_empty() {
                            notes.push(format!("PT_INTERP: {trimmed}"));
                        }
                    }
                }
            } else if p_type == 0x6474_e551 {
                // PT_GNU_STACK
                let flags_off = if bits == 64 { off + 4 } else { off + 24 };
                if let Some(p_flags) = read_u32_endian(bytes, flags_off, le) {
                    if (p_flags & 1) != 0 {
                        notes.push("NX disabled (executable stack)".to_string());
                    } else {
                        notes.push("NX enabled".to_string());
                    }
                }
            } else if p_type == 0x6474_e552 {
                saw_relro = true;
            }
        }
        if saw_rwx {
            notes.push("RWX PT_LOAD segment".to_string());
        }
        if !saw_interp {
            notes.push("Static binary (no PT_INTERP)".to_string());
        }
        if saw_relro {
            notes.push("RELRO".to_string());
        }
    }
    notes
}

fn collect_macho_notes(bytes: &[u8], bits: u8, le: bool, ncmds: usize, flags: u32) -> Vec<String> {
    let mut notes = Vec::new();
    if (flags & 0x0020_0000) != 0 {
        notes.push("PIE".to_string());
    }
    if (flags & 0x0002_0000) != 0 {
        notes.push("ALLOW_STACK_EXECUTION".to_string());
    }
    let hdr_size = if bits == 64 { 32 } else { 28 };
    let mut cursor = hdr_size;
    let mut parsed_cmds = 0usize;
    let mut has_code_sig = false;
    while parsed_cmds < ncmds.min(64) && cursor + 8 <= bytes.len() {
        let Some(cmd) = read_u32_endian(bytes, cursor, le) else {
            break;
        };
        let Some(cmdsize) = read_u32_endian(bytes, cursor + 4, le).map(|v| v as usize) else {
            break;
        };
        if cmdsize < 8 || cursor + cmdsize > bytes.len() {
            break;
        }
        if cmd == 0x1d {
            // LC_CODE_SIGNATURE
            has_code_sig = true;
        } else if cmd == 0x1b
            && cmdsize >= 24
            && let Some(raw) = bytes.get(cursor + 8..cursor + 24)
        {
            // LC_UUID
            let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
            if hex.len() == 32 {
                notes.push(format!(
                    "UUID: {}-{}-{}-{}-{}",
                    &hex[0..8],
                    &hex[8..12],
                    &hex[12..16],
                    &hex[16..20],
                    &hex[20..32]
                ));
            }
        } else if cmd == 0x8000_001c {
            // LC_RPATH
            notes.push("LC_RPATH".to_string());
        } else if (cmd == 0x21 || cmd == 0x2c)
            && cmdsize >= 20
            && read_u32_endian(bytes, cursor + 16, le).unwrap_or(0) != 0
        {
            // LC_ENCRYPTION_INFO / LC_ENCRYPTION_INFO_64 with non-zero cryptid
            notes.push("Encrypted FairPlay segment".to_string());
        }
        cursor += cmdsize;
        parsed_cmds += 1;
    }
    if has_code_sig {
        notes.push("LC_CODE_SIGNATURE".to_string());
    } else if parsed_cmds > 0 && parsed_cmds == ncmds {
        notes.push("Unsigned (no LC_CODE_SIGNATURE)".to_string());
    }
    notes
}

/// Safe `#![forbid(unsafe_code)]` header inspection for ELF and Thin/Fat Mach-O samples.
pub fn inspect_non_pe_binary_header(bytes: &[u8]) -> Option<NonPeBinaryMetadata> {
    if bytes.starts_with(b"\x7fELF") && bytes.len() >= 52 {
        let bits = match bytes[4] {
            1 => 32u8,
            2 if bytes.len() >= 64 => 64u8,
            _ => return None,
        };
        let le = match bytes[5] {
            1 => true,
            2 => false,
            _ => return None,
        };
        let e_type = read_u16_endian(bytes, 16, le)?;
        let e_machine = read_u16_endian(bytes, 18, le)?;
        let entry = if bits == 64 {
            read_u64_endian(bytes, 24, le)?
        } else {
            u64::from(read_u32_endian(bytes, 24, le)?)
        };
        let shnum = usize::from(if bits == 64 {
            read_u16_endian(bytes, 60, le)?
        } else {
            read_u16_endian(bytes, 48, le)?
        });
        let kind = match e_type {
            1 => "Relocatable",
            2 => "Executable",
            3 => "Shared/PIE",
            4 => "Core",
            _ => "Unknown",
        }
        .to_string();
        let arch = match e_machine {
            0x03 => "x86".to_string(),
            0x08 => "MIPS".to_string(),
            0x14 => "PowerPC".to_string(),
            0x28 => "ARM".to_string(),
            0x3E => "x86-64".to_string(),
            0xB7 => "AArch64".to_string(),
            0xF3 => "RISC-V".to_string(),
            other => format!("0x{other:04x}"),
        };
        let notes = collect_elf_notes(bytes, bits, le, shnum);
        return Some(NonPeBinaryMetadata {
            format: "ELF".to_string(),
            arch,
            bits,
            kind,
            entry_point: Some(format!("0x{entry:x}")),
            section_count: shnum,
            notes,
        });
    }

    if bytes.len() >= 28 {
        let magic_be = u32::from_be_bytes(bytes[0..4].try_into().unwrap_or([0; 4]));
        if magic_be == 0xcafe_babe || magic_be == 0xbeba_feca {
            let fat_le = magic_be == 0xbeba_feca;
            let raw_cnt: [u8; 4] = bytes[4..8].try_into().unwrap_or([0; 4]);
            let nfat = if fat_le {
                u32::from_le_bytes(raw_cnt)
            } else {
                u32::from_be_bytes(raw_cnt)
            };
            if (1..=20).contains(&nfat) && bytes.len() >= 8 + (nfat as usize) * 20 {
                return Some(NonPeBinaryMetadata {
                    format: "Mach-O Fat".to_string(),
                    arch: format!("{nfat} slice(s)"),
                    bits: 64,
                    kind: "Universal".to_string(),
                    entry_point: None,
                    section_count: nfat as usize,
                    notes: Vec::new(),
                });
            }
            return None;
        }
        let magic_le = u32::from_le_bytes(bytes[0..4].try_into().unwrap_or([0; 4]));
        let (bits, le) = match magic_le {
            0xfeed_face => (32u8, true),
            0xcefa_edfe => (32u8, false),
            0xfeed_facf if bytes.len() >= 32 => (64u8, true),
            0xcffa_edfe if bytes.len() >= 32 => (64u8, false),
            _ => return None,
        };
        let cputype = read_u32_endian(bytes, 4, le)?;
        let filetype = read_u32_endian(bytes, 12, le)?;
        let ncmds = read_u32_endian(bytes, 16, le)? as usize;
        let flags = read_u32_endian(bytes, 24, le)?;
        let arch = match cputype {
            0x0000_0007 => "x86".to_string(),
            0x0100_0007 => "x86_64".to_string(),
            0x0000_000c => "arm".to_string(),
            0x0100_000c => "arm64".to_string(),
            other => format!("0x{other:x}"),
        };
        let kind = match filetype {
            1 => "OBJECT".to_string(),
            2 => "EXECUTE".to_string(),
            6 => "DYLIB".to_string(),
            8 => "BUNDLE".to_string(),
            other => format!("TYPE_{other}"),
        };
        let notes = collect_macho_notes(bytes, bits, le, ncmds, flags);
        return Some(NonPeBinaryMetadata {
            format: "Mach-O".to_string(),
            arch,
            bits,
            kind,
            entry_point: None,
            section_count: ncmds,
            notes,
        });
    }
    None
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PeMetadata {
    pub is_pe: bool,
    pub arch: String,
    pub is_dll: bool,
    pub subsystem: String,
    pub file_entropy: f64,
    pub high_entropy_packed_hint: bool,
    pub sections: Vec<PeSectionInfo>,
    #[serde(default)]
    pub compile_timestamp: Option<u32>,
    #[serde(default)]
    pub pdb_path: Option<String>,
    #[serde(default)]
    pub imports: Vec<PeImportDll>,
    #[serde(default)]
    pub delay_imports: Vec<PeImportDll>,
    #[serde(default)]
    pub import_hash: Option<String>,
    #[serde(default)]
    pub export_dll_name: Option<String>,
    #[serde(default)]
    pub exports: Vec<String>,
    #[serde(default)]
    pub has_authenticode: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticode_signer: Option<String>,
    #[serde(default)]
    pub overlay_bytes: u64,
    #[serde(default)]
    pub overlay_entropy: f64,
    #[serde(default)]
    pub rich_hash: Option<String>,
    #[serde(default)]
    pub rich_entries: Vec<PeRichEntry>,
    #[serde(default)]
    pub has_tls_callbacks: bool,
    #[serde(default)]
    pub packer_sections: Vec<String>,
    #[serde(default)]
    pub timestomp_hint: Option<String>,
    #[serde(default)]
    pub version_info: Option<PeVersionInfo>,
    #[serde(default)]
    pub is_dotnet: bool,
    #[serde(default)]
    pub mitigations: PeSecurityMitigations,
    #[serde(default)]
    pub ep_section: Option<String>,
    #[serde(default)]
    pub ep_outside_code_section: bool,
    #[serde(default)]
    pub rwx_sections: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlay_payload_type: Option<String>,
    #[serde(default)]
    pub truncated_sections: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masquerade_hint: Option<String>,
    #[serde(default)]
    pub forwarded_exports: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claimed_checksum: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub computed_checksum: Option<u32>,
}

/// Compute Shannon entropy (`0.0..=8.0`) of an arbitrary byte slice safely.
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &count in &counts {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Format COFF PE `TimeDateStamp` into a human-readable UTC string with raw hex.
pub fn format_pe_timestamp(ts: u32) -> String {
    if let Ok(dt) = time::OffsetDateTime::from_unix_timestamp(ts as i64)
        && let Ok(formatted) = dt.format(&time::format_description::well_known::Rfc3339)
    {
        return format!("{formatted} (0x{ts:08x})");
    }
    format!("0x{ts:08x}")
}

struct RawSectionSpan {
    virtual_address: u32,
    raw_size: u32,
    raw_ptr: u32,
}

/// Pure safe bounds-checked Windows PE header/section/IAT inspector (never executes bytes).
pub fn inspect_pe_bytes(bytes: &[u8]) -> PeMetadata {
    let file_entropy = shannon_entropy(bytes);
    let non_pe = PeMetadata {
        is_pe: false,
        arch: "non-pe".to_string(),
        is_dll: false,
        subsystem: "unknown".to_string(),
        file_entropy,
        high_entropy_packed_hint: file_entropy >= 7.2,
        sections: Vec::new(),
        compile_timestamp: None,
        pdb_path: None,
        imports: Vec::new(),
        delay_imports: Vec::new(),
        import_hash: None,
        export_dll_name: None,
        exports: Vec::new(),
        has_authenticode: false,
        authenticode_signer: None,
        overlay_bytes: 0,
        overlay_entropy: 0.0,
        rich_hash: None,
        rich_entries: Vec::new(),
        has_tls_callbacks: false,
        packer_sections: Vec::new(),
        timestomp_hint: None,
        version_info: None,
        is_dotnet: false,
        mitigations: PeSecurityMitigations::default(),
        ep_section: None,
        ep_outside_code_section: false,
        rwx_sections: Vec::new(),
        overlay_payload_type: None,
        truncated_sections: Vec::new(),
        masquerade_hint: None,
        forwarded_exports: Vec::new(),
        claimed_checksum: None,
        computed_checksum: None,
    };

    if bytes.len() < 64 || &bytes[0..2] != b"MZ" {
        return non_pe;
    }

    let Some(pe_off_raw) = read_u32_le(bytes, 0x3c) else {
        return non_pe;
    };
    let pe_off = pe_off_raw as usize;
    if pe_off.checked_add(24).is_none_or(|end| end > bytes.len())
        || &bytes[pe_off..pe_off + 4] != b"PE\0\0"
    {
        return non_pe;
    }

    let coff_off = pe_off + 4;
    let machine = read_u16_le(bytes, coff_off).unwrap_or(0);
    let num_sections = read_u16_le(bytes, coff_off + 2).unwrap_or(0) as usize;
    let compile_timestamp = read_u32_le(bytes, coff_off + 4).filter(|&ts| ts != 0);
    let opt_size = read_u16_le(bytes, coff_off + 16).unwrap_or(0) as usize;
    let characteristics = read_u16_le(bytes, coff_off + 18).unwrap_or(0);

    let arch = match machine {
        0x014c => "x86 (32-bit)".to_string(),
        0x8664 => "x64 (64-bit)".to_string(),
        0xaa64 => "ARM64".to_string(),
        other => format!("unknown(0x{other:04x})"),
    };
    let is_dll = (characteristics & 0x2000) != 0;

    let opt_off = coff_off + 20;
    let opt_magic = read_u16_le(bytes, opt_off);
    let is_pe32_plus = opt_magic == Some(0x20b);
    let is_valid_opt = matches!(opt_magic, Some(0x10b) | Some(0x20b));
    let image_base = if is_pe32_plus && opt_size >= 32 {
        read_u64_le(bytes, opt_off + 24).unwrap_or(0)
    } else if !is_pe32_plus && is_valid_opt && opt_size >= 32 {
        read_u32_le(bytes, opt_off + 28).map_or(0, u64::from)
    } else {
        0
    };
    let entry_point_rva = if is_valid_opt && opt_size >= 20 {
        read_u32_le(bytes, opt_off + 16).unwrap_or(0)
    } else {
        0
    };
    let raw_dll_characteristics = if is_valid_opt && opt_size >= 72 {
        read_u16_le(bytes, opt_off + 70).unwrap_or(0)
    } else {
        0
    };
    let mitigations = PeSecurityMitigations {
        aslr: (raw_dll_characteristics & 0x0040) != 0,
        high_entropy_va: (raw_dll_characteristics & 0x0020) != 0,
        dep_nx: (raw_dll_characteristics & 0x0100) != 0,
        cfg: (raw_dll_characteristics & 0x4000) != 0,
        no_seh: (raw_dll_characteristics & 0x0400) != 0,
        raw_dll_characteristics,
    };
    let subsystem_offset = is_valid_opt.then_some(opt_off + 68);
    let subsystem_code = subsystem_offset
        .and_then(|off| read_u16_le(bytes, off))
        .unwrap_or(0);
    let subsystem = match subsystem_code {
        1 => "Native".to_string(),
        2 => "Windows GUI".to_string(),
        3 => "Windows CUI (Console)".to_string(),
        other => format!("Subsystem({other})"),
    };

    let dd_layout = match opt_magic {
        Some(0x10b) => Some((opt_off + 96, read_u32_le(bytes, opt_off + 92).unwrap_or(0))),
        Some(0x20b) => Some((
            opt_off + 112,
            read_u32_le(bytes, opt_off + 108).unwrap_or(0),
        )),
        _ => None,
    };
    let size_of_headers = read_u32_le(bytes, opt_off + 60).unwrap_or(0);

    let Some(sec_table_off) = opt_off.checked_add(opt_size) else {
        return non_pe;
    };

    // Cap section iteration to avoid malformed header amplification.
    let capped_sections = num_sections.min(96);
    let mut sections = Vec::with_capacity(capped_sections);
    let mut spans = Vec::with_capacity(capped_sections);
    for i in 0..capped_sections {
        let Some(off) = sec_table_off.checked_add(i * 40) else {
            break;
        };
        if off + 40 > bytes.len() {
            break;
        }
        let name_bytes = &bytes[off..off + 8];
        let name = String::from_utf8_lossy(name_bytes)
            .trim_end_matches('\0')
            .to_string();
        let virtual_size = read_u32_le(bytes, off + 8).unwrap_or(0);
        let virtual_address = read_u32_le(bytes, off + 12).unwrap_or(0);
        let raw_size = read_u32_le(bytes, off + 16).unwrap_or(0);
        let raw_ptr = read_u32_le(bytes, off + 20).unwrap_or(0);
        let sec_chars = read_u32_le(bytes, off + 36).unwrap_or(0);

        let raw_ptr_usize = raw_ptr as usize;
        let sec_entropy = if raw_size > 0 && raw_ptr_usize < bytes.len() {
            let end = raw_ptr_usize
                .saturating_add(raw_size as usize)
                .min(bytes.len());
            shannon_entropy(&bytes[raw_ptr_usize..end])
        } else {
            0.0
        };

        spans.push(RawSectionSpan {
            virtual_address,
            raw_size,
            raw_ptr,
        });
        sections.push(PeSectionInfo {
            name,
            virtual_size,
            raw_size,
            entropy: sec_entropy,
            executable: (sec_chars & 0x2000_0000) != 0,
            writable: (sec_chars & 0x8000_0000) != 0,
        });
    }

    let header_limit = if size_of_headers > 0 {
        size_of_headers
    } else {
        spans
            .iter()
            .filter(|s| s.virtual_address > 0)
            .map(|s| s.virtual_address)
            .min()
            .unwrap_or(bytes.len() as u32)
    };

    let opt_end = sec_table_off.min(bytes.len());
    let imports = if let Some((dd_base, num_dd)) = dd_layout
        && num_dd >= 2
        && dd_base + 16 <= opt_end
    {
        match read_u32_le(bytes, dd_base + 8) {
            Some(import_rva) if import_rva != 0 => {
                parse_imports(bytes, &spans, header_limit, import_rva, is_pe32_plus)
            }
            _ => Vec::new(),
        }
    } else {
        Vec::new()
    };
    let delay_imports = if let Some((dd_base, num_dd)) = dd_layout
        && num_dd >= 14
        && dd_base + 112 <= opt_end
    {
        match read_u32_le(bytes, dd_base + 104) {
            Some(delay_rva) if delay_rva != 0 => parse_delay_imports(
                bytes,
                &spans,
                header_limit,
                delay_rva,
                is_pe32_plus,
                image_base,
            ),
            _ => Vec::new(),
        }
    } else {
        Vec::new()
    };

    let pdb_path = parse_pdb_path(bytes, &spans, header_limit, dd_layout, opt_end);
    let (export_dll_name, exports, forwarded_exports) = if let Some((dd_base, num_dd)) = dd_layout
        && num_dd >= 1
        && dd_base + 8 <= opt_end
    {
        match (
            read_u32_le(bytes, dd_base),
            read_u32_le(bytes, dd_base + 4).unwrap_or(0),
        ) {
            (Some(export_rva), export_size) if export_rva != 0 => {
                parse_exports(bytes, &spans, header_limit, export_rva, export_size)
            }
            _ => (None, Vec::new(), Vec::new()),
        }
    } else {
        (None, Vec::new(), Vec::new())
    };
    let (claimed_checksum, computed_checksum) = if is_valid_opt && opt_size >= 68 {
        let checksum_off = opt_off + 64;
        let claimed = read_u32_le(bytes, checksum_off).filter(|&c| c != 0);
        let computed = claimed.and_then(|_| compute_pe_checksum(bytes, checksum_off));
        (claimed, computed)
    } else {
        (None, None)
    };
    let (has_authenticode, authenticode_signer) = if let Some((dd_base, num_dd)) = dd_layout
        && num_dd >= 5
        && dd_base + 40 <= opt_end
    {
        let cert_off = read_u32_le(bytes, dd_base + 32).unwrap_or(0) as usize;
        let cert_size = read_u32_le(bytes, dd_base + 36).unwrap_or(0);
        // Security Directory uses a file offset (not RVA) and WIN_CERTIFICATE header is >= 8 bytes.
        let valid = cert_off != 0
            && cert_size >= 8
            && cert_off
                .checked_add(cert_size as usize)
                .is_some_and(|end| end <= bytes.len());
        let signer = if valid {
            extract_authenticode_signer(bytes, cert_off, cert_size)
        } else {
            None
        };
        (valid, signer)
    } else {
        (false, None)
    };
    let physical_header_end = if size_of_headers > 0 {
        size_of_headers as usize
    } else {
        sec_table_off.saturating_add(sections.len() * 40)
    };
    let max_section_end = spans
        .iter()
        .filter(|s| s.raw_size > 0)
        .map(|s| (s.raw_ptr as usize).saturating_add(s.raw_size as usize))
        .max()
        .unwrap_or(physical_header_end)
        .max(physical_header_end)
        .min(bytes.len());
    let (overlay_bytes, overlay_entropy, overlay_payload_type) = if bytes.len() > max_section_end {
        let overlay_slice = &bytes[max_section_end..];
        (
            overlay_slice.len() as u64,
            shannon_entropy(overlay_slice),
            detect_overlay_payload_type(overlay_slice),
        )
    } else {
        (0, 0.0, None)
    };

    let rwx_or_high_entropy =
        file_entropy >= 7.2 || sections.iter().any(|s| s.executable && s.entropy >= 7.2);
    let import_hash = compute_import_hash(&imports);
    let (rich_hash, rich_entries) = parse_rich_header(bytes, pe_off);
    let has_tls_callbacks = if let Some((dd_base, num_dd)) = dd_layout
        && num_dd >= 10
        && dd_base + 80 <= opt_end
    {
        let tls_rva = read_u32_le(bytes, dd_base + 72).unwrap_or(0);
        let tls_size = read_u32_le(bytes, dd_base + 76).unwrap_or(0);
        tls_rva != 0 && tls_size > 0
    } else {
        false
    };
    const PACKER_SECTIONS: &[&str] = &[
        "upx",
        ".aspack",
        ".adata",
        ".themida",
        ".vmp",
        ".mpress",
        ".enigma",
        ".petite",
        ".nsp",
        ".fsg",
        ".mew",
        ".pecompact",
    ];
    let packer_sections: Vec<String> = sections
        .iter()
        .filter(|s| {
            let lower = s.name.trim().to_ascii_lowercase();
            !lower.is_empty() && PACKER_SECTIONS.iter().any(|p| lower.starts_with(p))
        })
        .map(|s| s.name.clone())
        .collect();
    let timestomp_hint = compile_timestamp.and_then(|ts| {
        if ts == 0x2a42_5e19 {
            Some("Delphi classic forged timestamp (0x2a425e19)".to_string())
        } else if ts < 788_918_400 {
            Some(format!("Pre-1995 suspicious timestamp ({ts})"))
        } else if ts > 2_051_222_400 {
            Some(format!("Future (>2035) forged timestamp ({ts})"))
        } else {
            None
        }
    });

    let version_info = extract_pe_version_info(bytes, &sections, &spans);
    let is_dotnet = if let Some((dd_base, num_dd)) = dd_layout
        && num_dd >= 15
        && dd_base + 120 <= opt_end
    {
        let clr_rva = read_u32_le(bytes, dd_base + 112).unwrap_or(0);
        let clr_size = read_u32_le(bytes, dd_base + 116).unwrap_or(0);
        clr_rva != 0 && clr_size > 0
    } else {
        false
    };

    let (ep_section, ep_outside_code_section) = if entry_point_rva == 0 || sections.is_empty() {
        (None, false)
    } else if let Some((_, sec)) = spans.iter().zip(sections.iter()).find(|(span, sec)| {
        let span_size = sec.virtual_size.max(sec.raw_size);
        span_size > 0
            && entry_point_rva >= span.virtual_address
            && entry_point_rva < span.virtual_address.saturating_add(span_size)
    }) {
        (Some(sec.name.clone()), !sec.executable)
    } else {
        (None, true)
    };
    let rwx_sections: Vec<String> = sections
        .iter()
        .filter(|s| s.executable && s.writable)
        .map(|s| s.name.clone())
        .collect();
    let truncated_sections: Vec<String> = sections
        .iter()
        .zip(spans.iter())
        .filter(|(_, span)| {
            span.raw_size > 0
                && (span.raw_ptr as usize)
                    .checked_add(span.raw_size as usize)
                    .is_none_or(|end| end > bytes.len())
        })
        .map(|(sec, _)| sec.name.clone())
        .collect();
    let masquerade_hint = detect_masquerade_hint(
        has_authenticode,
        authenticode_signer.as_deref(),
        version_info.as_ref(),
    );

    PeMetadata {
        is_pe: true,
        arch,
        is_dll,
        subsystem,
        file_entropy,
        high_entropy_packed_hint: rwx_or_high_entropy,
        sections,
        compile_timestamp,
        pdb_path,
        imports,
        delay_imports,
        import_hash,
        export_dll_name,
        exports,
        has_authenticode,
        authenticode_signer,
        overlay_bytes,
        overlay_entropy,
        rich_hash,
        rich_entries,
        has_tls_callbacks,
        packer_sections,
        timestomp_hint,
        version_info,
        is_dotnet,
        mitigations,
        ep_section,
        ep_outside_code_section,
        rwx_sections,
        overlay_payload_type,
        truncated_sections,
        masquerade_hint,
        forwarded_exports,
        claimed_checksum,
        computed_checksum,
    }
}

/// Compute Microsoft PE `IMAGEHLP` checksum over `bytes` skipping the 4-byte `CheckSum` field.
pub fn compute_pe_checksum(bytes: &[u8], checksum_offset: usize) -> Option<u32> {
    if bytes.is_empty() || bytes.len() > 64 * 1024 * 1024 || checksum_offset + 4 > bytes.len() {
        return None;
    }
    let mut sum: u64 = 0;
    let mut i = 0usize;
    while i < bytes.len() {
        if i == checksum_offset || i == checksum_offset + 2 {
            i += 2;
            continue;
        }
        let lo = bytes[i];
        let hi = if i + 1 < bytes.len() && i + 1 != checksum_offset && i + 1 != checksum_offset + 2
        {
            bytes[i + 1]
        } else {
            0
        };
        let word = u64::from(u16::from_le_bytes([lo, hi]));
        sum += word;
        sum = (sum & 0xffff) + (sum >> 16);
        i += 2;
    }
    sum = (sum & 0xffff) + (sum >> 16);
    Some((sum as u32).wrapping_add(bytes.len() as u32))
}

fn detect_overlay_payload_type(overlay: &[u8]) -> Option<String> {
    if overlay.len() < 4 {
        return None;
    }
    if overlay.starts_with(b"MZ")
        && overlay.len() >= 64
        && let Some(pe_off) = read_u32_le(overlay, 0x3c)
        && let Some(off) = usize::try_from(pe_off).ok()
        && overlay.get(off..off + 4) == Some(b"PE\0\0".as_slice())
    {
        return Some("Embedded PE (MZ)".to_string());
    }
    if overlay.starts_with(b"PK\x03\x04") {
        return Some("Embedded ZIP/OOXML Archive (PK)".to_string());
    }
    if overlay.starts_with(b"MSCF") {
        return Some("Embedded Microsoft Cabinet (MSCF)".to_string());
    }
    if overlay.starts_with(b"7z\xbc\xaf\x27\x1c") {
        return Some("Embedded 7-Zip Archive".to_string());
    }
    if overlay.starts_with(b"Rar!\x1a\x07") {
        return Some("Embedded RAR Archive".to_string());
    }
    if overlay.starts_with(b"\x1f\x8b\x08") {
        return Some("Embedded GZip Stream".to_string());
    }
    None
}

fn read_x509_attr_strings(blob: &[u8], attr_subid: u8) -> Vec<String> {
    let oid = [0x06u8, 0x03, 0x55, 0x04, attr_subid];
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + oid.len() + 3 <= blob.len() && out.len() < 24 {
        let Some(rel) = blob[pos..].windows(oid.len()).position(|w| w == oid) else {
            break;
        };
        let tag_off = pos + rel + oid.len();
        pos = pos + rel + 1;
        let Some(&tag) = blob.get(tag_off) else {
            break;
        };
        let Some(&len_byte) = blob.get(tag_off + 1) else {
            break;
        };
        let str_len = usize::from(len_byte);
        if !(2..=120).contains(&str_len) {
            continue;
        }
        let Some(val) = blob.get(tag_off + 2..tag_off + 2 + str_len) else {
            continue;
        };
        let parsed = match tag {
            0x0c | 0x13 | 0x14 | 0x16 => String::from_utf8(val.to_vec()).ok(),
            0x1e if str_len.is_multiple_of(2) => {
                let units: Vec<u16> = val
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|p| u16::from_be_bytes(*p))
                    .collect();
                String::from_utf16(&units).ok()
            }
            _ => None,
        };
        if let Some(text) = parsed {
            let clean = text.trim();
            if clean.len() >= 2
                && clean.chars().all(|c| !c.is_control() && c != '\u{fffd}')
                && !out.iter().any(|existing| existing == clean)
            {
                out.push(clean.to_string());
            }
        }
    }
    out
}

/// Extract leaf Authenticode signer CommonName / Organization from bounded `WIN_CERTIFICATE` DER bytes.
fn extract_authenticode_signer(bytes: &[u8], cert_off: usize, cert_size: u32) -> Option<String> {
    let end = cert_off.checked_add(cert_size as usize)?.min(bytes.len());
    let body_start = cert_off.checked_add(8)?;
    if body_start >= end {
        return None;
    }
    let slice = &bytes[body_start..end.min(body_start + 512 * 1024)];
    let is_ca_or_ts = |s: &str| {
        let lower = s.to_ascii_lowercase();
        lower.contains("root")
            || lower.contains("authority")
            || lower.contains("timestamp")
            || lower.contains("pca")
            || lower.ends_with(" ca")
    };
    let cns = read_x509_attr_strings(slice, 0x03);
    if let Some(leaf_cn) = cns.iter().rfind(|c| !is_ca_or_ts(c)) {
        return Some(leaf_cn.clone());
    }
    if let Some(any_cn) = cns.last() {
        return Some(any_cn.clone());
    }
    let orgs = read_x509_attr_strings(slice, 0x0a);
    orgs.iter()
        .rfind(|o| !is_ca_or_ts(o))
        .or_else(|| orgs.last())
        .cloned()
}

fn detect_masquerade_hint(
    has_authenticode: bool,
    authenticode_signer: Option<&str>,
    version_info: Option<&PeVersionInfo>,
) -> Option<String> {
    let vi = version_info?;
    if has_authenticode {
        if let (Some(company), Some(signer)) = (&vi.company_name, authenticode_signer) {
            let comp_lower = company.to_ascii_lowercase();
            let signer_lower = signer.to_ascii_lowercase();
            if (comp_lower.contains("microsoft corporation")
                || comp_lower.contains("microsoft windows"))
                && !signer_lower.contains("microsoft")
            {
                return Some(format!(
                    "Signed PE claims CompanyName '{}' but Authenticode signer is '{}'",
                    company.trim(),
                    signer
                ));
            }
        }
        return None;
    }
    const SYSTEM_BINARIES: &[&str] = &[
        "svchost.exe",
        "lsass.exe",
        "csrss.exe",
        "smss.exe",
        "winlogon.exe",
        "services.exe",
        "explorer.exe",
        "spoolsv.exe",
        "taskhostw.exe",
        "conhost.exe",
        "rundll32.exe",
        "regsvr32.exe",
    ];
    if let Some(orig) = &vi.original_filename {
        let lower = orig.trim().to_ascii_lowercase();
        if SYSTEM_BINARIES.iter().any(|&sys| lower == sys) {
            return Some(format!(
                "Unsigned PE claims system OriginalFilename '{}'",
                orig.trim()
            ));
        }
    }
    if let Some(company) = &vi.company_name {
        let lower = company.to_ascii_lowercase();
        if lower.contains("microsoft corporation") || lower.contains("microsoft windows") {
            return Some(format!(
                "Unsigned PE claims CompanyName '{}'",
                company.trim()
            ));
        }
    }
    None
}

/// Safely extract UTF-16LE `StringFileInfo` metadata (`VS_VERSION_INFO`) from `.rsrc` or small PEs.
fn extract_pe_version_info(
    bytes: &[u8],
    sections: &[PeSectionInfo],
    spans: &[RawSectionSpan],
) -> Option<PeVersionInfo> {
    let slice: &[u8] = if let Some((_, span)) = sections
        .iter()
        .zip(spans.iter())
        .find(|(s, _)| s.name.eq_ignore_ascii_case(".rsrc"))
    {
        let start = (span.raw_ptr as usize).min(bytes.len());
        let len = (span.raw_size as usize).min(2 * 1024 * 1024);
        let end = start.saturating_add(len).min(bytes.len());
        &bytes[start..end]
    } else if bytes.len() <= 256 * 1024 {
        bytes
    } else {
        return None;
    };

    let info = PeVersionInfo {
        company_name: read_version_string(slice, "CompanyName"),
        file_description: read_version_string(slice, "FileDescription"),
        original_filename: read_version_string(slice, "OriginalFilename"),
        product_name: read_version_string(slice, "ProductName"),
        file_version: read_version_string(slice, "FileVersion"),
    };
    (!info.is_empty()).then_some(info)
}

fn read_version_string(slice: &[u8], key: &str) -> Option<String> {
    let mut key_utf16 = Vec::with_capacity((key.len() + 1) * 2);
    for unit in key.encode_utf16() {
        key_utf16.extend_from_slice(&unit.to_le_bytes());
    }
    key_utf16.extend_from_slice(&[0u8, 0u8]);

    let mut search_from = 0usize;
    while search_from + key_utf16.len() <= slice.len() {
        let Some(rel) = slice[search_from..]
            .windows(key_utf16.len())
            .position(|w| w == key_utf16.as_slice())
        else {
            break;
        };
        let key_off = search_from + rel;
        search_from = key_off + 2;

        // Inside a real VS_VERSION_INFO String struct, 6 bytes precede szKey:
        // wLength (u16), wValueLength (u16), wType (u16 = 1 for text).
        let mut max_units = 160usize;
        if key_off >= 6
            && let (Some(w_val_len), Some(w_type)) = (
                read_u16_le(slice, key_off - 4),
                read_u16_le(slice, key_off - 2),
            )
            && w_type == 1
        {
            if w_val_len == 0 {
                return None;
            }
            max_units = (w_val_len as usize).min(160);
        }

        let mut val_off = key_off + key_utf16.len();
        if val_off + 2 <= slice.len() && slice[val_off] == 0 && slice[val_off + 1] == 0 {
            val_off += 2;
        }
        let mut units = Vec::new();
        while units.len() < max_units && val_off + 2 <= slice.len() {
            let u = u16::from_le_bytes([slice[val_off], slice[val_off + 1]]);
            if u == 0 {
                break;
            }
            units.push(u);
            val_off += 2;
        }
        if units.is_empty() {
            continue;
        }
        let text = String::from_utf16_lossy(&units);
        let clean: String = text.chars().filter(|c| !c.is_control()).collect();
        let trimmed = clean.trim();
        if !trimmed.is_empty() && trimmed.chars().all(|c| !c.is_control() && c != '\u{fffd}') {
            return Some(trimmed.to_string());
        }
    }
    None
}

/// Parse DOS stub PE Rich Header (`DanS` .. `Rich` + XOR key) safely and hash decrypted payload.
fn parse_rich_header(bytes: &[u8], pe_off: usize) -> (Option<String>, Vec<PeRichEntry>) {
    let search_end = pe_off.min(bytes.len()).min(0x4000);
    if search_end <= 0x48 {
        return (None, Vec::new());
    }
    let Some(rel_rich) = bytes[0x40..search_end - 4]
        .windows(4)
        .position(|w| w == b"Rich")
    else {
        return (None, Vec::new());
    };
    let rich_pos = 0x40 + rel_rich;
    let Some(xor_key) = read_u32_le(bytes, rich_pos + 4) else {
        return (None, Vec::new());
    };

    let dans_magic_enc = u32::from_le_bytes(*b"DanS") ^ xor_key;
    let mut dans_pos = None;
    let mut scan = rich_pos.saturating_sub(4);
    while scan >= 0x40 {
        if read_u32_le(bytes, scan) == Some(dans_magic_enc) {
            dans_pos = Some(scan);
            break;
        }
        if scan < 4 {
            break;
        }
        scan -= 4;
    }
    let Some(start) = dans_pos else {
        return (None, Vec::new());
    };
    if rich_pos < start + 16 {
        return (None, Vec::new());
    }

    let enc = &bytes[start..rich_pos];
    let mut decrypted = Vec::with_capacity(enc.len());
    for chunk in enc.as_chunks::<4>().0 {
        let plain = u32::from_le_bytes(*chunk) ^ xor_key;
        decrypted.extend_from_slice(&plain.to_le_bytes());
    }
    let rich_hash = Some(encode_hex(&Sha256::digest(&decrypted)));

    let mut entries = Vec::new();
    for pair in decrypted[16..].as_chunks::<8>().0.iter().take(64) {
        let comp_id = u32::from_le_bytes([pair[0], pair[1], pair[2], pair[3]]);
        let count = u32::from_le_bytes([pair[4], pair[5], pair[6], pair[7]]);
        let prod_id = (comp_id >> 16) as u16;
        let build_id = (comp_id & 0xffff) as u16;
        if prod_id != 0 || count != 0 {
            entries.push(PeRichEntry {
                prod_id,
                build_id,
                count,
            });
        }
    }
    (rich_hash, entries)
}

/// Parse PE Data Directory `[0]` Export Address Table (EAT) safely, including forwarded exports.
fn parse_exports(
    bytes: &[u8],
    spans: &[RawSectionSpan],
    header_limit: u32,
    export_rva: u32,
    export_size: u32,
) -> (Option<String>, Vec<String>, Vec<String>) {
    let Some(dir_off) = rva_to_offset(spans, header_limit, export_rva, bytes.len()) else {
        return (None, Vec::new(), Vec::new());
    };
    if dir_off + 40 > bytes.len() {
        return (None, Vec::new(), Vec::new());
    }
    let name_rva = read_u32_le(bytes, dir_off + 12).unwrap_or(0);
    let dll_name = if name_rva != 0 {
        rva_to_offset(spans, header_limit, name_rva, bytes.len())
            .and_then(|off| read_cstr_bounded(bytes, off, 128))
    } else {
        None
    };
    let num_funcs = read_u32_le(bytes, dir_off + 20).unwrap_or(0) as usize;
    let num_names = read_u32_le(bytes, dir_off + 24).unwrap_or(0).min(128) as usize;
    let addr_of_funcs_rva = read_u32_le(bytes, dir_off + 28).unwrap_or(0);
    let addr_of_names_rva = read_u32_le(bytes, dir_off + 32).unwrap_or(0);
    let addr_of_ords_rva = read_u32_le(bytes, dir_off + 36).unwrap_or(0);

    let funcs_off = (addr_of_funcs_rva != 0)
        .then(|| rva_to_offset(spans, header_limit, addr_of_funcs_rva, bytes.len()))
        .flatten();
    let ords_off = (addr_of_ords_rva != 0)
        .then(|| rva_to_offset(spans, header_limit, addr_of_ords_rva, bytes.len()))
        .flatten();

    let mut exports = Vec::with_capacity(num_names);
    let mut forwarded = Vec::new();
    let export_end = export_rva.saturating_add(export_size);
    if num_names > 0
        && addr_of_names_rva != 0
        && let Some(names_off) = rva_to_offset(spans, header_limit, addr_of_names_rva, bytes.len())
    {
        for i in 0..num_names {
            let Some(entry_off) = names_off.checked_add(i * 4) else {
                break;
            };
            let Some(fn_rva) = read_u32_le(bytes, entry_off) else {
                break;
            };
            if let Some(fn_off) = rva_to_offset(spans, header_limit, fn_rva, bytes.len())
                && let Some(fn_name) = read_cstr_bounded(bytes, fn_off, 128)
            {
                if export_size > 0
                    && let (Some(f_base), Some(o_base)) = (funcs_off, ords_off)
                    && let Some(ord_off) = o_base.checked_add(i * 2)
                    && let Some(ord_idx) = read_u16_le(bytes, ord_off).map(usize::from)
                    && ord_idx < num_funcs
                    && let Some(f_entry_off) = f_base.checked_add(ord_idx * 4)
                    && let Some(code_rva) = read_u32_le(bytes, f_entry_off)
                    && code_rva >= export_rva
                    && code_rva < export_end
                    && let Some(fwd_off) = rva_to_offset(spans, header_limit, code_rva, bytes.len())
                    && let Some(fwd_target) = read_cstr_bounded(bytes, fwd_off, 160)
                    && forwarded.len() < 64
                {
                    forwarded.push(format!("{fn_name} -> {fwd_target}"));
                }
                exports.push(fn_name);
            }
        }
    }
    (dll_name, exports, forwarded)
}

/// Computes a deterministic SHA-256 import hash over normalized `dll.function` pairs.
fn compute_import_hash(imports: &[PeImportDll]) -> Option<String> {
    let mut tokens = Vec::new();
    for dll_entry in imports {
        let lower_dll = dll_entry.dll.trim().to_ascii_lowercase();
        let stem = lower_dll
            .strip_suffix(".dll")
            .or_else(|| lower_dll.strip_suffix(".sys"))
            .or_else(|| lower_dll.strip_suffix(".ocx"))
            .unwrap_or(&lower_dll);
        if stem.is_empty() {
            continue;
        }
        for func in &dll_entry.functions {
            let trimmed = func.trim().to_ascii_lowercase();
            if !trimmed.is_empty() {
                tokens.push(format!("{stem}.{trimmed}"));
            }
        }
    }
    if tokens.is_empty() {
        return None;
    }
    let digest = Sha256::digest(tokens.join(",").as_bytes());
    Some(encode_hex(&digest))
}

fn rva_to_offset(
    spans: &[RawSectionSpan],
    header_limit: u32,
    rva: u32,
    file_len: usize,
) -> Option<usize> {
    for span in spans {
        if rva >= span.virtual_address {
            let delta = rva - span.virtual_address;
            if delta < span.raw_size {
                let off = span.raw_ptr.checked_add(delta)? as usize;
                if off < file_len {
                    return Some(off);
                }
            }
        }
    }
    if rva < header_limit && (rva as usize) < file_len {
        return Some(rva as usize);
    }
    None
}

fn read_cstr_bounded(bytes: &[u8], offset: usize, max_len: usize) -> Option<String> {
    if offset >= bytes.len() {
        return None;
    }
    let slice = &bytes[offset..bytes.len().min(offset + max_len)];
    let mut end = 0usize;
    while end < slice.len() {
        let b = slice[end];
        if b == 0 {
            break;
        }
        if !(0x20..=0x7e).contains(&b) {
            return None;
        }
        end += 1;
    }
    if end == 0 {
        return None;
    }
    std::str::from_utf8(&slice[..end]).ok().map(str::to_string)
}

fn read_thunk_functions(
    bytes: &[u8],
    spans: &[RawSectionSpan],
    header_limit: u32,
    thunk_rva: u32,
    is_pe32_plus: bool,
    va_base: Option<u64>,
    total_funcs: &mut usize,
) -> Vec<String> {
    let mut functions = Vec::new();
    let Some(thunk_base) = rva_to_offset(spans, header_limit, thunk_rva, bytes.len()) else {
        return functions;
    };
    let stride = if is_pe32_plus { 8 } else { 4 };
    for t_idx in 0..128usize {
        if *total_funcs >= 512 {
            break;
        }
        let Some(t_off) = thunk_base.checked_add(t_idx * stride) else {
            break;
        };
        let val = if is_pe32_plus {
            read_u64_le(bytes, t_off)
        } else {
            read_u32_le(bytes, t_off).map(u64::from)
        };
        let Some(thunk_val) = val else {
            break;
        };
        if thunk_val == 0 {
            break;
        }
        let is_ordinal = if is_pe32_plus {
            (thunk_val & (1u64 << 63)) != 0
        } else {
            (thunk_val & 0x8000_0000) != 0
        };
        if is_ordinal {
            functions.push(format!("Ordinal#{}", thunk_val & 0xffff));
            *total_funcs += 1;
        } else {
            let hint_name_rva = if let Some(base) = va_base {
                let Some(delta) = thunk_val.checked_sub(base) else {
                    continue;
                };
                let Ok(rva) = u32::try_from(delta) else {
                    continue;
                };
                rva
            } else {
                (thunk_val & 0x7fff_ffff) as u32
            };
            if let Some(hn_off) = rva_to_offset(spans, header_limit, hint_name_rva, bytes.len())
                && let Some(fn_name) = read_cstr_bounded(bytes, hn_off + 2, 128)
            {
                functions.push(fn_name);
                *total_funcs += 1;
            }
        }
    }
    functions
}

fn delay_addr_to_rva(addr: u32, uses_rva: bool, image_base: u64) -> Option<u32> {
    if addr == 0 {
        return None;
    }
    if uses_rva {
        Some(addr)
    } else {
        let delta = u64::from(addr).checked_sub(image_base)?;
        u32::try_from(delta).ok().filter(|&v| v != 0)
    }
}

/// Parse PE Data Directory `[13]` Delay-Load Import Descriptor table safely within bounds.
fn parse_delay_imports(
    bytes: &[u8],
    spans: &[RawSectionSpan],
    header_limit: u32,
    delay_rva: u32,
    is_pe32_plus: bool,
    image_base: u64,
) -> Vec<PeImportDll> {
    let Some(base_off) = rva_to_offset(spans, header_limit, delay_rva, bytes.len()) else {
        return Vec::new();
    };
    let mut dlls = Vec::new();
    let mut total_funcs = 0usize;

    for idx in 0..64usize {
        if total_funcs >= 512 {
            break;
        }
        let Some(desc_off) = base_off.checked_add(idx * 32) else {
            break;
        };
        if desc_off + 32 > bytes.len() {
            break;
        }
        let gr_attrs = read_u32_le(bytes, desc_off).unwrap_or(0);
        let dll_name_addr = read_u32_le(bytes, desc_off + 4).unwrap_or(0);
        let iat_addr = read_u32_le(bytes, desc_off + 12).unwrap_or(0);
        let int_addr = read_u32_le(bytes, desc_off + 16).unwrap_or(0);
        if dll_name_addr == 0 && iat_addr == 0 && int_addr == 0 {
            break;
        }

        let uses_rva = (gr_attrs & 1) != 0;
        let Some(name_rva) = delay_addr_to_rva(dll_name_addr, uses_rva, image_base) else {
            continue;
        };
        let Some(name_off) = rva_to_offset(spans, header_limit, name_rva, bytes.len()) else {
            continue;
        };
        let Some(dll) = read_cstr_bounded(bytes, name_off, 128) else {
            continue;
        };

        let thunk_addr = if int_addr != 0 { int_addr } else { iat_addr };
        let functions = if let Some(thunk_rva) = delay_addr_to_rva(thunk_addr, uses_rva, image_base)
        {
            read_thunk_functions(
                bytes,
                spans,
                header_limit,
                thunk_rva,
                is_pe32_plus,
                (!uses_rva).then_some(image_base),
                &mut total_funcs,
            )
        } else {
            Vec::new()
        };
        dlls.push(PeImportDll { dll, functions });
    }
    dlls
}

fn parse_imports(
    bytes: &[u8],
    spans: &[RawSectionSpan],
    header_limit: u32,
    import_rva: u32,
    is_pe32_plus: bool,
) -> Vec<PeImportDll> {
    let Some(base_off) = rva_to_offset(spans, header_limit, import_rva, bytes.len()) else {
        return Vec::new();
    };
    let mut dlls = Vec::new();
    let mut total_funcs = 0usize;

    for idx in 0..64usize {
        if total_funcs >= 512 {
            break;
        }
        let Some(desc_off) = base_off.checked_add(idx * 20) else {
            break;
        };
        if desc_off + 20 > bytes.len() {
            break;
        }
        let orig_first_thunk = read_u32_le(bytes, desc_off).unwrap_or(0);
        let name_rva = read_u32_le(bytes, desc_off + 12).unwrap_or(0);
        let first_thunk = read_u32_le(bytes, desc_off + 16).unwrap_or(0);
        if orig_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
            break;
        }

        let Some(name_off) = rva_to_offset(spans, header_limit, name_rva, bytes.len()) else {
            continue;
        };
        let Some(dll) = read_cstr_bounded(bytes, name_off, 128) else {
            continue;
        };

        let thunk_rva = if orig_first_thunk != 0 {
            orig_first_thunk
        } else {
            first_thunk
        };
        let functions = if thunk_rva != 0 {
            read_thunk_functions(
                bytes,
                spans,
                header_limit,
                thunk_rva,
                is_pe32_plus,
                None,
                &mut total_funcs,
            )
        } else {
            Vec::new()
        };
        dlls.push(PeImportDll { dll, functions });
    }
    dlls
}

fn parse_pdb_path(
    bytes: &[u8],
    spans: &[RawSectionSpan],
    header_limit: u32,
    dd_layout: Option<(usize, u32)>,
    opt_end: usize,
) -> Option<String> {
    if let Some((dd_base, num_dd)) = dd_layout
        && num_dd >= 7
        && dd_base + 56 <= opt_end
    {
        let debug_rva = read_u32_le(bytes, dd_base + 48).unwrap_or(0);
        let debug_size = read_u32_le(bytes, dd_base + 52).unwrap_or(0);
        if debug_rva != 0
            && debug_size >= 28
            && let Some(dbg_base) = rva_to_offset(spans, header_limit, debug_rva, bytes.len())
        {
            let entries = ((debug_size as usize) / 28).min(8);
            for i in 0..entries {
                let off = dbg_base + i * 28;
                if off + 28 > bytes.len() {
                    break;
                }
                let dbg_type = read_u32_le(bytes, off + 12).unwrap_or(0);
                let ptr_raw = read_u32_le(bytes, off + 24).unwrap_or(0) as usize;
                if dbg_type == 2
                    && ptr_raw + 25 <= bytes.len()
                    && &bytes[ptr_raw..ptr_raw + 4] == b"RSDS"
                    && let Some(pdb) = read_cstr_bounded(bytes, ptr_raw + 24, 260)
                {
                    return Some(pdb);
                }
            }
        }
    }
    None
}

fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice: [u8; 2] = bytes.get(offset..offset + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(slice))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice: [u8; 4] = bytes.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice: [u8; 8] = bytes.get(offset..offset + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(slice))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_pe64_header_safely() {
        let mut pe = vec![0u8; 512];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // x64
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes()); // optional hdr size
        pe[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes()); // PE32+
        pe[0x98 + 68..0x98 + 70].copy_from_slice(&3u16.to_le_bytes()); // CUI

        let sec_off = 0x98 + 0xf0;
        pe[sec_off..sec_off + 5].copy_from_slice(b".text");
        pe[sec_off + 36..sec_off + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

        let meta = inspect_pe_bytes(&pe);
        assert!(meta.is_pe);
        assert_eq!(meta.arch, "x64 (64-bit)");
        assert_eq!(meta.subsystem, "Windows CUI (Console)");
        assert_eq!(meta.sections.len(), 1);
        assert!(meta.sections[0].executable);
        assert!(!meta.sections[0].writable);
    }

    #[test]
    fn parses_pe64_iat_timestamp_pdb_and_survives_malformed_rvas() {
        let mut pe = vec![0u8; 0x800];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        pe[0x88..0x8c].copy_from_slice(&0x6743_1234u32.to_le_bytes()); // TimeDateStamp
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes()); // OptionalHeader size
        pe[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes()); // PE32+
        pe[0x98 + 60..0x98 + 64].copy_from_slice(&0x400u32.to_le_bytes()); // SizeOfHeaders
        pe[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
        // Import Table RVA = 0x2000
        pe[0x98 + 112 + 8..0x98 + 112 + 12].copy_from_slice(&0x2000u32.to_le_bytes());
        // Debug Directory RVA = 0x2100, Size = 28
        pe[0x98 + 112 + 48..0x98 + 112 + 52].copy_from_slice(&0x2100u32.to_le_bytes());
        pe[0x98 + 112 + 52..0x98 + 112 + 56].copy_from_slice(&28u32.to_le_bytes());

        let sec_off = 0x98 + 0xf0;
        pe[sec_off..sec_off + 6].copy_from_slice(b".rdata");
        pe[sec_off + 8..sec_off + 12].copy_from_slice(&0x400u32.to_le_bytes()); // VirtualSize
        pe[sec_off + 12..sec_off + 16].copy_from_slice(&0x2000u32.to_le_bytes()); // VirtualAddress
        pe[sec_off + 16..sec_off + 20].copy_from_slice(&0x400u32.to_le_bytes()); // RawSize
        pe[sec_off + 20..sec_off + 24].copy_from_slice(&0x400u32.to_le_bytes()); // PointerToRawData

        // Import Descriptor at file offset 0x400 (RVA 0x2000)
        pe[0x400..0x404].copy_from_slice(&0x2030u32.to_le_bytes()); // OriginalFirstThunk
        pe[0x40c..0x410].copy_from_slice(&0x2050u32.to_le_bytes()); // Name RVA
        pe[0x410..0x414].copy_from_slice(&0x2030u32.to_le_bytes()); // FirstThunk
        pe[0x430..0x438].copy_from_slice(&0x2060u64.to_le_bytes()); // Thunk entry -> Hint/Name
        pe[0x450..0x45d].copy_from_slice(b"KERNEL32.dll\0");
        pe[0x462..0x471].copy_from_slice(b"VirtualAllocEx\0");

        // Debug Directory at file offset 0x500 (RVA 0x2100)
        pe[0x50c..0x510].copy_from_slice(&2u32.to_le_bytes()); // IMAGE_DEBUG_TYPE_CODEVIEW
        pe[0x510..0x514].copy_from_slice(&64u32.to_le_bytes());
        pe[0x518..0x51c].copy_from_slice(&0x540u32.to_le_bytes());
        pe[0x540..0x544].copy_from_slice(b"RSDS");
        let pdb = b"C:\\build\\sample.pdb\0";
        pe[0x558..0x558 + pdb.len()].copy_from_slice(pdb);

        let meta = inspect_pe_bytes(&pe);
        assert!(meta.is_pe);
        assert_eq!(meta.compile_timestamp, Some(0x6743_1234));
        assert_eq!(meta.pdb_path.as_deref(), Some("C:\\build\\sample.pdb"));
        assert_eq!(meta.imports.len(), 1);
        assert_eq!(meta.imports[0].dll, "KERNEL32.dll");
        assert_eq!(
            meta.imports[0].functions,
            vec!["VirtualAllocEx".to_string()]
        );
        assert!(meta.import_hash.is_some());
        assert_eq!(meta.import_hash.as_deref().map(str::len), Some(64));
        assert_eq!(
            meta.import_hash,
            compute_import_hash(&[PeImportDll {
                dll: "kernel32".to_string(),
                functions: vec!["virtualallocex".to_string()],
            }])
        );

        // Out-of-bounds Import RVA must never panic
        pe[0x98 + 112 + 8..0x98 + 112 + 12].copy_from_slice(&0xffff_ff00u32.to_le_bytes());
        let bad = inspect_pe_bytes(&pe);
        assert!(bad.imports.is_empty());
        assert!(bad.import_hash.is_none());
    }

    #[test]
    fn extracts_pe_version_info_from_utf16le_rsrc() {
        let mut pe = vec![0u8; 0x800];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        pe[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes());

        let sec_off = 0x98 + 0xf0;
        pe[sec_off..sec_off + 5].copy_from_slice(b".rsrc");
        pe[sec_off + 8..sec_off + 12].copy_from_slice(&0x300u32.to_le_bytes());
        pe[sec_off + 12..sec_off + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[sec_off + 16..sec_off + 20].copy_from_slice(&0x300u32.to_le_bytes());
        pe[sec_off + 20..sec_off + 24].copy_from_slice(&0x400u32.to_le_bytes());
        pe[sec_off + 36..sec_off + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());

        let mut rsrc = Vec::new();
        for (key, val) in [
            ("CompanyName", "FakeCorp Ltd"),
            ("OriginalFilename", "svchost.exe"),
            ("FileVersion", "1.2.3.4"),
        ] {
            let val_u16: Vec<u16> = val.encode_utf16().chain(std::iter::once(0)).collect();
            let key_u16: Vec<u16> = key.encode_utf16().chain(std::iter::once(0)).collect();
            let w_val_len = val_u16.len() as u16;
            rsrc.extend_from_slice(&0u16.to_le_bytes());
            rsrc.extend_from_slice(&w_val_len.to_le_bytes());
            rsrc.extend_from_slice(&1u16.to_le_bytes());
            for u in key_u16 {
                rsrc.extend_from_slice(&u.to_le_bytes());
            }
            while rsrc.len() % 4 != 0 {
                rsrc.push(0);
            }
            for u in val_u16 {
                rsrc.extend_from_slice(&u.to_le_bytes());
            }
            while rsrc.len() % 4 != 0 {
                rsrc.push(0);
            }
        }
        pe[0x400..0x400 + rsrc.len()].copy_from_slice(&rsrc);

        let meta = inspect_pe_bytes(&pe);
        let vi = meta.version_info.expect("version_info parsed");
        assert_eq!(vi.company_name.as_deref(), Some("FakeCorp Ltd"));
        assert_eq!(vi.original_filename.as_deref(), Some("svchost.exe"));
        assert_eq!(vi.file_version.as_deref(), Some("1.2.3.4"));
    }

    #[test]
    fn authenticode_rejects_out_of_bounds_cert_size() {
        let mut pe = vec![0u8; 0x400];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        pe[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes());
        pe[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());
        // Claim Security Directory starts inside file at 0x380, but size 0x1000 exceeds EOF (0x400).
        pe[0x98 + 112 + 32..0x98 + 112 + 36].copy_from_slice(&0x380u32.to_le_bytes());
        pe[0x98 + 112 + 36..0x98 + 112 + 40].copy_from_slice(&0x1000u32.to_le_bytes());

        let meta = inspect_pe_bytes(&pe);
        assert!(!meta.has_authenticode);
    }

    #[test]
    fn extracts_security_mitigations_rwx_and_entry_point_anomaly() {
        let mut pe = vec![0u8; 0x600];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&2u16.to_le_bytes()); // 2 sections
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        pe[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes());
        // EP inside .text (0x1000..0x1200), ASLR|DEP|CFG enabled (0x4140).
        pe[0x98 + 16..0x98 + 20].copy_from_slice(&0x1050u32.to_le_bytes());
        pe[0x98 + 70..0x98 + 72].copy_from_slice(&0x4140u16.to_le_bytes());

        let sec_off = 0x98 + 0xf0;
        pe[sec_off..sec_off + 5].copy_from_slice(b".text");
        pe[sec_off + 8..sec_off + 12].copy_from_slice(&0x200u32.to_le_bytes());
        pe[sec_off + 12..sec_off + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[sec_off + 36..sec_off + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

        let data_off = sec_off + 40;
        pe[data_off..data_off + 5].copy_from_slice(b".data");
        pe[data_off + 8..data_off + 12].copy_from_slice(&0x200u32.to_le_bytes());
        pe[data_off + 12..data_off + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        pe[data_off + 36..data_off + 40].copy_from_slice(&0xc000_0040u32.to_le_bytes());

        let clean_meta = inspect_pe_bytes(&pe);
        assert!(clean_meta.mitigations.aslr);
        assert!(clean_meta.mitigations.dep_nx);
        assert!(clean_meta.mitigations.cfg);
        assert_eq!(clean_meta.ep_section.as_deref(), Some(".text"));
        assert!(!clean_meta.ep_outside_code_section);
        assert!(clean_meta.rwx_sections.is_empty());

        // Move EP into non-executable .data and mark .text as RWX with mitigations stripped.
        pe[0x98 + 16..0x98 + 20].copy_from_slice(&0x2040u32.to_le_bytes());
        pe[0x98 + 70..0x98 + 72].copy_from_slice(&0u16.to_le_bytes());
        pe[sec_off + 36..sec_off + 40].copy_from_slice(&0xe000_0020u32.to_le_bytes());
        let susp_meta = inspect_pe_bytes(&pe);
        assert!(!susp_meta.mitigations.aslr);
        assert!(!susp_meta.mitigations.dep_nx);
        assert_eq!(susp_meta.ep_section.as_deref(), Some(".data"));
        assert!(susp_meta.ep_outside_code_section);
        assert_eq!(susp_meta.rwx_sections, vec![".text".to_string()]);
    }

    #[test]
    fn parses_pe64_delay_load_imports_and_survives_bad_rvas() {
        let mut pe = vec![0u8; 0x800];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        pe[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes());
        pe[0x98 + 60..0x98 + 64].copy_from_slice(&0x400u32.to_le_bytes());
        pe[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());
        // Data Directory [13] (Delay Import Descriptor) at dd_base + 104
        pe[0x98 + 112 + 104..0x98 + 112 + 108].copy_from_slice(&0x2000u32.to_le_bytes());
        pe[0x98 + 112 + 108..0x98 + 112 + 112].copy_from_slice(&64u32.to_le_bytes());

        let sec_off = 0x98 + 0xf0;
        pe[sec_off..sec_off + 6].copy_from_slice(b".rdata");
        pe[sec_off + 8..sec_off + 12].copy_from_slice(&0x400u32.to_le_bytes());
        pe[sec_off + 12..sec_off + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        pe[sec_off + 16..sec_off + 20].copy_from_slice(&0x400u32.to_le_bytes());
        pe[sec_off + 20..sec_off + 24].copy_from_slice(&0x400u32.to_le_bytes());

        // IMAGE_DELAYLOAD_DESCRIPTOR at 0x400 (RVA 0x2000): grAttrs=1 (RVA-based)
        pe[0x400..0x404].copy_from_slice(&1u32.to_le_bytes());
        pe[0x404..0x408].copy_from_slice(&0x2060u32.to_le_bytes()); // rvaDLLName
        pe[0x410..0x414].copy_from_slice(&0x2040u32.to_le_bytes()); // rvaINT
        // INT thunks at 0x440 (RVA 0x2040)
        pe[0x440..0x448].copy_from_slice(&0x2080u64.to_le_bytes());
        pe[0x448..0x450].copy_from_slice(&0x20a0u64.to_le_bytes());
        pe[0x460..0x46c].copy_from_slice(b"winhttp.dll\0");
        pe[0x482..0x48e].copy_from_slice(b"WinHttpOpen\0");
        pe[0x4a2..0x4b1].copy_from_slice(b"VirtualAllocEx\0");

        let meta = inspect_pe_bytes(&pe);
        assert_eq!(meta.delay_imports.len(), 1);
        assert_eq!(meta.delay_imports[0].dll, "winhttp.dll");
        assert_eq!(
            meta.delay_imports[0].functions,
            vec!["WinHttpOpen".to_string(), "VirtualAllocEx".to_string()]
        );
        assert!(meta.import_hash.is_none());

        // Out-of-bounds delay import RVA survives safely without panicking
        pe[0x98 + 112 + 104..0x98 + 112 + 108].copy_from_slice(&0xffff_ee00u32.to_le_bytes());
        let bad = inspect_pe_bytes(&pe);
        assert!(bad.delay_imports.is_empty());
    }

    #[test]
    fn detects_embedded_pe_overlay_and_unsigned_masquerading() {
        let mut pe = vec![0u8; 0x800];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        pe[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes());

        let sec_off = 0x98 + 0xf0;
        pe[sec_off..sec_off + 5].copy_from_slice(b".rsrc");
        pe[sec_off + 8..sec_off + 12].copy_from_slice(&0x300u32.to_le_bytes());
        pe[sec_off + 12..sec_off + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[sec_off + 16..sec_off + 20].copy_from_slice(&0x300u32.to_le_bytes());
        pe[sec_off + 20..sec_off + 24].copy_from_slice(&0x400u32.to_le_bytes());
        pe[sec_off + 36..sec_off + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());

        // Write spoofed Microsoft + svchost.exe VersionInfo into .rsrc (0x400..0x700)
        let mut rsrc = Vec::new();
        for (key, val) in [
            ("CompanyName", "Microsoft Corporation"),
            ("OriginalFilename", "svchost.exe"),
        ] {
            let val_u16: Vec<u16> = val.encode_utf16().chain(std::iter::once(0)).collect();
            let key_u16: Vec<u16> = key.encode_utf16().chain(std::iter::once(0)).collect();
            rsrc.extend_from_slice(&0u16.to_le_bytes());
            rsrc.extend_from_slice(&(val_u16.len() as u16).to_le_bytes());
            rsrc.extend_from_slice(&1u16.to_le_bytes());
            for u in key_u16 {
                rsrc.extend_from_slice(&u.to_le_bytes());
            }
            while rsrc.len() % 4 != 0 {
                rsrc.push(0);
            }
            for u in val_u16 {
                rsrc.extend_from_slice(&u.to_le_bytes());
            }
            while rsrc.len() % 4 != 0 {
                rsrc.push(0);
            }
        }
        pe[0x400..0x400 + rsrc.len()].copy_from_slice(&rsrc);

        // Append an embedded PE (MZ + PE\0\0) right after section end (0x700)
        pe[0x700..0x702].copy_from_slice(b"MZ");
        pe[0x73c..0x740].copy_from_slice(&0x40u32.to_le_bytes());
        pe[0x740..0x744].copy_from_slice(b"PE\0\0");

        let meta = inspect_pe_bytes(&pe);
        assert_eq!(
            meta.overlay_payload_type.as_deref(),
            Some("Embedded PE (MZ)")
        );
        assert!(
            meta.masquerade_hint
                .as_deref()
                .is_some_and(|h| h.contains("svchost.exe"))
        );
    }

    #[test]
    fn extracts_authenticode_signer_and_flags_mismatched_company() {
        let mut pe = vec![0u8; 0x900];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        pe[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes());
        pe[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());

        let sec_off = 0x98 + 0xf0;
        pe[sec_off..sec_off + 5].copy_from_slice(b".rsrc");
        pe[sec_off + 8..sec_off + 12].copy_from_slice(&0x200u32.to_le_bytes());
        pe[sec_off + 12..sec_off + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[sec_off + 16..sec_off + 20].copy_from_slice(&0x200u32.to_le_bytes());
        pe[sec_off + 20..sec_off + 24].copy_from_slice(&0x400u32.to_le_bytes());
        pe[sec_off + 36..sec_off + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());

        // Write Microsoft CompanyName inside .rsrc
        let mut rsrc = Vec::new();
        let val_u16: Vec<u16> = "Microsoft Corporation"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let key_u16: Vec<u16> = "CompanyName"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        rsrc.extend_from_slice(&0u16.to_le_bytes());
        rsrc.extend_from_slice(&(val_u16.len() as u16).to_le_bytes());
        rsrc.extend_from_slice(&1u16.to_le_bytes());
        for u in key_u16 {
            rsrc.extend_from_slice(&u.to_le_bytes());
        }
        while rsrc.len() % 4 != 0 {
            rsrc.push(0);
        }
        for u in val_u16 {
            rsrc.extend_from_slice(&u.to_le_bytes());
        }
        pe[0x400..0x400 + rsrc.len()].copy_from_slice(&rsrc);

        // Synthetic WIN_CERTIFICATE at 0x600 containing X.509 CN OID (2.5.4.3)
        let signer = b"Evil Fake Signer Ltd";
        let cert_len = (8 + 7 + signer.len()) as u32;
        pe[0x98 + 112 + 32..0x98 + 112 + 36].copy_from_slice(&0x600u32.to_le_bytes());
        pe[0x98 + 112 + 36..0x98 + 112 + 40].copy_from_slice(&cert_len.to_le_bytes());
        pe[0x600..0x604].copy_from_slice(&cert_len.to_le_bytes());
        pe[0x604..0x606].copy_from_slice(&0x0200u16.to_le_bytes());
        pe[0x606..0x608].copy_from_slice(&0x0002u16.to_le_bytes());
        pe[0x608..0x60f].copy_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, signer.len() as u8]);
        pe[0x60f..0x60f + signer.len()].copy_from_slice(signer);

        let meta = inspect_pe_bytes(&pe);
        assert!(meta.has_authenticode);
        assert_eq!(
            meta.authenticode_signer.as_deref(),
            Some("Evil Fake Signer Ltd")
        );
        assert!(
            meta.masquerade_hint
                .as_deref()
                .is_some_and(|h| h.contains("Evil Fake Signer Ltd"))
        );
    }

    #[test]
    fn parses_forwarded_exports_and_pe_checksum() {
        let mut pe = vec![0u8; 0x600];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        pe[0x98..0x9a].copy_from_slice(&0x020bu16.to_le_bytes());
        // Export Directory RVA=0x1000, size=0x120
        pe[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());
        pe[0x98 + 112..0x98 + 116].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[0x98 + 116..0x98 + 120].copy_from_slice(&0x120u32.to_le_bytes());

        let sec_off = 0x98 + 0xf0;
        pe[sec_off..sec_off + 6].copy_from_slice(b".edata");
        pe[sec_off + 8..sec_off + 12].copy_from_slice(&0x200u32.to_le_bytes());
        pe[sec_off + 12..sec_off + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        pe[sec_off + 16..sec_off + 20].copy_from_slice(&0x200u32.to_le_bytes());
        pe[sec_off + 20..sec_off + 24].copy_from_slice(&0x400u32.to_le_bytes());
        pe[sec_off + 36..sec_off + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());

        // Export Directory at 0x400 (RVA 0x1000)
        pe[0x40c..0x410].copy_from_slice(&0x1080u32.to_le_bytes()); // dll name
        pe[0x414..0x418].copy_from_slice(&1u32.to_le_bytes()); // NumberOfFunctions
        pe[0x418..0x41c].copy_from_slice(&1u32.to_le_bytes()); // NumberOfNames
        pe[0x41c..0x420].copy_from_slice(&0x1040u32.to_le_bytes()); // AddressOfFunctions
        pe[0x420..0x424].copy_from_slice(&0x1050u32.to_le_bytes()); // AddressOfNames
        pe[0x424..0x428].copy_from_slice(&0x1060u32.to_le_bytes()); // AddressOfNameOrdinals

        // Funcs[0] points inside [0x1000..0x1120) -> forwarder string at RVA 0x1090
        pe[0x440..0x444].copy_from_slice(&0x1090u32.to_le_bytes());
        pe[0x450..0x454].copy_from_slice(&0x1070u32.to_le_bytes()); // fn name RVA
        pe[0x460..0x462].copy_from_slice(&0u16.to_le_bytes()); // ordinal index 0
        pe[0x470..0x47c].copy_from_slice(b"StealthInit\0");
        pe[0x480..0x48a].copy_from_slice(b"proxy.dll\0");
        pe[0x490..0x4ab].copy_from_slice(b"NTDLL.RtlAllocateHeap\0\0\0\0\0\0");

        let real_sum = compute_pe_checksum(&pe, 0x98 + 64).unwrap();
        pe[0x98 + 64..0x98 + 68].copy_from_slice(&real_sum.to_le_bytes());

        let meta = inspect_pe_bytes(&pe);
        assert_eq!(meta.export_dll_name.as_deref(), Some("proxy.dll"));
        assert_eq!(meta.exports, vec!["StealthInit".to_string()]);
        assert_eq!(
            meta.forwarded_exports,
            vec!["StealthInit -> NTDLL.RtlAllocateHeap".to_string()]
        );
        assert_eq!(meta.claimed_checksum, Some(real_sum));
        assert_eq!(meta.computed_checksum, Some(real_sum));
    }

    #[test]
    fn extracts_elf64_and_macho_arm64_non_pe_headers() {
        let mut elf = vec![0u8; 64];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // 64-bit
        elf[5] = 1; // LE
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes()); // x86-64
        elf[24..32].copy_from_slice(&0x40_1000u64.to_le_bytes());
        elf[60..62].copy_from_slice(&28u16.to_le_bytes());

        let elf_meta = inspect_non_pe_binary_header(&elf).expect("elf header");
        assert_eq!(elf_meta.format, "ELF");
        assert_eq!(elf_meta.arch, "x86-64");
        assert_eq!(elf_meta.bits, 64);
        assert_eq!(elf_meta.kind, "Executable");
        assert_eq!(elf_meta.entry_point.as_deref(), Some("0x401000"));
        assert_eq!(elf_meta.section_count, 28);

        let mut macho = vec![0u8; 32];
        macho[..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        macho[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // arm64
        macho[12..16].copy_from_slice(&2u32.to_le_bytes()); // EXECUTE
        macho[16..20].copy_from_slice(&12u32.to_le_bytes()); // ncmds
        macho[24..28].copy_from_slice(&0x0020_0000u32.to_le_bytes()); // MH_PIE
        let macho_meta = inspect_non_pe_binary_header(&macho).expect("macho header");
        assert_eq!(macho_meta.format, "Mach-O");
        assert_eq!(macho_meta.arch, "arm64");
        assert!(macho_meta.notes.iter().any(|n| n == "PIE"));

        // Java .class (CAFEBABE + major=55) must not be misclassified as Fat Mach-O.
        let mut java = vec![0u8; 32];
        java[..4].copy_from_slice(&0xcafe_babeu32.to_be_bytes());
        java[6..8].copy_from_slice(&55u16.to_be_bytes());
        assert!(inspect_non_pe_binary_header(&java).is_none());
    }

    #[test]
    fn extracts_elf_security_mitigations_and_macho_load_commands() {
        let mut elf = vec![0u8; 256];
        elf[..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // 64-bit
        elf[5] = 1; // LE
        elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        elf[18..20].copy_from_slice(&0x3Eu16.to_le_bytes()); // x86-64
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff = 64
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize = 56
        elf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum = 2
        elf[60..62].copy_from_slice(&0u16.to_le_bytes()); // stripped shnum=0
        // Phdr[0]: PT_GNU_STACK (RW, NX enabled)
        elf[64..68].copy_from_slice(&0x6474_e551u32.to_le_bytes());
        elf[68..72].copy_from_slice(&6u32.to_le_bytes());
        // Phdr[1]: PT_GNU_RELRO
        elf[120..124].copy_from_slice(&0x6474_e552u32.to_le_bytes());
        elf[200..204].copy_from_slice(b"UPX!");

        let elf_meta = inspect_non_pe_binary_header(&elf).expect("elf mitigations");
        assert!(elf_meta.notes.iter().any(|n| n == "NX enabled"));
        assert!(elf_meta.notes.iter().any(|n| n == "RELRO"));
        assert!(elf_meta.notes.iter().any(|n| n == "UPX packed marker"));
        assert!(
            elf_meta
                .notes
                .iter()
                .any(|n| n == "Static binary (no PT_INTERP)")
        );

        let mut macho = vec![0u8; 96];
        macho[..4].copy_from_slice(&0xfeed_facfu32.to_le_bytes());
        macho[4..8].copy_from_slice(&0x0100_000cu32.to_le_bytes()); // arm64
        macho[12..16].copy_from_slice(&2u32.to_le_bytes()); // EXECUTE
        macho[16..20].copy_from_slice(&3u32.to_le_bytes()); // ncmds = 3
        // LC_ENCRYPTION_INFO_64 (cmd=0x2c, cmdsize=24, cryptid=1 at +16)
        macho[32..36].copy_from_slice(&0x2cu32.to_le_bytes());
        macho[36..40].copy_from_slice(&24u32.to_le_bytes());
        macho[48..52].copy_from_slice(&1u32.to_le_bytes());
        // LC_CODE_SIGNATURE (cmd=0x1d, cmdsize=16)
        macho[56..60].copy_from_slice(&0x1du32.to_le_bytes());
        macho[60..64].copy_from_slice(&16u32.to_le_bytes());
        // LC_UUID (cmd=0x1b, cmdsize=24)
        macho[72..76].copy_from_slice(&0x1bu32.to_le_bytes());
        macho[76..80].copy_from_slice(&24u32.to_le_bytes());
        macho[80..96].copy_from_slice(&[
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ]);

        let macho_meta = inspect_non_pe_binary_header(&macho).expect("macho load cmds");
        assert!(
            macho_meta
                .notes
                .iter()
                .any(|n| n == "Encrypted FairPlay segment")
        );
        assert!(macho_meta.notes.iter().any(|n| n == "LC_CODE_SIGNATURE"));
        assert!(
            macho_meta
                .notes
                .iter()
                .any(|n| n == "UUID: 00112233-4455-6677-8899-aabbccddeeff")
        );
    }
}
