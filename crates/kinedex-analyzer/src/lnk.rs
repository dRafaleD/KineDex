#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

const LNK_HEADER_SIZE: usize = 0x4C;
const LNK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

const FLAG_HAS_LINK_TARGET_ID_LIST: u32 = 1 << 0;
const FLAG_HAS_LINK_INFO: u32 = 1 << 1;
const FLAG_HAS_NAME: u32 = 1 << 2;
const FLAG_HAS_RELATIVE_PATH: u32 = 1 << 3;
const FLAG_HAS_WORKING_DIR: u32 = 1 << 4;
const FLAG_HAS_ARGUMENTS: u32 = 1 << 5;
const FLAG_HAS_ICON_LOCATION: u32 = 1 << 6;
const FLAG_IS_UNICODE: u32 = 1 << 7;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LnkMetadata {
    pub is_lnk: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relative_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon_location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub show_command: Option<String>,
}

impl LnkMetadata {
    /// Assemble extracted command/target fields into one normalized line for deobfuscation & static checks.
    pub fn combined_command(&self) -> String {
        [
            self.target_path.as_deref(),
            self.relative_path.as_deref(),
            self.arguments.as_deref(),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ")
    }
}

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let slice = bytes.get(off..off + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn sanitize_text(raw: &str, max_len: usize) -> Option<String> {
    let clean: String = raw
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(max_len)
        .collect();
    let trimmed = clean.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn read_ascii_cstr(slice: &[u8], off: usize, max_len: usize) -> Option<String> {
    let tail = slice.get(off..)?;
    let end = tail
        .iter()
        .take(max_len)
        .position(|&b| b == 0)
        .unwrap_or_else(|| tail.len().min(max_len));
    sanitize_text(&String::from_utf8_lossy(&tail[..end]), max_len)
}

fn read_utf16_cstr(slice: &[u8], off: usize, max_units: usize) -> Option<String> {
    let mut pos = off;
    let mut units = Vec::new();
    while units.len() < max_units && pos + 2 <= slice.len() {
        let u = u16::from_le_bytes([slice[pos], slice[pos + 1]]);
        if u == 0 {
            break;
        }
        units.push(u);
        pos += 2;
    }
    sanitize_text(&String::from_utf16_lossy(&units), max_units)
}

fn parse_link_info_target(block: &[u8]) -> Option<String> {
    if block.len() < 28 {
        return None;
    }
    let hdr_size = read_u32_le(block, 4)? as usize;
    let info_flags = read_u32_le(block, 8)?;
    if (info_flags & 1) == 0 {
        return None;
    }
    if hdr_size >= 36 && block.len() >= 36 {
        let uni_base = read_u32_le(block, 28).unwrap_or(0) as usize;
        let uni_suffix = read_u32_le(block, 32).unwrap_or(0) as usize;
        if uni_base > 0
            && let Some(base) = read_utf16_cstr(block, uni_base, 512)
        {
            let suffix = (uni_suffix > 0)
                .then(|| read_utf16_cstr(block, uni_suffix, 256))
                .flatten();
            return Some(match suffix {
                Some(suf) if !suf.is_empty() => format!("{base}{suf}"),
                _ => base,
            });
        }
    }
    let base_off = read_u32_le(block, 16).unwrap_or(0) as usize;
    let suffix_off = read_u32_le(block, 24).unwrap_or(0) as usize;
    if base_off > 0
        && let Some(base) = read_ascii_cstr(block, base_off, 512)
    {
        let suffix = (suffix_off > 0)
            .then(|| read_ascii_cstr(block, suffix_off, 256))
            .flatten();
        return Some(match suffix {
            Some(suf) if !suf.is_empty() => format!("{base}{suf}"),
            _ => base,
        });
    }
    None
}

fn read_lnk_string_data(bytes: &[u8], pos: &mut usize, unicode: bool) -> Option<String> {
    let char_count = usize::from(read_u16_le(bytes, *pos)?);
    *pos += 2;
    let char_bytes = if unicode {
        char_count.checked_mul(2)?
    } else {
        char_count
    };
    let end = pos.checked_add(char_bytes)?;
    if end > bytes.len() {
        return None;
    }
    let slice = &bytes[*pos..end];
    *pos = end;
    if unicode {
        let units: Vec<u16> = slice
            .as_chunks::<2>()
            .0
            .iter()
            .take(1024)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        sanitize_text(&String::from_utf16_lossy(&units), 1024)
    } else {
        sanitize_text(&String::from_utf8_lossy(slice), 1024)
    }
}

/// Safely parse a Windows Shell Link (`.lnk` / MS-SHLLINK) binary without executing any target.
pub fn parse_lnk_bytes(bytes: &[u8]) -> Option<LnkMetadata> {
    if bytes.len() < LNK_HEADER_SIZE || read_u32_le(bytes, 0) != Some(LNK_HEADER_SIZE as u32) {
        return None;
    }
    if bytes.get(0x04..0x14)? != LNK_CLSID {
        return None;
    }

    let flags = read_u32_le(bytes, 0x14)?;
    let show_raw = read_u32_le(bytes, 0x3C).unwrap_or(1);
    let show_command = Some(match show_raw {
        0 => "Hidden (SW_HIDE)".to_string(),
        1 => "Normal (SW_SHOWNORMAL)".to_string(),
        3 => "Maximized (SW_SHOWMAXIMIZED)".to_string(),
        7 => "Minimized (SW_SHOWMINNOACTIVE)".to_string(),
        other => format!("ShowCmd(0x{other:x})"),
    });

    let unicode = (flags & FLAG_IS_UNICODE) != 0;
    let mut pos = LNK_HEADER_SIZE;

    if (flags & FLAG_HAS_LINK_TARGET_ID_LIST) != 0 {
        let Some(id_list_size) = read_u16_le(bytes, pos) else {
            return Some(LnkMetadata {
                is_lnk: true,
                show_command,
                ..Default::default()
            });
        };
        pos = pos.saturating_add(2 + usize::from(id_list_size));
        if pos > bytes.len() {
            return Some(LnkMetadata {
                is_lnk: true,
                show_command,
                ..Default::default()
            });
        }
    }

    let mut target_path = None;
    if (flags & FLAG_HAS_LINK_INFO) != 0
        && let Some(info_size) = read_u32_le(bytes, pos).map(|v| v as usize)
        && info_size >= 4
        && pos
            .checked_add(info_size)
            .is_some_and(|end| end <= bytes.len())
    {
        target_path = parse_link_info_target(&bytes[pos..pos + info_size]);
        pos += info_size;
    }

    let description = if (flags & FLAG_HAS_NAME) != 0 {
        read_lnk_string_data(bytes, &mut pos, unicode)
    } else {
        None
    };
    let relative_path = if (flags & FLAG_HAS_RELATIVE_PATH) != 0 {
        read_lnk_string_data(bytes, &mut pos, unicode)
    } else {
        None
    };
    let working_dir = if (flags & FLAG_HAS_WORKING_DIR) != 0 {
        read_lnk_string_data(bytes, &mut pos, unicode)
    } else {
        None
    };
    let arguments = if (flags & FLAG_HAS_ARGUMENTS) != 0 {
        read_lnk_string_data(bytes, &mut pos, unicode)
    } else {
        None
    };
    let icon_location = if (flags & FLAG_HAS_ICON_LOCATION) != 0 {
        read_lnk_string_data(bytes, &mut pos, unicode)
    } else {
        None
    };

    Some(LnkMetadata {
        is_lnk: true,
        target_path,
        description,
        relative_path,
        working_dir,
        arguments,
        icon_location,
        show_command,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ms_shllink_with_arguments_and_link_info() {
        let mut lnk = vec![0u8; LNK_HEADER_SIZE];
        lnk[0..4].copy_from_slice(&(LNK_HEADER_SIZE as u32).to_le_bytes());
        lnk[0x04..0x14].copy_from_slice(&LNK_CLSID);
        let flags = FLAG_HAS_LINK_INFO
            | FLAG_HAS_RELATIVE_PATH
            | FLAG_HAS_WORKING_DIR
            | FLAG_HAS_ARGUMENTS
            | FLAG_HAS_ICON_LOCATION
            | FLAG_IS_UNICODE;
        lnk[0x14..0x18].copy_from_slice(&flags.to_le_bytes());
        lnk[0x3C..0x40].copy_from_slice(&7u32.to_le_bytes()); // Minimized

        // Minimal LinkInfo block (28B header + ASCII base path)
        let target_ascii = b"C:\\Windows\\System32\\powershell.exe\0";
        let mut info = vec![0u8; 28 + target_ascii.len()];
        let info_len = info.len() as u32;
        info[0..4].copy_from_slice(&info_len.to_le_bytes());
        info[4..8].copy_from_slice(&28u32.to_le_bytes());
        info[8..12].copy_from_slice(&1u32.to_le_bytes()); // VolumeIDAndLocalBasePath
        info[16..20].copy_from_slice(&28u32.to_le_bytes());
        info[28..].copy_from_slice(target_ascii);
        lnk.extend_from_slice(&info);

        for s in [
            r"..\..\..\Windows\System32\powershell.exe",
            r"C:\Users\Public",
            "-NoProfile -WindowStyle Hidden -EncodedCommand SQBFAFgA",
            r"C:\Windows\System32\shell32.dll",
        ] {
            let units: Vec<u16> = s.encode_utf16().collect();
            lnk.extend_from_slice(&(units.len() as u16).to_le_bytes());
            for u in units {
                lnk.extend_from_slice(&u.to_le_bytes());
            }
        }

        let parsed = parse_lnk_bytes(&lnk).expect("valid LNK");
        assert!(parsed.is_lnk);
        assert_eq!(
            parsed.target_path.as_deref(),
            Some(r"C:\Windows\System32\powershell.exe")
        );
        assert_eq!(
            parsed.arguments.as_deref(),
            Some("-NoProfile -WindowStyle Hidden -EncodedCommand SQBFAFgA")
        );
        assert_eq!(
            parsed.show_command.as_deref(),
            Some("Minimized (SW_SHOWMINNOACTIVE)")
        );
        assert!(parsed.combined_command().contains("-EncodedCommand"));
        assert!(parse_lnk_bytes(b"MZnot-a-lnk").is_none());
    }
}
