#[cfg(windows)]
#[allow(unsafe_code)]
mod win_gdi {
    use kinedex_protocol::encode_rgb24_bmp;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::Graphics::Gdi::{
        BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC,
        DIB_RGB_COLORS, DeleteDC, DeleteObject, GetDC, GetDIBits, HDC, HGDIOBJ, ReleaseDC, SRCCOPY,
        SelectObject,
    };
    use windows::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN};

    /// Capture the primary desktop and downscale cleanly into a bounded uncompressed BMP.
    pub fn capture_desktop_bmp(max_width: u32, max_height: u32) -> Option<(u32, u32, Vec<u8>)> {
        if max_width == 0 || max_height == 0 {
            return None;
        }
        // SAFETY: Captures primary display via Win32 GDI and releases all allocated GDI handles before returning.
        unsafe {
            let src_w = GetSystemMetrics(SM_CXSCREEN);
            let src_h = GetSystemMetrics(SM_CYSCREEN);
            if src_w <= 0 || src_h <= 0 {
                return None;
            }

            let screen_dc = GetDC(HWND::default());
            if screen_dc.is_invalid() {
                return None;
            }
            let mem_dc = CreateCompatibleDC(screen_dc);
            if mem_dc.is_invalid() {
                let _ = ReleaseDC(HWND::default(), screen_dc);
                return None;
            }
            let bmp_handle = CreateCompatibleBitmap(screen_dc, src_w, src_h);
            if bmp_handle.is_invalid() {
                let _ = DeleteDC(mem_dc);
                let _ = ReleaseDC(HWND::default(), screen_dc);
                return None;
            }

            let old_obj = SelectObject(mem_dc, HGDIOBJ(bmp_handle.0));
            let blt_ok = BitBlt(mem_dc, 0, 0, src_w, src_h, screen_dc, 0, 0, SRCCOPY).is_ok();

            let mut bgra = if blt_ok {
                vec![0u8; (src_w as usize) * (src_h as usize) * 4]
            } else {
                Vec::new()
            };
            let mut got_lines = 0i32;
            if blt_ok {
                let mut bmi = BITMAPINFO {
                    bmiHeader: BITMAPINFOHEADER {
                        biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                        biWidth: src_w,
                        biHeight: -src_h, // top-down scanlines
                        biPlanes: 1,
                        biBitCount: 32,
                        biCompression: BI_RGB.0,
                        ..Default::default()
                    },
                    ..Default::default()
                };
                got_lines = GetDIBits(
                    mem_dc,
                    bmp_handle,
                    0,
                    src_h as u32,
                    Some(bgra.as_mut_ptr().cast()),
                    &raw mut bmi,
                    DIB_RGB_COLORS,
                );
            }

            let _ = SelectObject(mem_dc, old_obj);
            let _ = DeleteObject(HGDIOBJ(bmp_handle.0));
            let _ = DeleteDC(mem_dc);
            let _ = ReleaseDC(HWND::default(), screen_dc);

            if !blt_ok || got_lines <= 0 {
                return None;
            }

            let sw = src_w as u32;
            let sh = src_h as u32;
            let scale_x = (max_width as f64) / (sw as f64);
            let scale_y = (max_height as f64) / (sh as f64);
            let scale = scale_x.min(scale_y).min(1.0);
            let dst_w = ((sw as f64) * scale).round().max(1.0) as u32;
            let dst_h = ((sh as f64) * scale).round().max(1.0) as u32;

            let mut rgb = vec![0u8; (dst_w as usize) * (dst_h as usize) * 3];
            for y in 0..dst_h {
                let sy = ((u64::from(y) * u64::from(sh)) / u64::from(dst_h)) as usize;
                for x in 0..dst_w {
                    let sx = ((u64::from(x) * u64::from(sw)) / u64::from(dst_w)) as usize;
                    let s = (sy * (sw as usize) + sx) * 4;
                    let d = ((y as usize) * (dst_w as usize) + (x as usize)) * 3;
                    rgb[d] = bgra[s + 2];
                    rgb[d + 1] = bgra[s + 1];
                    rgb[d + 2] = bgra[s];
                }
            }
            let encoded = encode_rgb24_bmp(dst_w, dst_h, &rgb);
            if encoded.is_empty() {
                None
            } else {
                Some((dst_w, dst_h, encoded))
            }
        }
    }

    #[allow(dead_code)]
    fn _ensure_hdc_type(_dc: HDC) {}
}

#[cfg(not(windows))]
mod win_gdi {
    pub fn capture_desktop_bmp(_max_width: u32, _max_height: u32) -> Option<(u32, u32, Vec<u8>)> {
        None
    }
}

pub use win_gdi::capture_desktop_bmp;

#[cfg(test)]
mod tests {
    use kinedex_protocol::{decode_bmp_rgba, encode_rgb24_bmp};

    #[test]
    fn encodes_and_decodes_expected_bmp_dimensions() {
        let rgb = vec![
            0x28u8, 0xff, 0x73, 0x05, 0x08, 0x06, 0x10, 0x20, 0x30, 0xff, 0x00, 0x00,
        ];
        let bmp = encode_rgb24_bmp(2, 2, &rgb);
        assert_eq!(&bmp[0..2], b"BM");
        let (w, h, rgba) = decode_bmp_rgba(&bmp).unwrap();
        assert_eq!((w, h), (2, 2));
        assert_eq!(rgba.len(), 16);
    }
}
