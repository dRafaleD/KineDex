#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod config;
mod i18n;
mod panels;
mod theme;
mod widgets;

use app::KineDexApp;
use eframe::egui;
use std::path::PathBuf;
use std::sync::Arc;
use theme::Theme;
use tokio::runtime::Runtime;

const RAW_MASK_PNG: &[u8] = include_bytes!("../../../assets/kinedex-mask.png");

fn main() -> eframe::Result<()> {
    let runtime =
        Arc::new(Runtime::new().expect("failed to initialize Tokio runtime for KineDex GUI"));

    let raw_mask = eframe::icon_data::from_png_bytes(RAW_MASK_PNG)
        .expect("embedded assets/kinedex-mask.png must be valid PNG");
    let window_icon = window_icon_from_mask(&raw_mask);

    let mut setup = eframe::egui_wgpu::WgpuSetupCreateNew::default();
    setup.instance_descriptor.backends = wgpu::Backends::DX12;
    setup
        .instance_descriptor
        .backend_options
        .dx12
        .shader_compiler = wgpu::Dx12Compiler::Fxc;
    setup.native_adapter_selector = Some(Arc::new(|adapters, surface| {
        let adapter = adapters
            .iter()
            .filter(|adapter| surface.is_none_or(|surface| adapter.is_surface_supported(surface)))
            .min_by_key(|adapter| match adapter.get_info().device_type {
                wgpu::DeviceType::DiscreteGpu => 0,
                wgpu::DeviceType::IntegratedGpu => 1,
                wgpu::DeviceType::VirtualGpu => 2,
                wgpu::DeviceType::Cpu => 4,
                _ => 3,
            })
            .ok_or_else(|| {
                "No Direct3D 12 hardware or software adapter supports the KineDex window."
                    .to_owned()
            })?;
        Ok(adapter.clone())
    }));

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1340.0, 860.0])
            .with_min_inner_size([980.0, 640.0])
            .with_title("KineDex — Dinamik Analiz Çalışma Alanı")
            .with_icon(Arc::new(window_icon)),
        renderer: eframe::Renderer::Wgpu,
        wgpu_options: eframe::egui_wgpu::WgpuConfiguration {
            wgpu_setup: setup.into(),
            ..Default::default()
        },
        ..Default::default()
    };

    let result = eframe::run_native(
        "KineDex",
        options,
        Box::new(move |cc| {
            let theme = Theme::load();
            theme.palette().apply(&cc.egui_ctx);

            let full_mask_tex = cc.egui_ctx.load_texture(
                "kinedex-mask",
                full_mask_image(&raw_mask),
                egui::TextureOptions::LINEAR,
            );
            let header_mask_tex = cc.egui_ctx.load_texture(
                "kinedex-header-mask",
                header_mask_image(&raw_mask),
                egui::TextureOptions::LINEAR,
            );

            Ok(Box::new(KineDexApp::new(
                runtime,
                theme,
                &cc.egui_ctx,
                full_mask_tex,
                header_mask_tex,
            )))
        }),
    );

    if let Err(ref err) = result {
        write_startup_error(&err.to_string());
    }
    result
}

fn write_startup_error(msg: &str) {
    eprintln!("KineDex GUI startup error: {msg}");
    #[cfg(windows)]
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        let dir = PathBuf::from(local).join("KineDex");
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(dir.join("startup-error.log"), msg);
    }
}

/// Convert the raw green-on-black mask PNG into a theme-tintable white-alpha image.
fn full_mask_image(mask: &egui::IconData) -> egui::ColorImage {
    let [left, top, right, bottom] = [51usize, 23, 250, 268];
    let width = right.saturating_sub(left).max(1);
    let height = bottom.saturating_sub(top).max(1);
    let stride = mask.width as usize * 4;
    let mut image = egui::ColorImage::new([width, height], egui::Color32::TRANSPARENT);
    for y in 0..height {
        let sy = (top + y).min(mask.height as usize - 1);
        for x in 0..width {
            let sx = (left + x).min(mask.width as usize - 1);
            let green = mask.rgba[sy * stride + sx * 4 + 1];
            image.pixels[y * width + x] = egui::Color32::from_white_alpha(green);
        }
    }
    image
}

/// Downsample the mask figure with max-pooling so header emblem dots stay razor-sharp.
fn header_mask_image(mask: &egui::IconData) -> egui::ColorImage {
    let [left, top, right, bottom] = [51usize, 23, 250, 268];
    let [width, height] = [30usize, 37];
    let stride = mask.width as usize * 4;
    let mut image = egui::ColorImage::new([width, height], egui::Color32::TRANSPARENT);
    for y in 0..height {
        let sy0 = top + y * (bottom - top) / height;
        let sy1 = (top + (y + 1) * (bottom - top) / height).min(mask.height as usize);
        for x in 0..width {
            let sx0 = left + x * (right - left) / width;
            let sx1 = (left + (x + 1) * (right - left) / width).min(mask.width as usize);
            let mut green = 0u8;
            for row in sy0..sy1 {
                for col in sx0..sx1 {
                    green = green.max(mask.rgba[row * stride + col * 4 + 1]);
                }
            }
            image.pixels[y * width + x] = egui::Color32::from_white_alpha(green);
        }
    }
    image
}

/// Produce a crisp square 256x256 RGBA taskbar/window icon from the cropped mask figure.
fn window_icon_from_mask(mask: &egui::IconData) -> egui::IconData {
    let [left, top, right, bottom] = [51usize, 23, 250, 268];
    let crop_w = right - left;
    let crop_h = bottom - top;
    let out_size = 256usize;
    let mut rgba = vec![0u8; out_size * out_size * 4];
    for chunk in rgba.as_chunks_mut::<4>().0 {
        chunk[0] = 0x05;
        chunk[1] = 0x08;
        chunk[2] = 0x06;
        chunk[3] = 0xff;
    }

    let pad_y = 14usize;
    let target_h = out_size - pad_y * 2;
    let target_w = target_h * crop_w / crop_h;
    let pad_x = (out_size - target_w) / 2;
    let stride = mask.width as usize * 4;

    for y in 0..target_h {
        let sy0 = top + y * crop_h / target_h;
        let sy1 = (top + (y + 1) * crop_h / target_h).max(sy0 + 1).min(bottom);
        for x in 0..target_w {
            let sx0 = left + x * crop_w / target_w;
            let sx1 = (left + (x + 1) * crop_w / target_w).max(sx0 + 1).min(right);
            let mut max_g = 0u8;
            let mut max_r = 0u8;
            let mut max_b = 0u8;
            for row in sy0..sy1 {
                for col in sx0..sx1 {
                    let off = row * stride + col * 4;
                    if mask.rgba[off + 1] > max_g {
                        max_r = mask.rgba[off];
                        max_g = mask.rgba[off + 1];
                        max_b = mask.rgba[off + 2];
                    }
                }
            }
            if max_g > 20 {
                let dst_off = ((pad_y + y) * out_size + (pad_x + x)) * 4;
                rgba[dst_off] = max_r;
                rgba[dst_off + 1] = max_g;
                rgba[dst_off + 2] = max_b;
                rgba[dst_off + 3] = 0xff;
            }
        }
    }

    egui::IconData {
        rgba,
        width: out_size as u32,
        height: out_size as u32,
    }
}
