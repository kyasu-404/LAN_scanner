pub const ICON_INK: [u8; 4] = [25, 45, 68, 255];
pub const ICON_MINT: [u8; 4] = [98, 239, 205, 255];

/// Renders the LAN Scanner radar icon as top-down RGBA bytes (`size * size * 4`).
/// Matches the original 64x64 proportions cleanly across all icon sizes (16..=256).
pub fn render_radar_rgba(size: u32) -> Vec<u8> {
    let s = size as f32;
    let half = s * 0.5;
    let scale = s / 64.0;
    let mut rgba = Vec::with_capacity((size * size * 4) as usize);

    for py in 0..size {
        let y = (py as f32 + 0.5 - half) / scale;
        for px in 0..size {
            let x = (px as f32 + 0.5 - half) / scale;
            let d = (x * x + y * y).sqrt();
            let ring_w = 1.4_f32.max(0.85 / scale);
            let sweep_w = 2.0_f32.max(1.0 / scale);
            let color = if d > 31.0 {
                [0, 0, 0, 0]
            } else if d < 4.0
                || (d - 14.0).abs() < ring_w
                || (d - 24.0).abs() < ring_w
                || (x > 0.0 && (x + y).abs() <= sweep_w)
            {
                ICON_MINT
            } else {
                ICON_INK
            };
            rgba.extend_from_slice(&color);
        }
    }
    rgba
}
