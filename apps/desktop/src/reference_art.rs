use eframe::egui::{self, Color32, Pos2, Rect, Vec2};

pub(super) fn gradient(
    painter: &egui::Painter,
    rect: Rect,
    radius: f32,
    start: Color32,
    end: Color32,
) {
    let radius = radius.min(rect.width() / 2.).min(rect.height() / 2.);
    let color = |point: Pos2| {
        let factor = (point - rect.min) / rect.size();
        let mix = (factor.x * 0.65 + factor.y * 0.35).clamp(0., 1.);
        let blend = |left, right| (f32::from(left) * (1. - mix) + f32::from(right) * mix) as u8;
        Color32::from_rgb(
            blend(start.r(), end.r()),
            blend(start.g(), end.g()),
            blend(start.b(), end.b()),
        )
    };
    let mut mesh = egui::Mesh::default();
    mesh.colored_vertex(rect.center(), color(rect.center()));
    for (center, quadrant) in [
        (rect.right_bottom() - Vec2::splat(radius), 0),
        (rect.left_bottom() + egui::vec2(radius, -radius), 1),
        (rect.left_top() + Vec2::splat(radius), 2),
        (rect.right_top() + egui::vec2(-radius, radius), 3),
    ] {
        for step in 0..=6 {
            let angle = (quadrant as f32 + step as f32 / 6.) * std::f32::consts::FRAC_PI_2;
            let point = center + egui::vec2(angle.cos(), angle.sin()) * radius;
            mesh.colored_vertex(point, color(point));
        }
    }
    let count = mesh.vertices.len() as u32;
    for index in 1..count {
        mesh.add_triangle(0, index, if index + 1 == count { 1 } else { index + 1 });
    }
    painter.add(egui::Shape::mesh(mesh));
}

pub(super) fn screen(painter: &egui::Painter, rect: Rect, palette: usize, online: bool) {
    let colors = if online {
        [
            ("#181C53", "#5642C6", "#C468CF"),
            ("#121C4A", "#185AB4", "#48B5CA"),
            ("#3C192C", "#8C4051", "#F1A156"),
            ("#1D3543", "#20776E", "#90BB77"),
        ][palette % 4]
    } else {
        ("#33343B", "#55565E", "#888992")
    };
    let color = crate::theme::color;
    gradient(painter, rect, 10., color(colors.0), color(colors.1));
    let inner = rect.shrink(9.);
    let painter = painter.with_clip_rect(inner);
    let center = inner.center() + egui::vec2(inner.width() * 0.2, -inner.height() * 0.40);
    painter.circle_filled(
        center,
        inner.height() * 1.24,
        color(colors.2).gamma_multiply(0.54),
    );
    painter.circle_filled(
        center + egui::vec2(inner.width() * 0.17, inner.height() * 0.16),
        inner.height() * 0.63,
        color(colors.0).gamma_multiply(0.5),
    );
    let from = |x, y| inner.min + egui::vec2(inner.width() * x, inner.height() * y);
    for (panel, fill) in [
        (
            Rect::from_min_max(from(0.07, 0.14), from(0.60, 0.72)),
            Color32::from_white_alpha(215),
        ),
        (
            Rect::from_min_max(from(0.43, 0.30), from(0.92, 0.81)),
            Color32::from_black_alpha(177),
        ),
    ] {
        painter.rect_filled(
            panel.translate(egui::vec2(2., 4.)),
            5.,
            Color32::from_black_alpha(65),
        );
        painter.rect_filled(panel, 5., fill);
        painter.hline(
            panel.left() + 5. ..=panel.right() - 5.,
            panel.top() + 8.,
            egui::Stroke::new(1., Color32::from_black_alpha(45)),
        );
    }
    let bar = Rect::from_center_size(
        egui::pos2(inner.center().x, inner.bottom() - 5.),
        egui::vec2(inner.width() * 0.42, 9.),
    );
    painter.rect_filled(bar, 4., Color32::from_white_alpha(95));
    for index in -2..=2 {
        painter.circle_filled(
            bar.center() + egui::vec2(index as f32 * 8., 0.),
            1.8,
            Color32::from_white_alpha(178),
        );
    }
}
