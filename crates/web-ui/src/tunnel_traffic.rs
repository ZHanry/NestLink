use crate::{Translate, TunnelTraffic};
use leptos::prelude::*;

struct Today {
    bytes: u64,
    samples: Vec<u64>,
    partial: bool,
}

fn aggregate(traffic: &TunnelTraffic, midnight: u64, next_midnight: u64) -> Option<Today> {
    let width = traffic.bucket_width_ms;
    let observed = traffic.observed_at_unix_ms;
    if width == 0 || traffic.coverage_start_unix_ms > observed {
        return None;
    }
    // A bucket straddling midnight cannot be split accurately.
    let first_today = midnight.div_ceil(width).checked_mul(width)?;
    let last_today = (next_midnight - next_midnight % width).checked_sub(1)?;
    let first = first_today.max(traffic.coverage_start_unix_ms / width * width);
    let last = observed.min(last_today);
    let count = last.checked_sub(first)? / width + 1;
    if count > 200 {
        return None;
    }

    let stride = count.div_ceil(12);
    let mut samples = vec![0u64; count.div_ceil(stride) as usize];
    let mut bytes = 0u64;
    for &(at, amount) in &traffic.buckets {
        if (first..=last).contains(&at) {
            let index = ((at - first) / width / stride) as usize;
            samples[index] = samples[index].saturating_add(amount);
            bytes = bytes.saturating_add(amount);
        }
    }
    Some(Today {
        bytes,
        samples,
        partial: traffic.coverage_start_unix_ms > midnight
            || first_today != midnight
            || observed > last_today && !next_midnight.is_multiple_of(width),
    })
}

#[cfg(target_arch = "wasm32")]
fn local_day() -> (u64, u64) {
    let today = js_sys::Date::new_0();
    let year = today.get_full_year();
    let month = today.get_month() as i32;
    let date = today.get_date() as i32;
    let midnight = js_sys::Date::new_with_year_month_day(year, month, date);
    let next = js_sys::Date::new_with_year_month_day(year, month, date + 1);
    (midnight.get_time() as u64, next.get_time() as u64)
}

#[cfg(not(target_arch = "wasm32"))]
fn local_day() -> (u64, u64) {
    // The view is mounted in a browser or a system WebView.
    (0, 0)
}

fn amount(bytes: u64) -> String {
    let mut value = bytes as f64;
    for suffix in ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"] {
        if value < 1024.0 || suffix == "EiB" {
            return if suffix == "B" {
                format!("{bytes} B")
            } else if value >= 10.0 || value % 1.0 == 0.0 {
                format!("{value:.0} {suffix}")
            } else {
                format!("{value:.1} {suffix}")
            };
        }
        value /= 1024.0;
    }
    unreachable!("last unit covers every supported byte count")
}

fn trend(samples: &[u64]) -> Option<String> {
    let peak = samples.iter().copied().max()?;
    if samples.len() < 2 || peak == 0 {
        return None;
    }
    let width = (samples.len() - 1) as f64;
    Some(
        samples
            .iter()
            .enumerate()
            .map(|(index, &bytes)| {
                let x = 1.0 + 78.0 * index as f64 / width;
                let y = 19.0 - 17.0 * bytes as f64 / peak as f64;
                format!("{x:.1},{y:.1}")
            })
            .collect::<Vec<_>>()
            .join(" "),
    )
}

#[component]
pub fn TunnelTrafficView(traffic: Option<TunnelTraffic>, translate: Translate) -> impl IntoView {
    let (midnight, next_midnight) = local_day();
    let data = traffic
        .as_ref()
        .and_then(|data| aggregate(data, midnight, next_midnight));
    let label = match &data {
        Some(data) if data.partial => translate("今日已统计", "Today (partial)"),
        _ => translate("今日流量", "Today's traffic"),
    };
    let description = match &data {
        Some(data) if data.partial => translate(
            "今日记录不完整，显示服务器已确认的流量。",
            "Part of today's history is missing. This shows traffic confirmed by the server.",
        ),
        Some(_) => translate(
            "按本地日期显示服务器已确认的流量。",
            "Traffic the server confirmed today in your local time.",
        ),
        None => translate("暂无今日流量记录。", "Today's traffic is unavailable."),
    };
    let value = data
        .as_ref()
        .map_or_else(|| "—".into(), |data| amount(data.bytes));
    let points = data
        .as_ref()
        .filter(|data| !data.partial)
        .and_then(|data| trend(&data.samples));
    view! {
        <div class="tunnel-traffic" title=description>
            <b>{value}</b>
            {match points {
                Some(points) => view! {
                    <span class="visually-hidden">{label}</span>
                    <svg class="tunnel-sparkline" viewBox="0 0 80 20" aria-hidden="true">
                        <polyline points=points fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round" />
                    </svg>
                }.into_any(),
                None => view! { <span>{label}</span> }.into_any(),
            }}
        </div>
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_local_day_only_includes_its_own_accepted_samples() -> Result<(), &'static str> {
        let mut traffic = TunnelTraffic {
            observed_at_unix_ms: 245,
            coverage_start_unix_ms: 100,
            bucket_width_ms: 15,
            buckets: vec![(105, 99), (120, 4), (150, 3), (240, 1), (255, 10)],
        };
        let today = aggregate(&traffic, 120, 300).ok_or("confirmed samples")?;
        assert_eq!(today.bytes, 8);
        assert!(!today.partial);
        assert_eq!(today.samples[..3], [4, 0, 3]);
        assert!(trend(&today.samples).is_some());

        let today = aggregate(&traffic, 121, 300).ok_or("partial day")?;
        assert_eq!(today.bytes, 4);
        assert!(today.partial);

        traffic.coverage_start_unix_ms = 149;
        let today = aggregate(&traffic, 120, 300).ok_or("partial history")?;
        assert_eq!(today.bytes, 4);
        assert!(today.partial);
        assert!(aggregate(&traffic, 300, 480).is_none());

        traffic.buckets.clear();
        let today = aggregate(&traffic, 150, 330).ok_or("complete empty history")?;
        assert_eq!(today.bytes, 0);
        assert!(!today.partial);
        assert!(trend(&today.samples).is_none());
        Ok(())
    }
}
