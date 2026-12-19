/// Formatea un timestamp UNIX (segundos) como `YYYY-MM-DD HH:MM UTC`.
pub fn fmt_epoch(epoch: i64) -> String {
    let days = epoch.div_euclid(86_400);
    let secs = epoch.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        secs / 3600,
        (secs % 3600) / 60
    )
}

/// Días que faltan (negativo si ya pasó).
pub fn days_until(epoch: i64, now: i64) -> i64 {
    (epoch - now).div_euclid(86_400)
}

pub fn relative(epoch: i64, now: i64) -> String {
    let days = days_until(epoch, now);
    match days {
        d if d < 0 => format!("caducó hace {} días", -d),
        0 => "caduca hoy".to_string(),
        1 => "caduca en 1 día".to_string(),
        d if d < 45 => format!("caduca en {d} días"),
        d => format!("caduca en {} meses", d / 30),
    }
}

pub fn now_epoch() -> i64 {
    (js_sys::Date::now() / 1000.0) as i64
}

/// Separa una lista escrita con comas o saltos de línea.
pub fn split_list(raw: &str) -> Vec<String> {
    raw.split([',', '\n'])
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .collect()
}

/// Algoritmo civil-from-days (Howard Hinnant), sin dependencias.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}
