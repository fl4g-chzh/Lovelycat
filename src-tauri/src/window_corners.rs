use std::cell::Cell;
use tauri::{Window, WindowEvent};
use windows_sys::Win32::{
    Foundation::{HWND, POINT, RECT},
    Graphics::Gdi::{
        CreatePolygonRgn, CreateRoundRectRgn, DeleteObject, SetWindowRgn, HRGN, WINDING,
    },
    UI::WindowsAndMessaging::{GetWindowRect, IsIconic, IsZoomed},
};

const CORNER_RADIUS: f64 = 10.0;
const EAR_HEIGHT: f64 = 40.0;

#[derive(Clone, Copy, PartialEq)]
enum Outline {
    Rectangular,
    Rounded {
        width: i32,
        height: i32,
        diameter: i32,
    },
    Cat {
        width: i32,
        height: i32,
        ear_height: i32,
    },
}

fn append_curve(path: &mut Vec<(f64, f64)>, control: (f64, f64), end: (f64, f64)) {
    let start = *path.last().expect("curve start");
    for step in 1..=16 {
        let amount = step as f64 / 16.0;
        let interpolate = |start, control, end| {
            start
                + 2.0 * amount * (control - start)
                + amount * amount * (start - 2.0 * control + end)
        };
        path.push((
            interpolate(start.0, control.0, end.0),
            interpolate(start.1, control.1, end.1),
        ));
    }
}

fn cat_region(width: i32, height: i32, ear_height: i32) -> HRGN {
    let scale = (ear_height as f64 / EAR_HEIGHT)
        .min(width as f64 / 320.0)
        .min(height as f64 / 180.0);
    let width = width as f64 / scale;
    let height = height as f64 / scale;
    let mut ear = vec![(0.0, 60.0)];
    append_curve(&mut ear, (2.0, 31.0), (20.0, 5.0));
    append_curve(&mut ear, (25.0, -1.0), (33.0, 3.0));
    append_curve(&mut ear, (80.0, 25.0), (112.0, 38.0));
    append_curve(&mut ear, (117.0, 40.0), (124.0, 40.0));
    let mut contour = ear.clone();
    contour.extend(ear.iter().rev().map(|&(left, top)| (width - left, top)));
    for step in 0..=24 {
        let angle = std::f64::consts::FRAC_PI_2 * step as f64 / 24.0;
        contour.push((
            width - 80.0 + 80.0 * angle.cos(),
            height - 60.0 + 60.0 * angle.sin(),
        ));
    }
    for step in 0..=24 {
        let angle = std::f64::consts::FRAC_PI_2 * (1.0 + step as f64 / 24.0);
        contour.push((
            80.0 + 80.0 * angle.cos(),
            height - 60.0 + 60.0 * angle.sin(),
        ));
    }
    let points: Vec<POINT> = contour
        .into_iter()
        .map(|(left, top)| POINT {
            x: (left * scale).round() as i32,
            y: (top * scale).round() as i32,
        })
        .collect();
    unsafe { CreatePolygonRgn(points.as_ptr(), points.len() as i32, WINDING) }
}

fn update(hwnd: HWND, scale: f64, cat: bool, previous: &Cell<Option<Outline>>) {
    let mut bounds = RECT {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    unsafe {
        if IsIconic(hwnd) != 0 || GetWindowRect(hwnd, &mut bounds) == 0 {
            return;
        }
        let width = bounds.right - bounds.left;
        let height = bounds.bottom - bounds.top;
        if width <= 0 || height <= 0 {
            return;
        }
        let outline = if IsZoomed(hwnd) != 0 {
            Outline::Rectangular
        } else if cat {
            Outline::Cat {
                width,
                height,
                ear_height: (EAR_HEIGHT * scale).round().max(1.0) as i32,
            }
        } else {
            Outline::Rounded {
                width,
                height,
                diameter: (2.0 * CORNER_RADIUS * scale).round() as i32,
            }
        };
        if previous.get() == Some(outline) {
            return;
        }
        let region = match outline {
            Outline::Rectangular => 0,
            Outline::Rounded {
                width,
                height,
                diameter,
            } => CreateRoundRectRgn(0, 0, width + 1, height + 1, diameter, diameter),
            Outline::Cat {
                width,
                height,
                ear_height,
            } => cat_region(width, height, ear_height),
        };
        if outline != Outline::Rectangular && region == 0 {
            return;
        }
        previous.set(Some(outline));
        if SetWindowRgn(hwnd, region, 1) == 0 {
            previous.set(None);
            if region != 0 {
                DeleteObject(region);
            }
        }
    }
}

pub fn install(window: Window) {
    if !matches!(window.is_decorated(), Ok(false)) {
        return;
    }
    let (Ok(hwnd), Ok(scale)) = (window.hwnd(), window.scale_factor()) else {
        return;
    };
    let hwnd = hwnd.0;
    let cat = window.label() == "main";
    let scale = Cell::new(scale);
    let previous = Cell::new(None);
    update(hwnd, scale.get(), cat, &previous);
    window.on_window_event(move |event| {
        match event {
            WindowEvent::Resized(_) | WindowEvent::Moved(_) => {}
            WindowEvent::ScaleFactorChanged { scale_factor, .. } => scale.set(*scale_factor),
            _ => return,
        }
        update(hwnd, scale.get(), cat, &previous);
    });
}
