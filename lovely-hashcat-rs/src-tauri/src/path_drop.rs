use serde::Serialize;
use std::path::PathBuf;
use tauri::{FileDropEvent, Window, WindowEvent};
use windows_sys::Win32::{
    Foundation::POINT, Graphics::Gdi::ScreenToClient, UI::WindowsAndMessaging::GetCursorPos,
};

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct DroppedPath {
    path: PathBuf,
    is_directory: bool,
}

#[derive(Clone, Serialize)]
struct DropPosition {
    x: i32,
    y: i32,
}

#[derive(Clone, Serialize)]
struct PathDrop {
    position: DropPosition,
    paths: Vec<DroppedPath>,
}

pub fn handle(window: &Window, event: &WindowEvent) {
    let WindowEvent::FileDrop(FileDropEvent::Dropped(paths)) = event else {
        return;
    };
    if window.label() != "main" {
        return;
    }
    let Ok(hwnd) = window.hwnd() else {
        return;
    };
    let mut point = POINT { x: 0, y: 0 };
    unsafe {
        if GetCursorPos(&mut point) == 0 || ScreenToClient(hwnd.0, &mut point) == 0 {
            return;
        }
    }
    let position = DropPosition {
        x: point.x,
        y: point.y,
    };
    let paths = paths.clone();
    let window = window.clone();
    std::thread::spawn(move || {
        let paths = paths
            .into_iter()
            .map(|path| DroppedPath {
                is_directory: path.is_dir(),
                path,
            })
            .collect();
        let _ = window.emit("path-file-drop", PathDrop { position, paths });
    });
}
