#[allow(dead_code)]
mod adb;
#[allow(dead_code)]
mod billing;
#[allow(dead_code)]
mod catalog;
#[allow(dead_code)]
mod frida_client;
#[allow(dead_code)]
mod history;
#[allow(dead_code)]
mod security;
#[allow(dead_code)]
mod sku_check;
mod ui;
mod worker;

#[cfg(test)]
mod tests;

use gpui::{
    px, size, App, Application, Bounds, TitlebarOptions, WindowBounds, WindowOptions,
    prelude::*,
};
use ui::ToolkitApp;

fn main() {
    let repo = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
    // Validate SKU catalog at startup so invalid catalog fails closed immediately.
    let _ = catalog::shared_catalog();

    Application::new().run(move |cx: &mut App| {
        let bounds = Bounds::centered(None, size(px(940.0), px(640.0)), cx);
        let repo_clone = repo.clone();
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                window_min_size: Some(size(px(760.0), px(520.0))),
                titlebar: Some(TitlebarOptions {
                    title: Some("ePlus AI Toolkit".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            move |_, cx| cx.new(|cx| ToolkitApp::new(repo_clone, cx)),
        )
        .expect("failed to open ePlus AI Toolkit window");
        cx.activate(true);
    });
}
