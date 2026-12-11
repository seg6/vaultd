//! The prompt as a window of its own, where it cannot be an overlay.

use std::sync::{Arc, Mutex};

use eframe::egui::{self, Ui, ViewportCommand};

use crate::dialog::{Ending, Prompt};

pub struct Window {
    dialog: Box<dyn Prompt>,
    /// Where `main` reads how the prompt ended after the window is gone.
    ending: Arc<Mutex<Ending>>,
}

impl Window {
    pub fn new(dialog: Box<dyn Prompt>, ending: Arc<Mutex<Ending>>) -> Self {
        Window { dialog, ending }
    }
}

impl Window {
    fn close_when_ended(&mut self, ctx: &egui::Context) {
        if !self.dialog.ended() {
            return;
        }
        let mut slot = self.ending.lock().expect("ending lock");
        if *slot == Ending::None {
            *slot = self.dialog.ending();
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
    }
}

impl eframe::App for Window {
    /// Runs even while the window is hidden and the compositor sends it no
    /// frames.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.dialog.poll();
        if ctx.input(|input| input.viewport().close_requested()) {
            self.dialog.cancel();
        }
        self.close_when_ended(ctx);
    }

    /// Nothing of the prompt's own behind its round corners.
    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] {
        if self.dialog.round() {
            [0.0; 4]
        } else {
            visuals.panel_fill.to_normalized_gamma_f32()
        }
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.dialog.show(ui);
        self.close_when_ended(ui.ctx());
    }
}
