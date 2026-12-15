use eframe::egui::{self, RichText, Ui};
use euphoria_debugger::shield::{ExceptionPolicy, ShieldConfig};

use crate::debug_view::DebugState;
use crate::{theme, tools};

#[derive(Default)]
pub struct ShieldState {
    pub config: ShieldConfig,
}

#[cfg(target_arch = "x86_64")]
fn hypervisor_present() -> bool {
    let info = std::arch::x86_64::__cpuid(1);
    info.ecx & (1 << 31) != 0
}

#[cfg(not(target_arch = "x86_64"))]
fn hypervisor_present() -> bool {
    false
}

pub fn show(
    ui: &mut Ui,
    state: &mut ShieldState,
    debug: &mut DebugState,
    attached: bool,
    launch_block: Option<String>,
) {
    let running = debug.is_active();
    let mut changed = false;
    egui::ScrollArea::vertical()
        .id_salt("hardening")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            tools::card(ui, |ui| {
                ui.label(RichText::new("Hardening").size(18.0));
                ui.add_space(4.0);
                ui.label(
                    "Settings here protect your PC first and hide the debugger second. They apply \
                     when you Run a program from the Debugger tab. Attaching to a running process \
                     only reads memory, so nothing here can change that process.",
                );
                if attached {
                    ui.add_space(6.0);
                    ui.label(RichText::new("A process is attached. Hardening applies to launched runs only.").color(theme::NUMBER));
                }
                if let Some(block) = &launch_block {
                    ui.add_space(6.0);
                    ui.label(RichText::new(block).color(theme::MUTED));
                }
                if state.config.bare_metal_warning && !hypervisor_present() {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(
                            "No hypervisor detected on this machine. Use a VM with a snapshot for \
                             anything you do not trust.",
                        )
                        .color(theme::NUMBER),
                    );
                }
            });
            ui.add_space(10.0);

            tools::card(ui, |ui| {
                ui.label(RichText::new("Containment").strong());
                ui.add_space(2.0);
                ui.label(
                    RichText::new(
                        "The program starts with your privileges stripped and inside a job, so it \
                         cannot mark itself critical, load drivers, or shut the machine down. \
                         Launch settings are greyed out while a program is running.",
                    )
                    .color(theme::MUTED)
                    .size(11.5),
                );
                ui.add_space(6.0);
                let launch_off = running || launch_block.is_some();
                changed |= ui
                    .add_enabled(!launch_off, egui::Checkbox::new(&mut state.config.restricted_token, "Restricted token"))
                    .on_hover_text("Starts the program with almost all privileges removed and the admin group denied. Programs that need admin rights will fail to start.")
                    .changed();
                changed |= ui
                    .add_enabled(!launch_off, egui::Checkbox::new(&mut state.config.job_limits, "Job object"))
                    .on_hover_text("Puts the program in a job with kill on close, so children die with it and the job can be capped. No breakaway while this is on.")
                    .changed();
                changed |= ui
                    .add_enabled(!launch_off && state.config.job_limits, egui::Checkbox::new(&mut state.config.block_exit_windows, "Block exit windows"))
                    .on_hover_text("The program cannot shut down or log off the machine.")
                    .changed();
                ui.horizontal(|ui| {
                    ui.label("Per-process memory cap (MB, 0=off)");
                    changed |= ui
                        .add_enabled(!launch_off && state.config.job_limits, egui::DragValue::new(&mut state.config.memory_limit_mb).range(0..=1048576))
                        .changed();
                });
                ui.horizontal(|ui| {
                    ui.label("Active process limit (0=off)");
                    changed |= ui
                        .add_enabled(!launch_off && state.config.job_limits, egui::DragValue::new(&mut state.config.active_process_limit).range(0..=1024))
                        .changed();
                });
                ui.horizontal(|ui| {
                    ui.label("Stop after (seconds, 0=off)");
                    changed |= ui
                        .add(egui::DragValue::new(&mut state.config.timeout_secs).range(0..=86400))
                        .changed();
                });
                changed |= ui
                    .checkbox(&mut state.config.watch_critical, "Clear break-on-termination flags")
                    .on_hover_text("Checks on every debug event and clears the flag that would turn the program exiting into a blue screen. The token should stop it being set at all, this is a backup.")
                    .changed();
                changed |= ui
                    .checkbox(&mut state.config.bare_metal_warning, "Warn when running on bare metal")
                    .changed();
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label("Exceptions");
                    let mut policy = state.config.exception_policy;
                    egui::ComboBox::from_id_salt("shield_exceptions")
                        .selected_text(policy.label())
                        .show_ui(ui, |ui| {
                            for option in ExceptionPolicy::ALL {
                                ui.selectable_value(&mut policy, option, option.label());
                            }
                        });
                    if policy != state.config.exception_policy {
                        state.config.exception_policy = policy;
                        changed = true;
                    }
                });
                ui.label(
                    RichText::new(
                        "Second chance only passes first chance exceptions, such as C++ throws and \
                         SEH the program handles itself, straight to the program instead of pausing.",
                    )
                    .color(theme::MUTED)
                    .size(11.5),
                );
            });
            ui.add_space(10.0);

            tools::card(ui, |ui| {
                ui.label(RichText::new("Stealth").strong());
                ui.add_space(2.0);
                ui.label(
                    RichText::new(
                        "Hiding the debugger from the program itself. Spoofing arrives with the \
                         trap engine in the next step, so these are shown disabled for now.",
                    )
                    .color(theme::MUTED)
                    .size(11.5),
                );
                ui.add_space(6.0);
                for (label, value) in [
                    ("PEB flags", &mut state.config.peb),
                    ("Debugger present checks", &mut state.config.debugger_present),
                    ("Process info queries", &mut state.config.process_info),
                    ("Thread hide from debugger", &mut state.config.thread_hide),
                    ("Debug registers", &mut state.config.debug_registers),
                    ("Time sources", &mut state.config.time_sources),
                    ("Dangerous call guards", &mut state.config.guard_calls),
                ] {
                    ui.horizontal(|ui| {
                        ui.label(label);
                        ui.add_enabled(false, egui::Label::new(value.label()));
                    });
                }
                ui.label(
                    RichText::new(
                        "Code that scans its own bytes, checksums itself, or times with RDTSC cannot \
                         be hidden from user mode. Hardware breakpoints are the workaround for the \
                         first two.",
                    )
                    .color(theme::MUTED)
                    .size(11.5),
                );
            });
            ui.add_space(10.0);

            tools::card(ui, |ui| {
                ui.label(RichText::new("Debugger log").strong());
                ui.add_space(4.0);
                let lines = debug.log_lines();
                if lines.is_empty() {
                    ui.label(RichText::new("Nothing yet. Run a program and containment messages land here.").color(theme::MUTED));
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("shield_log")
                        .max_height(220.0)
                        .auto_shrink([false, false])
                        .stick_to_bottom(true)
                        .show(ui, |ui| {
                            for line in lines {
                                ui.label(RichText::new(line).font(theme::mono()).size(11.5));
                            }
                        });
                }
            });
        });
    if changed {
        debug.set_shield(state.config.clone());
    }
}
