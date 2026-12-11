//! The App section: this app's own version and its updates from GitHub
//! releases.

use crate::shared::button::ActionButton;
use gpui_kit::assets::IconName;
use gpui_kit::component::spinner::Spinner;
use gpui_kit::component::{Icon, Sizable as _, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use super::layout::{Tone, actions, note, row, section};
use crate::{
    features::{app_update, remote},
    shared::{language, ui},
};

fn mb(bytes: u64) -> String {
    format!("{:.1} MB", bytes as f64 / (1024. * 1024.))
}

/// This app's version, flagged when it is a development build.
pub(super) fn version(cx: &App) -> String {
    if app_update::is_dev(app_update::CURRENT) {
        format!(
            "{} ({})",
            app_update::CURRENT,
            language::text(cx, "settings.updates.app.development_build")
        )
    } else {
        app_update::CURRENT.to_string()
    }
}

/// The note Configuration › App shows while this machine's server update is
/// pending: whether that server updates by itself once nothing runs, or
/// keeps the previous version until it is restarted (or, as a service, until
/// the system starts the updated one).
fn server_note(cx: &App, retires_by_itself: bool) -> String {
    language::text(
        cx,
        if retires_by_itself {
            "settings.updates.server.pending_by_itself"
        } else {
            "settings.updates.server.pending_only_on_restart"
        },
    )
}

/// This machine's own `gentle-shell-server`, while it runs a version older
/// than the app: the app never stops it, so it updates when it can retire
/// without interrupting anything, or now if the person restarts it, asked
/// first what that interrupts.
fn server_update(cx: &App) -> Option<Div> {
    if !remote::get(cx).is_some_and(|state| state.server_update_pending()) {
        return None;
    }
    let asking = remote::get(cx).is_some_and(|state| state.restart_server_asking());
    let retires_by_itself = remote::get(cx).is_some_and(|state| state.server_retires_when_idle());
    let answers = if asking {
        actions()
            .child(
                ActionButton::new("server-restart-cancel")
                    .secondary()
                    .small()
                    .label(language::text(cx, "settings.updates.server.cancel"))
                    .on_click(|_, _, cx| remote::cancel_restart_server(cx)),
            )
            .child(
                ActionButton::new("server-restart-confirm")
                    .primary()
                    .small()
                    .icon(Icon::new(IconName::RotateCw))
                    .label(language::text(cx, "settings.updates.server.restart"))
                    .on_click(|_, _, cx| remote::restart_server(cx)),
            )
    } else {
        actions().child(
            ActionButton::new("server-restart-now")
                .secondary()
                .small()
                .icon(Icon::new(IconName::RotateCw))
                .label(language::text(cx, "settings.updates.server.restart_now"))
                .on_click(|_, _, cx| remote::ask_restart_server(cx)),
        )
    };
    Some(
        v_flex()
            .pt_2()
            .gap_2()
            .child(note(Tone::Warning, server_note(cx, retires_by_itself)))
            .when(asking, |d| {
                d.child(note(
                    Tone::Warning,
                    language::text(cx, "settings.updates.server.interrupts"),
                ))
            })
            .child(answers),
    )
}

/// This app's own version and its updates from GitHub releases.
pub(super) fn app_section(cx: &App) -> Div {
    let status = app_update::status(cx).clone();
    let line = |tone: Tone, text: String| div().pt_2().child(note(tone, text));
    let releases_label = language::text(cx, "settings.updates.github_releases");
    let releases_button = |id: &'static str, url: String| {
        ActionButton::new(id)
            .secondary()
            .small()
            .icon(Icon::new(IconName::ExternalLink))
            .label(releases_label.clone())
            .on_click(move |_, _, cx| cx.open_url(&url))
    };
    let state: AnyElement = match &status {
        app_update::Status::Idle if app_update::is_dev(app_update::CURRENT) => line(
            Tone::Info,
            language::text(cx, "settings.updates.app.dev_checks_off"),
        )
        .into_any_element(),
        app_update::Status::Idle => div().into_any_element(),
        app_update::Status::Checking => h_flex()
            .pt_2()
            .gap_2()
            .text_xs()
            .text_color(ui::muted())
            .child(Spinner::new().xsmall().color(ui::accent()))
            .child(language::text(cx, "settings.updates.app.checking"))
            .into_any_element(),
        app_update::Status::UpToDate => line(
            Tone::Success,
            language::text(cx, "settings.updates.app.up_to_date"),
        )
        .into_any_element(),
        app_update::Status::Skipped(version) => line(
            Tone::Info,
            format!(
                "{prefix} {version}. {suffix}",
                prefix = language::text(cx, "settings.updates.app.skipping_prefix"),
                suffix = language::text(cx, "settings.updates.app.skipping_suffix"),
            ),
        )
        .into_any_element(),
        app_update::Status::Available(release)
        | app_update::Status::Failed {
            release: Some(release),
            ..
        } => {
            let problem = match &status {
                app_update::Status::Failed { problem, .. } => Some(problem.clone()),
                _ => None,
            };
            let notes = release.notes_url.clone();
            v_flex()
                .mt_2()
                .p_3()
                .gap_2()
                .rounded_lg()
                .bg(ui::accent().opacity(0.10))
                .child(
                    h_flex()
                        .gap_2()
                        .child(
                            Icon::new(IconName::ArrowUp)
                                .small()
                                .text_color(ui::accent()),
                        )
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(ui::fg())
                                .child(format!(
                                    "{tool} {version} {available}",
                                    tool = "Gentle Shell",
                                    version = release.version,
                                    available =
                                        language::text(cx, "settings.updates.card.available")
                                )),
                        )
                        .child(div().text_xs().text_color(ui::muted()).child(format!(
                            "{} {}",
                            language::text(cx, "settings.updates.card.you_have"),
                            app_update::CURRENT
                        ))),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(ui::muted())
                        .child(language::text(cx, "settings.updates.card.download_note")),
                )
                .when_some(problem.clone(), |d, problem| {
                    d.child(note(Tone::Danger, problem.message))
                })
                .child(
                    actions()
                        .mt_1()
                        .child(
                            ActionButton::new("app-update-notes")
                                .secondary()
                                .small()
                                .icon(Icon::new(IconName::ExternalLink))
                                .label(language::text(cx, "settings.updates.release_notes"))
                                .on_click(move |_, _, cx| cx.open_url(&notes)),
                        )
                        .when_some(problem.clone().and_then(|p| p.link), |d, url| {
                            d.child(releases_button("app-update-releases", url))
                        })
                        .child(
                            ActionButton::new("app-update-skip")
                                .secondary()
                                .small()
                                .label(language::text(cx, "settings.updates.card.skip"))
                                .on_click(|_, _, cx| app_update::skip(cx)),
                        )
                        .child(
                            ActionButton::new("app-update-install")
                                .primary()
                                .small()
                                .icon(Icon::new(IconName::ArrowDown))
                                .label(if problem.is_some() {
                                    language::text(cx, "settings.updates.card.try_again")
                                } else {
                                    language::text(cx, "settings.updates.card.install")
                                })
                                .on_click(|_, _, cx| app_update::install(cx)),
                        ),
                )
                .into_any_element()
        }
        app_update::Status::Downloading {
            release,
            done,
            total,
        } => {
            let fraction = total
                .filter(|t| *t > 0)
                .map(|t| (*done as f32 / t as f32).clamp(0., 1.));
            v_flex()
                .mt_2()
                .p_3()
                .gap_2()
                .rounded_lg()
                .bg(ui::accent().opacity(0.10))
                .child(
                    h_flex()
                        .gap_2()
                        .text_xs()
                        .child(Spinner::new().xsmall().color(ui::accent()))
                        .child(div().flex_1().text_color(ui::fg()).child(format!(
                            "{} Gentle Shell {}…",
                            language::text(cx, "settings.updates.app.downloading"),
                            release.version
                        )))
                        .child(
                            div()
                                .text_size(ui::code_rems(12.))
                                .font_family(ui::mono())
                                .text_color(ui::muted())
                                .child(match total {
                                    Some(total) => format!("{} of {}", mb(*done), mb(*total)),
                                    None => mb(*done),
                                }),
                        ),
                )
                .when_some(fraction, |d, fraction| {
                    d.child(
                        div()
                            .h(px(4.))
                            .w_full()
                            .rounded_full()
                            .bg(ui::well())
                            .child(
                                div()
                                    .h_full()
                                    .w(relative(fraction))
                                    .rounded_full()
                                    .bg(ui::accent()),
                            ),
                    )
                })
                .into_any_element()
        }
        app_update::Status::Installing(release) => h_flex()
            .pt_2()
            .gap_2()
            .text_xs()
            .text_color(ui::muted())
            .child(Spinner::new().xsmall().color(ui::accent()))
            .child(format!(
                "{} Gentle Shell {}…",
                language::text(cx, "settings.updates.app.verified"),
                release.version
            ))
            .into_any_element(),
        app_update::Status::Ready { release, .. } => v_flex()
            .mt_2()
            .p_3()
            .gap_2()
            .rounded_lg()
            .bg(ui::success().opacity(0.10))
            .child(
                h_flex()
                    .gap_2()
                    .child(
                        Icon::new(IconName::CircleCheck)
                            .small()
                            .text_color(ui::success()),
                    )
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(ui::fg())
                            .child(format!(
                                "{tool} {version} {installed}",
                                tool = "Gentle Shell",
                                version = release.version,
                                installed = language::text(cx, "settings.updates.app.installed")
                            )),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(ui::muted())
                    .child(language::text(cx, "settings.updates.app.restart_note")),
            )
            .child(
                actions().mt_1().child(
                    ActionButton::new("app-update-restart")
                        .primary()
                        .small()
                        .icon(Icon::new(IconName::RotateCw))
                        .label(language::text(cx, "settings.updates.app.restart_now"))
                        // The window asks first when a restart would stop
                        // something; nothing to stop restarts at once.
                        .on_click(|_, window, cx| {
                            window.dispatch_action(
                                Box::new(crate::features::workspace::RestartToUpdate),
                                cx,
                            )
                        }),
                ),
            )
            .into_any_element(),
        app_update::Status::Failed {
            problem,
            release: None,
        } => v_flex()
            .child(line(Tone::Danger, problem.message.clone()))
            .when_some(problem.link.clone(), |d, url| {
                d.child(actions().child(releases_button("app-update-releases", url)))
            })
            .into_any_element(),
    };
    section(
        IconName::Info,
        language::text(cx, "settings.updates.app.section"),
    )
    .child(row(
        language::text(cx, "settings.updates.app.version"),
        version(cx),
    ))
    .child(state)
    .children(server_update(cx))
    .child(
        actions().mt_2().child(
            ActionButton::new("app-update-check")
                .secondary()
                .small()
                .icon(Icon::new(IconName::RefreshCw))
                .label(language::text(cx, "settings.updates.check"))
                .loading(matches!(status, app_update::Status::Checking))
                .disabled(status.busy())
                .on_click(|_, _, cx| app_update::check(true, cx)),
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::server_note;
    use crate::shared::language;
    use gpui_kit::TestAppContext;

    /// An older server that retires itself when idle updates by itself, and
    /// the note says so, in both languages.
    #[gpui_kit::test]
    fn the_note_says_a_server_that_retires_itself_updates_by_itself(cx: &mut TestAppContext) {
        cx.update(|cx| {
            let note = server_note(cx, true);
            assert!(
                note.contains("updates by itself once nothing is running"),
                "{note}"
            );
            assert!(!note.contains("can't update itself"), "{note}");
            language::use_for_test("es", cx);
            let note = server_note(cx, true);
            assert!(
                note.contains("Se actualiza solo cuando no hay nada en marcha"),
                "{note}"
            );
            assert!(!note.contains("no puede actualizarse solo"), "{note}");
        });
    }

    /// One from before that capability never updates by itself: the note says
    /// it keeps running until it is restarted, and that as a service the
    /// system starts the updated server at the next login or boot, in both
    /// languages.
    #[gpui_kit::test]
    fn the_note_says_a_server_from_before_that_only_goes_when_restarted(cx: &mut TestAppContext) {
        cx.update(|cx| {
            let note = server_note(cx, false);
            assert!(note.contains("can't update itself"), "{note}");
            assert!(
                note.contains("If it runs as a service, the system starts the updated server"),
                "{note}"
            );
            assert!(!note.contains("It updates by itself"), "{note}");
            language::use_for_test("es", cx);
            let note = server_note(cx, false);
            assert!(note.contains("no puede actualizarse solo"), "{note}");
            assert!(
                note.contains(
                    "Si funciona como servicio, el sistema arrancará el servidor actualizado"
                ),
                "{note}"
            );
            assert!(!note.contains("Se actualiza solo"), "{note}");
        });
    }
}
