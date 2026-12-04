//! The activity page's reads and actions: zero-gap 60-second chart backfill
//! on window open/restore, 1 Hz live volume samples, active-only connection
//! breakdown, manual egress refresh, clipboard copy feedback, and jumping
//! straight to a Connections group.

use std::time::Duration;

use egrio_desktop::operations::telemetry;

use super::Ui;
use crate::backend::Backend;
use crate::msg::{ActivityMsg, Msg};
use crate::state::{Remote, Section};

/// How long a pressed copy button displays its confirmation check mark.
const COPY_FEEDBACK: Duration = Duration::from_millis(1400);

impl<B: Backend> Ui<B> {
    /// Hydrates in-memory traffic history and active connection counts right
    /// before mounting or restoring the main window so frame 1 renders the
    /// past 60 seconds of curve and live figures with zero cold-start blanking.
    pub(super) fn hydrate_before_open(&mut self) {
        let at = self.clock.elapsed().as_secs_f64() * 1000.0;
        let history = self.desktop.runtime.traffic_rate_history();
        self.state.volume = history.as_ref().map(|h| h.volume);
        self.state.uptime_secs = history.as_ref().map(|h| h.uptime_secs);
        self.state.series.backfill(history.as_ref(), at);
        self.state.totals = Remote::Ready(telemetry::traffic_totals(&self.desktop.history));
        if let Some(snapshot) =
            telemetry::activity_connections(&self.desktop.history, self.state.activity.revision())
        {
            self.state.activity.apply(snapshot);
        }
    }

    /// A point for the traffic chart, while the main window shows. Reports
    /// whether the visible page needs to redraw for this tick.
    pub(super) fn sample_traffic(&mut self) -> bool {
        if self.main.is_none() {
            return false;
        }
        let was_quiet = self.state.series.is_quiet();
        let prev_volume = self.state.volume;
        let prev_uptime = self.state.uptime_secs;
        let at = self.clock.elapsed().as_secs_f64() * 1000.0;

        if self.state.series.needs_backfill(at) {
            let history = self.desktop.runtime.traffic_rate_history();
            self.state.volume = history.as_ref().map(|h| h.volume);
            self.state.uptime_secs = history.as_ref().map(|h| h.uptime_secs);
            self.state.series.backfill(history.as_ref(), at);
        } else {
            let volume = self.desktop.runtime.traffic_volume();
            self.state.uptime_secs = match (volume, prev_uptime) {
                (Some(_), Some(secs)) => Some(secs.saturating_add(1)),
                (Some(_), None) => self
                    .desktop
                    .runtime
                    .traffic_rate_history()
                    .map(|h| h.uptime_secs),
                (None, _) => None,
            };
            self.state.volume = volume;
            self.state.series.append(volume, at);
        }

        let activity_changed = self.state.section == Section::Activity
            && (!(was_quiet && self.state.series.is_quiet())
                || self.state.volume != prev_volume
                || self.state.uptime_secs != prev_uptime);
        activity_changed
            || (self.state.section == Section::Connections
                && self
                    .state
                    .connections
                    .has_selected_active(self.state.selected_connection.as_deref()))
    }

    pub(super) fn load_activity(&mut self) -> bool {
        let totals = Remote::Ready(telemetry::traffic_totals(&self.desktop.history));
        let mut changed = self.state.totals != totals;
        self.state.totals = totals;
        if let Some(snapshot) =
            telemetry::activity_connections(&self.desktop.history, self.state.activity.revision())
        {
            changed |= self.state.activity.apply(snapshot);
            self.resolve_processes();
        }
        changed | self.sync_egress()
    }

    pub(super) fn activity(&mut self, msg: ActivityMsg) {
        match msg {
            ActivityMsg::Tab(tab) => {
                self.state.activity.tab = tab;
            }
            ActivityMsg::RefreshEgress => {
                self.force_refresh_egress();
            }
            ActivityMsg::Copy { slot, text } => {
                self.backend.copy_text(&text);
                self.copy_seq = self.copy_seq.wrapping_add(1);
                let seq = self.copy_seq;
                self.state.activity.copied = Some((slot, seq));
                self.spawn(async move {
                    tokio::time::sleep(COPY_FEEDBACK).await;
                    Msg::Activity(ActivityMsg::ClearCopied(seq))
                });
            }
            ActivityMsg::ClearCopied(seq) => {
                if self
                    .state
                    .activity
                    .copied
                    .is_some_and(|(_, current)| current == seq)
                {
                    self.state.activity.copied = None;
                }
            }
            ActivityMsg::OpenGroup { group_by, key } => {
                self.state.group_by = group_by;
                self.state.selected_group = Some(key);
                self.state.connection_search.clear();
                self.state.selected_connection = None;
                self.state.section = Section::Connections;
                self.remember();
                self.release_hidden_pages();
                self.load_page();
            }
        }
    }
}
